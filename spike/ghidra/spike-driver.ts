/**
 * Pilote du spike G0 : lance `analyzeHeadless -process -postScript EchoServer.java`
 * avec stdin/stdout en pipe, envoie des requêtes JSON ligne par ligne et mesure.
 *
 * Usage (dans le conteneur, projet neuf sous /tmp) :
 *   bun spike-driver.ts <scénario> <gprDir> <programme> [options]
 *
 * Scénarios :
 *   latency   [--hold-s N]   3 requêtes + 50 ping, latences, puis reste vivant N s
 *                            (pings espacés) et mesure la mémoire
 *   durable   [--mode plain|endstart] [--addr 0x…]
 *                            rename, save, kill -9 ; imprime l'adresse et le nom attendus
 *   read      --addr 0x…     session fraîche : relit le nom de la fonction
 */
import { spawn } from "bun";

const [scenario, gprDir, program, ...rest] = process.argv.slice(2);
const opt = (name: string, fallback?: string): string | undefined => {
  const i = rest.indexOf(`--${name}`);
  return i >= 0 ? rest[i + 1] : fallback;
};

const ANALYZE = process.env.UV_GHIDRA_ANALYZE ?? "/ghidra/support/analyzeHeadless";
// -scriptPath sépare les dossiers par `;` (pas `:`), et le nom du script est résolu
// d'abord contre le répertoire courant : on lance depuis /tmp, le script vit dans /tmp/g0/scripts.
const SCRIPT_PATH = process.env.UV_SPIKE_SCRIPTS ?? "/app/ghidra-scripts;/tmp/g0/scripts";

class Session {
  readonly proc;
  readonly lines: string[] = [];
  readonly waiters = new Map<string, (reply: any) => void>();
  pid = 0;
  readyAt = 0;
  readonly startedAt = performance.now();
  #ready!: () => void;
  readonly ready = new Promise<void>((resolve) => (this.#ready = resolve));

  constructor() {
    this.proc = spawn({
      cmd: [ANALYZE, gprDir!, "uv", "-process", program!, "-noanalysis", "-scriptPath", SCRIPT_PATH, "-postScript", "EchoServer.java"],
      stdin: "pipe",
      stdout: "pipe",
      stderr: "ignore",
      cwd: "/tmp",
      env: { ...process.env, HOME: process.env.HOME ?? "/data/home" },
    });
    void this.#read();
    void this.proc.exited.then((code) => {
      if (!this.readyAt) {
        console.error(`la session est morte avant « ready » (code ${code})`);
        process.exit(3);
      }
    });
  }

  async #read(): Promise<void> {
    const decoder = new TextDecoder();
    let buffer = "";
    for await (const chunk of this.proc.stdout) {
      buffer += decoder.decode(chunk, { stream: true });
      let nl: number;
      while ((nl = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        this.lines.push(line);
        if (!line.startsWith("UVRPC ")) continue;
        const reply = JSON.parse(line.slice(6));
        if (reply.id === null) {
          this.pid = reply.body.pid;
          this.readyAt = performance.now();
          this.#ready();
        } else this.waiters.get(reply.id)?.(reply);
      }
    }
  }

  #seq = 0;
  async call(op: string, payload: Record<string, unknown> = {}): Promise<{ reply: any; ms: number }> {
    const id = String(++this.#seq);
    const t0 = performance.now();
    let timer!: ReturnType<typeof setTimeout>;
    const answer = new Promise<any>((resolve, reject) => {
      this.waiters.set(id, (reply) => (clearTimeout(timer), resolve(reply)));
      timer = setTimeout(() => reject(new Error(`timeout ${op}`)), 120_000);
    });
    this.proc.stdin.write(JSON.stringify({ id, op, ...payload }) + "\n");
    this.proc.stdin.flush();
    const reply = await answer;
    return { reply, ms: performance.now() - t0 };
  }

  kill9(): void {
    // le wrapper analyzeHeadless exécute la JVM : on tue la JVM elle-même (pid annoncé par le script)
    process.kill(this.pid, "SIGKILL");
  }
}

/** RSS (Ko) de l'arbre de processus de la JVM : JVM + décompileur natif. */
async function treeRssKb(rootPid: number): Promise<{ java_kb: number; children: { name: string; kb: number }[]; total_kb: number }> {
  const ps = await new Response(spawn({ cmd: ["ps", "-eo", "pid,ppid,rss,comm"], stdout: "pipe" }).stdout).text();
  const rows = ps.trim().split("\n").slice(1).map((l) => l.trim().split(/\s+/)).map(([pid, ppid, rss, comm]) => ({ pid: +pid!, ppid: +ppid!, rss: +rss!, comm: comm! }));
  const kids: typeof rows = [];
  const walk = (pid: number) => rows.filter((r) => r.ppid === pid).forEach((r) => (kids.push(r), walk(r.pid)));
  walk(rootPid);
  const java = rows.find((r) => r.pid === rootPid)?.rss ?? 0;
  return { java_kb: java, children: kids.map((k) => ({ name: k.comm, kb: k.rss })), total_kb: java + kids.reduce((a, k) => a + k.rss, 0) };
}

const out = (label: string, value: unknown) => console.log(`${label} ${JSON.stringify(value)}`);
const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;

if (scenario === "latency") {
  const holdS = Number(opt("hold-s", "0"));
  const s = new Session();
  await s.ready;
  out("ready_ms", Math.round(s.readyAt - s.startedAt));
  out("pid", s.pid);
  // les 3 requêtes demandées par le spike
  for (const [op, payload] of [["echo", { payload: "un" }], ["echo", { payload: { deux: [2] } }], ["ping", {}]] as const) {
    const { reply, ms } = await s.call(op, payload);
    out(`req ${op}`, { ok: reply.ok, body: reply.body, ms: Number(ms.toFixed(2)) });
  }
  const pings: number[] = [];
  for (let i = 0; i < 50; i++) pings.push((await s.call("ping")).ms);
  out("ping_x50", { min: +Math.min(...pings).toFixed(2), p50: +median(pings).toFixed(2), max: +Math.max(...pings).toFixed(2) });
  out("rss_start", (await s.call("rss")).reply.body);
  out("tree_start", await treeRssKb(s.pid));
  // charge réaliste : 20 décompilations dans la session (décompileur natif lancé)
  const fns = (await s.call("functions", { limit: 40 })).reply.body.functions as { addr: string }[];
  const dec: number[] = [];
  for (const f of fns.slice(10, 30)) dec.push((await s.call("decompile", { addr: f.addr })).reply.body.decompile_ms);
  out("decompile_x20_ms", { p50: median(dec), max: Math.max(...dec) });
  out("rss_after_decompile", (await s.call("rss")).reply.body);
  out("tree_after_decompile", await treeRssKb(s.pid));
  if (holdS > 0) {
    const t0 = performance.now();
    let next = 60;
    const worst: number[] = [];
    while ((performance.now() - t0) / 1000 < holdS) {
      await Bun.sleep(5_000);
      const { reply, ms } = await s.call("ping");
      worst.push(ms);
      if (!reply.ok) throw new Error("ping failed during hold");
      const elapsed = (performance.now() - t0) / 1000;
      if (elapsed >= next) {
        next += 60;
        const { reply: r } = await s.call("rss");
        out(`hold_${Math.round(elapsed)}s`, { ping_ms: +ms.toFixed(2), ...r.body, tree_total_kb: (await treeRssKb(s.pid)).total_kb });
      }
    }
    out("hold", { seconds: holdS, pings: worst.length, ping_max_ms: +Math.max(...worst).toFixed(2), alive: s.proc.exitCode === null });
  }
  out("rss_end", (await s.call("rss")).reply.body);
  out("tree_end", await treeRssKb(s.pid));
  await s.call("quit");
  await s.proc.exited;
  out("exit_code", s.proc.exitCode);
} else if (scenario === "durable") {
  const mode = opt("mode", "plain")!;
  const s = new Session();
  await s.ready;
  let addr = opt("addr");
  if (!addr) {
    const { reply } = await s.call("functions", { limit: 3 });
    addr = reply.body.functions[0].addr as string;
    out("functions", reply.body);
  }
  const before = (await s.call("name", { addr })).reply.body.name;
  const newName = `uv_durable_${mode}`;
  out("tx_before", (await s.call("tx")).reply.body);
  out("rename", (await s.call("rename", { addr, name: newName })).reply);
  out("tx_after_rename", (await s.call("tx")).reply.body);
  const saved = await s.call("save", { mode });
  out("save", saved.reply);
  out("tx_after_save", (await s.call("tx")).reply.body);
  out("name_before", before);
  out("name_in_session", (await s.call("name", { addr })).reply.body.name);
  out("kill9_pid", s.pid);
  s.kill9();
  await s.proc.exited;
  out("exit_code", s.proc.exitCode);
  out("expect", { addr, name: newName });
} else if (scenario === "read") {
  const addr = opt("addr")!;
  const s = new Session();
  await s.ready;
  out("name_fresh_process", (await s.call("name", { addr })).reply.body.name);
  await s.call("quit");
  await s.proc.exited;
} else {
  console.error("scénario inconnu");
  process.exit(2);
}
process.exit(0);
