// Client TypeScript de `uv-sandbox` (UV-002, bloc U0). Aucune route, aucun état : le bloc U1 (API) s'appuiera dessus.
//
// Règle : si le bac à sable n'est pas disponible (Landlock absent, ABI trop ancienne, binaire manquant…), on
// ne lance RIEN. `runC`/`runPython` retournent `unavailable: true` avec UNAVAILABLE_MESSAGE ; il n'existe
// aucun chemin d'exécution sans confinement dans ce module.

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const UNAVAILABLE_MESSAGE = "Code execution is unavailable on this machine";

export type SandboxState =
  | "exited"
  | "signaled"
  | "timeout"
  | "output-limit"
  | "disk-limit"
  | "stopped"
  | "exec-failed"
  | "unavailable";

export interface SandboxRun {
  state: SandboxState;
  /** Code de sortie du lanceur (celui du programme, 128+n si signal, 124 délai, 125 sortie, 123 disque, 78 indisponible). */
  code: number;
  exitCode: number;
  signal: number;
  durationMs: number;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  unavailable: boolean;
}

export interface SandboxOptions {
  /** Chemin du lanceur (défaut : UV_SANDBOX_BIN ou /usr/local/bin/uv-sandbox). */
  bin?: string;
  phase: "compile" | "run";
  /** Dossier du run : SEUL endroit inscriptible. Doit exister. */
  runDir: string;
  /** Chemins supplémentaires en lecture seule (binaire du projet…). */
  ro?: string[];
  env?: Record<string, string>;
  timeoutMs?: number;
  maxOutput?: number;
  asMb?: number;
  maxDiskMb?: number;
  cmd: string[];
  stdin?: string | Uint8Array;
  /** Variables d'environnement du lanceur lui-même (tests : UV_SANDBOX_MAX_ABI). */
  launcherEnv?: Record<string, string>;
}

export function sandboxBin(): string {
  return process.env.UV_SANDBOX_BIN || "/usr/local/bin/uv-sandbox";
}

export const PYTHON = process.env.UV_EMU_PYTHON || "/opt/uv-emu/bin/python";

function launch(bin: string, args: string[], stdin?: string | Uint8Array, launcherEnv?: Record<string, string>) {
  return new Promise<{ code: number; stdout: Buffer; stderr: Buffer; status: string; error?: string }>((resolve) => {
    if (!existsSync(bin)) return resolve({ code: 78, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), status: "", error: `${bin} introuvable` });
    const child = spawn(bin, args, { stdio: ["pipe", "pipe", "pipe", "pipe"], env: { PATH: "/usr/bin:/bin", ...launcherEnv } });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    const st: Buffer[] = [];
    let outLen = 0;
    const cap = 4 << 20; // garde-fou côté Node : le lanceur tronque déjà à 1 Mo
    child.stdout!.on("data", (d: Buffer) => {
      if (outLen < cap) (out.push(d), (outLen += d.length));
    });
    child.stderr!.on("data", (d: Buffer) => {
      if (outLen < cap) (err.push(d), (outLen += d.length));
    });
    const statusStream = child.stdio[3] as NodeJS.ReadableStream;
    statusStream.on("data", (d: Buffer) => st.push(d));
    statusStream.on("error", () => {});
    child.stdout!.on("error", () => {});
    child.stderr!.on("error", () => {});
    let spawnError: string | undefined;
    child.on("error", (e) => {
      spawnError = String(e.message || e);
      resolve({ code: 78, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), status: "", error: spawnError });
    });
    child.stdin!.on("error", () => {});
    child.stdin!.end(stdin ?? "");
    child.on("close", (code) =>
      resolve({
        code: code ?? 137,
        stdout: Buffer.concat(out),
        stderr: Buffer.concat(err),
        status: Buffer.concat(st).toString("utf8"),
        error: spawnError,
      }),
    );
  });
}

function unavailableRun(reason: string): SandboxRun {
  return {
    state: "unavailable",
    code: 78,
    exitCode: -1,
    signal: 0,
    durationMs: 0,
    stdout: "",
    stderr: `${UNAVAILABLE_MESSAGE}: ${reason}\n`,
    stdoutTruncated: false,
    stderrTruncated: false,
    unavailable: true,
  };
}

/** Une phase confinée. Ne lève jamais : une panne du lanceur devient `unavailable`. */
export async function runSandboxed(o: SandboxOptions): Promise<SandboxRun> {
  const bin = o.bin ?? sandboxBin();
  const args = ["--phase", o.phase, "--run-dir", o.runDir, "--status-fd", "3"];
  if (o.timeoutMs) args.push("--timeout-ms", String(o.timeoutMs));
  if (o.maxOutput) args.push("--max-output", String(o.maxOutput));
  if (o.asMb) args.push("--as-mb", String(o.asMb));
  if (o.maxDiskMb) args.push("--max-disk-mb", String(o.maxDiskMb));
  for (const p of o.ro ?? []) args.push("--ro", p);
  for (const [k, v] of Object.entries(o.env ?? {})) args.push("--env", `${k}=${v}`);
  args.push("--", ...o.cmd);
  const r = await launch(bin, args, o.stdin, o.launcherEnv);
  if (r.error) return unavailableRun(`lanceur introuvable ou non exécutable (${r.error})`);
  const stderr = r.stderr.toString("utf8");
  if (r.code === 78) return unavailableRun(stderr.replace(/^Code execution is unavailable on this machine: ?/, "").trim() || "confinement impossible");
  let s: Record<string, unknown> = {};
  try {
    s = JSON.parse(r.status.trim().split("\n").pop() || "{}");
  } catch {
    /* pas de bilan : on garde le code de sortie */
  }
  return {
    state: (s.state as SandboxState) ?? "exited",
    code: r.code,
    exitCode: typeof s.exitCode === "number" ? s.exitCode : r.code,
    signal: typeof s.signal === "number" ? s.signal : 0,
    durationMs: typeof s.durationMs === "number" ? s.durationMs : 0,
    stdout: r.stdout.toString("utf8"),
    stderr,
    stdoutTruncated: s.stdoutTruncated === true,
    stderrTruncated: s.stderrTruncated === true,
    unavailable: false,
  };
}

/** `uv-sandbox --check` : Landlock utilisable ici ? */
export async function sandboxCheck(bin = sandboxBin(), launcherEnv?: Record<string, string>): Promise<{ ok: true; landlockAbi: number } | { ok: false; message: string }> {
  const r = await launch(bin, ["--check"], undefined, launcherEnv);
  if (r.error) return { ok: false, message: `${UNAVAILABLE_MESSAGE}: lanceur introuvable (${r.error})` };
  if (r.code === 0) {
    try {
      const j = JSON.parse(r.stdout.toString("utf8"));
      if (j.ok) return { ok: true, landlockAbi: Number(j.landlockAbi) };
    } catch {
      /* tombe sur l'échec */
    }
  }
  return { ok: false, message: r.stderr.toString("utf8").trim() || UNAVAILABLE_MESSAGE };
}

export interface CodeRun {
  unavailable: boolean;
  /** Message prêt à afficher quand `unavailable`. */
  message?: string;
  compile?: SandboxRun;
  run?: SandboxRun;
}

export interface CodeOptions {
  bin?: string;
  runDir: string;
  ro?: string[];
  env?: Record<string, string>;
  timeoutMs?: number;
  compileTimeoutMs?: number;
  maxOutput?: number;
  maxDiskMb?: number;
  stdin?: string;
  launcherEnv?: Record<string, string>;
}

/** C : phase 1 (compile : fork autorisé pour cc1/as/ld, jamais de code utilisateur exécuté) puis phase 2 (run). */
export async function runC(source: string, o: CodeOptions): Promise<CodeRun> {
  mkdirSync(o.runDir, { recursive: true });
  writeFileSync(join(o.runDir, "main.c"), source);
  const common = { bin: o.bin, runDir: o.runDir, ro: o.ro, env: o.env, launcherEnv: o.launcherEnv, maxDiskMb: o.maxDiskMb };
  const compile = await runSandboxed({
    ...common,
    phase: "compile",
    timeoutMs: o.compileTimeoutMs ?? 20000,
    maxOutput: 64 << 10,
    cmd: ["gcc", "-O1", "-w", "-o", join(o.runDir, "prog"), join(o.runDir, "main.c"), "-lm"],
  });
  if (compile.unavailable) return { unavailable: true, message: compile.stderr.trim(), compile };
  if (compile.code !== 0) return { unavailable: false, compile };
  const run = await runSandboxed({ ...common, phase: "run", timeoutMs: o.timeoutMs, maxOutput: o.maxOutput, stdin: o.stdin, cmd: [join(o.runDir, "prog")] });
  if (run.unavailable) return { unavailable: true, message: run.stderr.trim(), compile, run };
  return { unavailable: false, compile, run };
}

/** Python (venv /opt/uv-emu : pycryptodome, z3). `-I` : ni variables PYTHON*, ni site utilisateur ; `-B` : pas de .pyc. */
export async function runPython(source: string, o: CodeOptions): Promise<CodeRun> {
  mkdirSync(o.runDir, { recursive: true });
  writeFileSync(join(o.runDir, "main.py"), source);
  const run = await runSandboxed({
    bin: o.bin,
    runDir: o.runDir,
    ro: o.ro,
    env: o.env,
    launcherEnv: o.launcherEnv,
    maxDiskMb: o.maxDiskMb,
    phase: "run",
    timeoutMs: o.timeoutMs,
    maxOutput: o.maxOutput,
    stdin: o.stdin,
    cmd: [PYTHON, "-I", "-B", join(o.runDir, "main.py")],
  });
  if (run.unavailable) return { unavailable: true, message: run.stderr.trim(), run };
  return { unavailable: false, run };
}
