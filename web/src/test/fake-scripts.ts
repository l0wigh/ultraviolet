/**
 * Routes `/api/uv/scripts*` du faux service (G12, `docs/CONTRACT-scripts.md`), isolées de `fake-service.ts`.
 * Bibliothèque en mémoire (user + builtin), exécutions simulées (flux de chunks base64, `done`,
 * `programModified`, arrêt) : les tests d'écran pilotent les états sans réseau ni Ghidra.
 */
import type { ScriptInfo, ScriptOutput, ScriptRunState } from "../api/types";

export interface FakeScriptEntry {
  info: ScriptInfo;
  source: string;
}

interface FakeRun {
  runId: string;
  path: string;
  name: string;
  state: ScriptRunState;
  chunks: { seq: number; fd: 1 | 2; b64: string }[];
  exitCode?: number;
  durationMs?: number;
  programModified: boolean;
  epoch?: number;
  error?: string;
  ticks: number;
}

/** Ce que le faux service met à disposition des routes (journal d'édition, réponses). */
export interface FakeScriptsHost {
  engine(): "ghidra" | "rizin" | null;
  /** Une exécution qui modifie le programme : une entrée de journal + epoch +1. Rend l'epoch. */
  recordModification(runId: string, label: string): number;
  json(body: unknown, status?: number): Response;
  error(code: string, message: string, status: number): Response;
}

const encode = (text: string): string => {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
};

const entry = (path: string, origin: "user" | "builtin", category: string, description: string, source: string): FakeScriptEntry => ({
  info: {
    id: path,
    name: path.slice(path.lastIndexOf("/") + 1),
    path,
    category,
    origin,
    description,
    readOnly: origin === "builtin",
  },
  source,
});

export const TEMPLATE_SCRIPT = (name: string) =>
  `//@category User\n//@description \nimport ghidra.app.script.GhidraScript;\n\npublic class ${name} extends GhidraScript {\n  @Override\n  protected void run() throws Exception {\n    println("Hello from ${name}");\n  }\n}\n`;

export function defaultScripts(): FakeScriptEntry[] {
  return [
    entry(
      "scripts/RenameMain.java",
      "user",
      "User",
      "Renames main to entry_main.",
      '//@category User\n//@description Renames main to entry_main.\nimport ghidra.app.script.GhidraScript;\n\npublic class RenameMain extends GhidraScript {\n  @Override\n  protected void run() throws Exception {\n    println("Renaming main");\n  }\n}\n',
    ),
    entry("scripts/LongRunning.java", "user", "User", "Ticks once a second until stopped.", "//@category User\npublic class LongRunning extends GhidraScript {\n}\n"),
    entry("scripts/Failing.java", "user", "User", "Always throws.", "//@category User\npublic class Failing extends GhidraScript {\n}\n"),
    entry("scripts/Quiet.java", "user", "User", "Does not change the program.", "//@category User\npublic class Quiet extends GhidraScript {\n}\n"),
    entry(
      "ghidra_scripts/Examples/HelloWorldScript.java",
      "builtin",
      "Examples",
      "Prints a greeting.",
      '//Prints a greeting.\n//@category Examples\npublic class HelloWorldScript extends GhidraScript {\n  public void run() throws Exception {\n    println("Hello, World!");\n  }\n}\n',
    ),
    entry(
      "ghidra_scripts/Analysis/FindStrings.java",
      "builtin",
      "Analysis.Strings",
      "Lists the strings of the program.",
      "//@category Analysis.Strings\npublic class FindStrings extends GhidraScript {\n}\n",
    ),
  ];
}

export class FakeScripts {
  private readonly library = new Map<string, FakeScriptEntry>();
  private readonly runs = new Map<string, FakeRun>();
  private nextRun = 1;
  /** `true` : les scripts « rapides » restent `running` jusqu'à `release()` (états intermédiaires visibles). */
  hold = false;
  /** Prochaine erreur à renvoyer pour `GET /scripts` (consommée une fois). */
  nextListError: { status: number; code: string; message: string } | null = null;

  constructor(
    private readonly host: FakeScriptsHost,
    seed: FakeScriptEntry[] = defaultScripts(),
  ) {
    for (const item of seed) this.library.set(item.info.path, item);
  }

  /** Un run actif : toutes les écritures sont refusées (`409 script-running`). */
  running(): boolean {
    return [...this.runs.values()].some((run) => run.state === "running");
  }

  /** Noms de fichier connus (complétion `script <nom>`). */
  names(prefix: string): string[] {
    const lower = prefix.toLowerCase();
    const seen = new Set<string>();
    for (const item of this.library.values()) {
      if (item.info.name.toLowerCase().startsWith(lower)) seen.add(item.info.name);
    }
    return [...seen].sort().slice(0, 20);
  }

  source(path: string): string | undefined {
    return this.library.get(path)?.source;
  }

  /** Termine un run en attente (`hold`). */
  release(runId?: string): void {
    for (const run of this.runs.values()) {
      if (run.state === "running" && (runId === undefined || run.runId === runId)) this.finishRun(run);
    }
  }

  /** `POST /scripts/run` et `script <nom>` de la barre. Rend `{runId}` ou la réponse d'erreur. */
  start(nameOrPath: string, args: string[]): { runId: string; startedAt: string } | Response {
    const key = nameOrPath.endsWith(".java") ? nameOrPath : `${nameOrPath}.java`;
    const found =
      this.library.get(nameOrPath) ??
      [...this.library.values()].find((item) => item.info.name === key && item.info.origin === "user") ??
      [...this.library.values()].find((item) => item.info.name === key);
    if (!found) return this.host.error("script-not-found", "No script matches that name.", 404);
    if (this.running()) return this.host.error("script-running", "A script is already running.", 409);
    const runId = `run-${this.nextRun++}`;
    const run: FakeRun = {
      runId,
      path: found.info.path,
      name: found.info.name,
      state: "running",
      chunks: [],
      programModified: false,
      ticks: 0,
    };
    this.write(run, 1, `Started ${found.info.name}\n`);
    if (args.length > 0) this.write(run, 1, `Arguments: ${args.join(" ")}\n`);
    this.runs.set(runId, run);
    return { runId, startedAt: "2026-12-14T10:00:00.000Z" };
  }

  private write(run: FakeRun, fd: 1 | 2, text: string): void {
    run.chunks.push({ seq: run.chunks.length, fd, b64: encode(text) });
  }

  private finishRun(run: FakeRun): void {
    switch (run.name) {
      case "RenameMain.java":
        this.write(run, 1, "Renamed main to entry_main\n");
        run.state = "done";
        run.exitCode = 0;
        run.programModified = true;
        run.epoch = this.host.recordModification(run.runId, "Ran RenameMain.java");
        break;
      case "Failing.java":
        this.write(run, 2, 'java.lang.RuntimeException: boom\n\tat Failing.run(Failing.java:5)\n');
        run.state = "failed";
        run.exitCode = 1;
        run.error = "The script threw an exception.";
        break;
      case "LongRunning.java":
        run.state = "stopped";
        run.exitCode = 130;
        break;
      default:
        this.write(run, 1, "Done.\n");
        run.state = "done";
        run.exitCode = 0;
    }
    run.durationMs = 120;
  }

  private output(run: FakeRun, after: number | undefined): ScriptOutput {
    if (run.state === "running") {
      if (run.name === "LongRunning.java") {
        run.ticks += 1;
        this.write(run, 1, `tick ${run.ticks}\n`);
      } else if (!this.hold) {
        this.finishRun(run);
      }
    }
    const done = run.state !== "running";
    const out: ScriptOutput = {
      chunks: run.chunks.filter((chunk) => after === undefined || chunk.seq > after),
      state: run.state,
      done,
    };
    if (done) {
      out.exitCode = run.exitCode;
      out.durationMs = run.durationMs;
      out.programModified = run.programModified;
      if (run.programModified) {
        out.epoch = run.epoch;
        out.undoable = true;
      }
      if (run.error) out.error = run.error;
    }
    return out;
  }

  /** `null` : la route ne concerne pas les scripts. */
  handle(method: string, path: string, body: unknown): Response | null {
    if (!path.startsWith("/api/uv/scripts")) return null;
    if (this.host.engine() === "rizin") {
      return this.host.error("unsupported-for-engine", "Scripts are available for Ghidra projects only.", 422);
    }
    const [route, query = ""] = path.split("?");
    const params = new URLSearchParams(query);

    if (route === "/api/uv/scripts" && method === "GET") {
      if (this.nextListError) {
        const failure = this.nextListError;
        this.nextListError = null;
        return this.host.error(failure.code, failure.message, failure.status);
      }
      return this.host.json({ scripts: [...this.library.values()].map((item) => item.info).sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name)) });
    }

    if (route === "/api/uv/scripts/source" && method === "GET") {
      const found = this.library.get(params.get("path") ?? "");
      if (!found) return this.host.error("script-not-found", "No script at that path.", 404);
      return this.host.json({ path: found.info.path, source: found.source, readOnly: found.info.readOnly });
    }

    if (route === "/api/uv/scripts" && method === "PUT") {
      const input = body as { path?: string; source?: string };
      const path = String(input.path ?? "");
      if (!/^scripts\/[A-Za-z][A-Za-z0-9_]{0,63}\.java$/.test(path)) return this.host.error("invalid-path", "The script path is not valid.", 400);
      if (typeof input.source !== "string") return this.host.error("invalid-source", "The script source is not valid.", 400);
      if (input.source.length > 512 * 1024) return this.host.error("source-too-large", "The script is too large.", 413);
      const existing = this.library.get(path);
      if (existing?.info.readOnly) return this.host.error("read-only-script", "Built-in scripts cannot be changed.", 403);
      if (this.running()) return this.host.error("script-running", "A script is running.", 409);
      const category = /\/\/@category\s+(.+)/.exec(input.source)?.[1]?.trim() ?? "User";
      const description = /\/\/@description\s*(.*)/.exec(input.source)?.[1]?.trim() ?? "";
      const saved = entry(path, "user", category, description, input.source);
      this.library.set(path, saved);
      return this.host.json(saved.info);
    }

    if (route === "/api/uv/scripts/run" && method === "POST") {
      const input = body as { path?: string; args?: string | string[] };
      const args = Array.isArray(input.args) ? input.args : String(input.args ?? "").split(/\s+/).filter(Boolean);
      const started = this.start(String(input.path ?? ""), args);
      return started instanceof Response ? started : this.host.json(started, 202);
    }

    const match = /^\/api\/uv\/scripts\/run\/([^/]+)\/(output|stop)$/.exec(route);
    if (match) {
      const run = this.runs.get(decodeURIComponent(match[1]));
      if (!run) return this.host.error("run-not-found", "No run with that id.", 404);
      if (match[2] === "output" && method === "GET") {
        const after = params.get("after");
        return this.host.json(this.output(run, after === null ? undefined : Number(after)));
      }
      if (match[2] === "stop" && method === "POST") {
        const wasRunning = run.state === "running";
        if (wasRunning) {
          run.state = "stopped";
          run.exitCode = 130;
          run.durationMs = 120;
        }
        return this.host.json({ stopped: wasRunning });
      }
    }
    return this.host.error("not-found", "Unknown route.", 404);
  }
}
