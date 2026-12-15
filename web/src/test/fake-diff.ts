/**
 * Routes `/api/uv/diff*` du faux service (G14, `docs/CONTRACT-diff.md`), isolées de `fake-service.ts`.
 * Une comparaison scriptable : nombre de lectures avant la fin, résultat, échec, C par fonction, transfert.
 */
import type { DiffResult } from "../api/ghidra-diff";

export interface FakeDiffOptions {
  /** Lectures de `GET /diff/<id>` avant la fin (`Infinity` : ne finit jamais). Défaut : 2. */
  readsBeforeDone?: number;
  result?: DiffResult;
  /** Échec à la lecture finale : `status: "failed"` et cette erreur. */
  failWith?: { code: string; message: string };
  /** Refus du `POST /diff` (statut, code, message du service). */
  startError?: { status: number; code: string; message: string };
  /** Refus du `POST /diff/apply`. */
  applyError?: { status: number; code: string; message: string };
  /** `applied` rendu par le transfert (défaut : nombre de correspondances envoyées). */
  applied?: number;
  /** `counts.names` rendu par le transfert (défaut : déduit des noms du résultat). */
  appliedNames?: number;
  /** `skipped` rendu par le transfert (défaut : aucun). */
  skipped?: { address: string; reason: string }[];
  /** C par `<projet>:<adresse>` ; à défaut, un C fabriqué à partir de l'adresse. */
  functions?: Record<string, { name: string; c: string }>;
}

export const STEPS = ["Preparing source", "Preparing destination", "Exact Function Bytes", "Exact Function Instructions", "Symbol Name", "Function Reference", "Collecting results"];

interface Run {
  diffId: string;
  source: string;
  destination: string;
  reads: number;
  cancelled: boolean;
}

export class FakeDiff {
  readonly options: FakeDiffOptions;
  runs: Run[] = [];
  applyBodies: Record<string, unknown>[] = [];
  cancels: string[] = [];
  functionReads: string[] = [];
  private nextId = 1;

  constructor(
    options: FakeDiffOptions,
    private readonly host: {
      json(body: unknown, status?: number): Response;
      error(code: string, message: string, status: number): Response;
      projectName(id: string): string;
      journal(runId: string, label: string): void;
    },
  ) {
    this.options = options;
  }

  handle(method: string, path: string, body: Record<string, unknown>): Response | null {
    const [pathname, search = ""] = path.split("?");
    if (pathname === "/api/uv/diff" && method === "POST") {
      const error = this.options.startError;
      if (error) return this.host.error(error.code, error.message, error.status);
      const run: Run = { diffId: `d${this.nextId++}`, source: String(body.source), destination: String(body.destination), reads: 0, cancelled: false };
      this.runs.push(run);
      return this.host.json({ diffId: run.diffId, status: "running", startedAt: "2026-01-01T10:00:00.000Z" }, 202);
    }
    if (pathname === "/api/uv/diff/function" && method === "GET") {
      const params = new URLSearchParams(search);
      const key = `${params.get("project")}:${params.get("address")}`;
      this.functionReads.push(key);
      const known = this.options.functions?.[key];
      return this.host.json({
        project: params.get("project"),
        address: params.get("address"),
        name: known?.name ?? `fn_${params.get("address")}`,
        c: known?.c ?? `void fn(void) {\n  return;\n}`,
      });
    }
    if (pathname === "/api/uv/diff/apply" && method === "POST") {
      const error = this.options.applyError;
      if (error) return this.host.error(error.code, error.message, error.status);
      this.applyBodies.push(body);
      const matches = (body.matches as unknown[]) ?? [];
      // `counts.names` : les paires dont le nom source diffère du nom destination (hors adresses signalées), comme le service
      const skipped = this.options.skipped ?? [];
      const names = this.options.result
        ? matches.filter((entry) => {
            const sent = entry as { sourceAddress: string; destinationAddress: string };
            const found = this.options.result!.matches.find((match) => match.sourceAddress === sent.sourceAddress && match.destinationAddress === sent.destinationAddress);
            return found !== undefined && found.sourceFunction !== found.destinationFunction && !skipped.some((item) => item.address === sent.destinationAddress);
          }).length
        : matches.length;
      const applied = this.options.applied ?? matches.length;
      const what = ["names", "signatures", "comments", "types"].filter((entry) => ((body.what as string[]) ?? []).includes(entry));
      const list = what.length <= 1 ? what.join("") : `${what.slice(0, -1).join(", ")} and ${what[what.length - 1]}`;
      if (applied > 0) this.host.journal(`r${this.applyBodies.length}`, `Applied ${list} from ${this.host.projectName(String(body.source))}`);
      return this.host.json({ applied, counts: { names: this.options.appliedNames ?? names, signatures: 0, comments: 0, types: 0 }, skipped });
    }
    const cancel = /^\/api\/uv\/diff\/([^/]+)\/cancel$/.exec(pathname);
    if (cancel && method === "POST") {
      const run = this.runs.find((entry) => entry.diffId === cancel[1]);
      if (!run) return this.host.error("diff-not-found", "No such comparison.", 404);
      this.cancels.push(run.diffId);
      const cancelled = !run.cancelled;
      run.cancelled = true;
      return this.host.json({ cancelled });
    }
    const read = /^\/api\/uv\/diff\/([^/]+)$/.exec(pathname);
    if (read && method === "GET") {
      const run = this.runs.find((entry) => entry.diffId === read[1]);
      if (!run) return this.host.error("diff-not-found", "No such comparison.", 404);
      run.reads += 1;
      const base = { diffId: run.diffId, source: run.source, destination: run.destination, startedAt: "2026-01-01T10:00:00.000Z", steps: STEPS.length };
      if (run.cancelled) return this.host.json({ ...base, status: "cancelled", step: STEPS[0], stepIndex: 1 });
      const done = run.reads > (this.options.readsBeforeDone ?? 2);
      if (!done) {
        const stepIndex = Math.min(run.reads + 2, STEPS.length - 1);
        return this.host.json({ ...base, status: "running", step: STEPS[stepIndex - 1], stepIndex });
      }
      if (this.options.failWith) return this.host.json({ ...base, status: "failed", step: STEPS[STEPS.length - 1], stepIndex: STEPS.length, error: this.options.failWith });
      return this.host.json({ ...base, status: "done", step: STEPS[STEPS.length - 1], stepIndex: STEPS.length, finishedAt: "2026-01-01T10:00:05.000Z", result: this.options.result ?? { matches: [], unmatched: [] } });
    }
    return null;
  }
}
