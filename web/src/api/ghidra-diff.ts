/**
 * Client du diff de versions Ghidra (bloc G14, `docs/CONTRACT-diff.md`) : comparaison asynchrone de deux
 * projets (`POST /diff` puis `GET /diff/<id>`), annulation, C décompilé d'une fonction et transfert
 * d'annotations de la source vers la destination.
 */
import { API_BASE } from "./service";

export type DiffMatchStatus = "identical" | "changed";
export type DiffRunStatus = "running" | "done" | "failed" | "cancelled";
export type DiffWhat = "names" | "signatures" | "comments" | "types";

export interface DiffMatch {
  sourceFunction: string;
  sourceAddress: string;
  destinationFunction: string;
  destinationAddress: string;
  score: number;
  status: DiffMatchStatus;
}

export interface DiffUnmatched {
  side: "source" | "destination";
  function: string;
  address: string;
}

export interface DiffResult {
  matches: DiffMatch[];
  unmatched: DiffUnmatched[];
  correlators?: { name: string; status: string; matches?: number; reason?: string }[];
  counts?: { identical: number; changed: number; unmatched: number };
}

export interface DiffRun {
  diffId: string;
  source?: string;
  destination?: string;
  status: DiffRunStatus;
  /** Texte lisible du pas en cours, `stepIndex` (1-based) sur `steps` donnent la progression. */
  step?: string;
  stepIndex?: number;
  steps?: number;
  startedAt?: string;
  finishedAt?: string;
  error?: { code: string; message: string };
  result?: DiffResult;
}

export interface DiffStarted {
  diffId: string;
  status: "running";
  startedAt: string;
}

export interface DiffFunctionC {
  project: string;
  name: string;
  address: string;
  /** C décompilé, texte brut (sans jetons). */
  c: string;
}

export interface DiffApplyRequest {
  source: string;
  destination: string;
  matches: { sourceAddress: string; destinationAddress: string }[];
  what: DiffWhat[];
}

export interface DiffApplyResult {
  /** Nombre de correspondances dont au moins un élément a été écrit dans la destination. */
  applied: number;
  counts?: Record<DiffWhat, number>;
  skipped?: { address: string; reason: string }[];
  runId?: string;
}

/** Erreur du service de diff : le message est celui du service, affiché tel quel. */
export class DiffApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "DiffApiError";
  }
}

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, init);
  const text = await response.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  if (!response.ok) {
    const raw = (body ?? {}) as { error?: { code?: string; message?: string }; code?: string; message?: string };
    const error = raw.error ?? raw;
    throw new DiffApiError(error.code ?? `http-${response.status}`, error.message ?? `Request failed (${response.status})`, response.status);
  }
  return body as T;
}

const json = (method: string, payload: unknown, signal?: AbortSignal): RequestInit => ({
  method,
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(payload),
  signal,
});

export const ghidraDiff = {
  /** `POST /diff` → 202 `{diffId}` : la comparaison tourne côté service. */
  start: (source: string, destination: string, signal?: AbortSignal): Promise<DiffStarted> => call("/diff", json("POST", { source, destination }, signal)),

  /** `GET /diff/<id>` : état, progression et, une fois `done`, le résultat. */
  get: (diffId: string, signal?: AbortSignal): Promise<DiffRun> => call(`/diff/${encodeURIComponent(diffId)}`, { signal }),

  /** `POST /diff/<id>/cancel` : `cancelled: false` si la comparaison était déjà finie. */
  cancel: (diffId: string): Promise<{ cancelled: boolean }> => call(`/diff/${encodeURIComponent(diffId)}/cancel`, { method: "POST" }),

  /** `GET /diff/function?project=&address=` : C décompilé d'une fonction d'un projet. */
  functionC: (projectId: string, address: string, signal?: AbortSignal): Promise<DiffFunctionC> =>
    call(`/diff/function?project=${encodeURIComponent(projectId)}&address=${encodeURIComponent(address)}`, { signal }),

  /** `POST /diff/apply` : transfert des annotations choisies vers le projet destination. */
  apply: (request: DiffApplyRequest, signal?: AbortSignal): Promise<DiffApplyResult> => call("/diff/apply", json("POST", request, signal)),
};

export type GhidraDiffApi = typeof ghidraDiff;
