/**
 * Client du contrôle de l'analyse Ghidra (bloc G11, `docs/CONTRACT-analysis.md`).
 *
 * Analyseurs (liste du programme ou catalogue d'import), relance, FunctionID, infos de debug, journal.
 * La progression d'un run passe par `GET /index/status` (`analysis`).
 */
import { API_BASE } from "./service";

export interface AnalyzerOption {
  name: string;
  enabled: boolean;
  defaultEnabled: boolean;
  description: string;
}
export interface AnalyzerList {
  engine: "ghidra";
  source: "program" | "catalog";
  analyzers: AnalyzerOption[];
}

export type AnalysisState = "idle" | "running" | "exporting" | "done" | "failed" | "cancelled";
export interface AnalysisStatus {
  state: AnalysisState;
  message: string;
  elapsedMs: number;
  startedAt?: string;
  task?: string;
  error?: string;
  result?: { functionsBefore: number; functionsAfter: number };
}

export interface AnalysisRunRequest {
  analyzers?: string[];
  range?: { start: string; end: string };
}

export interface FidResult {
  renamed: number;
  scanned: number;
  databases: { name: string; source: "shipped" | "user"; matches: number }[];
  functions: { address: string; before: string; after: string }[];
  message?: string;
}

export interface DebugInfoResult {
  kind: "dwarf";
  applied: { functions: number; types: number };
}

export type AnalysisLogSource = "analysis" | "fid" | "debug-info" | "bookmark";
export type AnalysisLogLevel = "info" | "warning" | "error";
export interface AnalysisLogEntry {
  source: AnalysisLogSource;
  level: AnalysisLogLevel;
  message: string;
  time?: string;
  address?: string;
  functionId?: string;
}
export interface AnalysisLog {
  entries: AnalysisLogEntry[];
  counts: { total: number; warnings: number; errors: number };
  truncated: boolean;
}

/** Les 3 analyseurs que le préréglage « Full analysis » active en plus (`SetFullAnalysisOptions`). */
export const FULL_PRESET_ANALYZERS: readonly string[] = ["Decompiler Parameter ID", "Aggressive Instruction Finder", "Condense Filler Bytes"];

export class AnalysisApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
    readonly extra: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "AnalysisApiError";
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
    const error = (body ?? {}) as { code?: string; message?: string };
    throw new AnalysisApiError(error.code ?? "error", error.message ?? `Request failed (${response.status})`, response.status, (body ?? {}) as Record<string, unknown>);
  }
  return body as T;
}

const jsonInit = (method: string, payload: unknown): RequestInit => ({ method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });

export const ghidraAnalysis = {
  /** Liste du programme ouvert, ou catalogue sans projet (`catalog: true`, écran d'import). */
  options: (catalog = false): Promise<AnalyzerList> => call(`/analysis/options${catalog ? "?scope=catalog" : ""}`),
  setOptions: (analyzers: Record<string, boolean>): Promise<AnalyzerList> => call("/analysis/options", jsonInit("PUT", { analyzers })),
  run: (request: AnalysisRunRequest = {}): Promise<{ state: "running"; startedAt: string }> => call("/analysis/run", jsonInit("POST", request)),
  cancel: (): Promise<{ cancelled: boolean }> => call("/analysis/cancel", { method: "POST" }),
  fid: (databases?: string[]): Promise<FidResult> => call("/analysis/fid", jsonInit("POST", databases ? { databases } : {})),
  log: (query: { source?: AnalysisLogSource; level?: AnalysisLogLevel; limit?: number } = {}): Promise<AnalysisLog> => {
    const params = new URLSearchParams();
    if (query.source) params.set("source", query.source);
    if (query.level) params.set("level", query.level);
    if (query.limit) params.set("limit", String(query.limit));
    const suffix = params.toString();
    return call(`/analysis/log${suffix ? `?${suffix}` : ""}`);
  },
  debugInfo: (projectId: string, file: File): Promise<DebugInfoResult> => {
    const form = new FormData();
    form.set("file", file);
    return call(`/projects/${encodeURIComponent(projectId)}/debug-info`, { method: "POST", body: form });
  },
  /** `index/status` : l'état d'analyse est dans `analysis` (Ghidra). */
  status: async (): Promise<AnalysisStatus | null> => {
    const body = await call<{ analysis?: AnalysisStatus }>("/index/status");
    return body.analysis ?? null;
  },
};
