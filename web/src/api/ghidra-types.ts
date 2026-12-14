/**
 * Client du Data Type Manager Ghidra (bloc G6, `docs/CONTRACT-types.md` § ghidra).
 *
 * Un seul module pour les deux parties de l'interface (onglet Types, éditeur de struct) : les formes JSON
 * ci-dessous sont celles du contrat. `GhidraTypesError` garde le corps complet de l'erreur
 * (`line`/`column` d'un `invalid-declaration`, `usages` d'un `type-in-use`).
 */
import { API_BASE } from "./service";
import type { EditState } from "./types";

export type GhidraTypeKind = "struct" | "union" | "enum" | "typedef" | "pointer" | "array" | "function" | "primitive";

export interface GhidraTypeEntry {
  name: string;
  kind: GhidraTypeKind;
  size?: number;
  /** `/auto/ctx_t` — chemin de catégorie + nom. */
  path: string;
  /** `/auto` ; `/` pour la racine. */
  category: string;
  /** `program`, `BuiltInTypes` ou le nom d'une archive appliquée. */
  archive: string;
}

export interface GhidraMember {
  index: number;
  offset: number;
  name: string;
  type: string;
  size: number;
  comment: string;
  padding: boolean;
}

export interface GhidraTypeDetail extends GhidraTypeEntry {
  cDeclaration: string;
  members: GhidraMember[];
  enumValues?: Array<{ name: string; value: number }>;
  base?: string;
  usageCount: number;
}

export interface TypeUsage {
  address: string | null;
  function: string | null;
  kind: "global" | "local" | "param" | "return" | "field" | "data";
  owner?: string;
}

export interface GhidraArchive {
  name: string;
  applied: boolean;
  typeCount: number;
}

/** Les écritures renvoient, en plus de leur corps, l'état d'historique. */
export type WithEditState<T> = T & Partial<EditState>;

export interface TypesList {
  epoch: number;
  engine: "ghidra";
  types: GhidraTypeEntry[];
  categories: string[];
}

export interface DefineResult {
  types: GhidraTypeDetail[];
  replaced: string[];
}

export interface ApplyResult {
  target: string;
  before: string;
  after: string;
  changedFunctions: string[];
}

export interface AutoStructResult {
  type: GhidraTypeDetail;
  variable: string;
  before: string;
  after: string;
  /** Instantané C de la fonction (forme de `docs/CONTRACT-decompile.md`). */
  snapshot: unknown;
}

export interface ParseHeaderResult {
  dryRun: boolean;
  count: number;
  types: GhidraTypeDetail[];
  replaced?: string[];
}

export class GhidraTypesError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    /** Corps `error` complet : `line`, `column`, `usageCount`, `usages`… */
    readonly details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "GhidraTypesError";
  }
  get line(): number | undefined {
    return typeof this.details.line === "number" ? this.details.line : undefined;
  }
  get column(): number | undefined {
    return typeof this.details.column === "number" ? this.details.column : undefined;
  }
  get usageCount(): number | undefined {
    return typeof this.details.usageCount === "number" ? this.details.usageCount : undefined;
  }
  get usages(): TypeUsage[] {
    return Array.isArray(this.details.usages) ? (this.details.usages as TypeUsage[]) : [];
  }
}

async function toError(response: Response): Promise<GhidraTypesError> {
  const fallback = `http-${response.status}`;
  try {
    const body = (await response.json()) as { error?: Record<string, unknown> };
    const error = body?.error ?? {};
    return new GhidraTypesError(
      response.status,
      typeof error.code === "string" ? error.code : fallback,
      typeof error.message === "string" ? error.message : `Request failed with status ${response.status}`,
      error,
    );
  } catch {
    return new GhidraTypesError(response.status, fallback, `Request failed with status ${response.status}`);
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, init);
  if (!response.ok) throw await toError(response);
  return (await response.json()) as T;
}

const JSON_HEADERS = { "Content-Type": "application/json" } as const;
const post = <T>(path: string, body: unknown, signal?: AbortSignal) =>
  call<T>(path, { method: "POST", headers: JSON_HEADERS, body: JSON.stringify(body), signal });

/** `/auto/ctx_t` → `auto/ctx_t` encodé segment par segment (cf. contrat : « Conventions »). */
export function typePathUrl(path: string): string {
  return path
    .replace(/^\/+/, "")
    .split("/")
    .map(encodeURIComponent)
    .join("/");
}

export const ghidraTypes = {
  list(options: { category?: string; q?: string; kind?: GhidraTypeKind } = {}, signal?: AbortSignal): Promise<TypesList> {
    const query = new URLSearchParams();
    if (options.category) query.set("category", options.category);
    if (options.q) query.set("q", options.q);
    if (options.kind) query.set("kind", options.kind);
    const suffix = query.size > 0 ? `?${query}` : "";
    return call<TypesList>(`/types${suffix}`, { signal });
  },
  get(path: string, signal?: AbortSignal): Promise<GhidraTypeDetail> {
    return call<GhidraTypeDetail>(`/types/${typePathUrl(path)}`, { signal });
  },
  define(declaration: string, options: { replace?: boolean; category?: string } = {}, signal?: AbortSignal) {
    return post<WithEditState<DefineResult>>("/types", { declaration, ...options }, signal);
  },
  remove(path: string, force = false, signal?: AbortSignal) {
    return call<WithEditState<{ deleted: string }>>(`/types/${typePathUrl(path)}${force ? "?force=true" : ""}`, {
      method: "DELETE",
      signal,
    });
  },
  apply(target: string, type: string, signal?: AbortSignal) {
    return post<WithEditState<ApplyResult>>("/types/apply", { target, type }, signal);
  },
  autoStruct(fn: string, variable: string, signal?: AbortSignal) {
    return post<WithEditState<AutoStructResult>>("/types/auto-struct", { function: fn, variable }, signal);
  },
  /** Aperçu (`dryRun`) ou import d'un `.h` : `file` (multipart) ou texte C collé (`source`, JSON). */
  parseHeader(input: { file: File } | { source: string }, dryRun: boolean, signal?: AbortSignal) {
    const path = `/types/parse-header${dryRun ? "?dryRun=true" : ""}`;
    if ("file" in input) {
      const form = new FormData();
      form.set("file", input.file, input.file.name);
      return call<WithEditState<ParseHeaderResult>>(path, { method: "POST", body: form, signal });
    }
    return post<WithEditState<ParseHeaderResult>>(path, { source: input.source }, signal);
  },
  /** Type de base de la cible d'une application (G7, `docs/CONTRACT-function-attrs.md` § 2.2). */
  targetType(target: string, signal?: AbortSignal) {
    return call<{ path: string; name: string; kind: GhidraTypeKind; text: string; editable: boolean }>(
      `/types/target?target=${encodeURIComponent(target)}`,
      { signal },
    );
  },
  archives(signal?: AbortSignal) {
    return call<{ archives: GhidraArchive[] }>("/types/archives", { signal });
  },
  applyArchive(name: string, signal?: AbortSignal) {
    return post<WithEditState<{ name: string; imported: number }>>("/types/archives/apply", { name }, signal);
  },
};

/* ------------------------------------------------------------------ *
 * Rafraîchissement : toute écriture de type prévient l'arbre et le C.
 * ------------------------------------------------------------------ */

export const TYPES_CHANGED_EVENT = "uv:types-changed";

/** À appeler après chaque écriture réussie (define, remove, apply, auto-struct, import, archive). */
export function notifyTypesChanged(detail: { paths?: string[]; functions?: string[] } = {}): void {
  window.dispatchEvent(new CustomEvent(TYPES_CHANGED_EVENT, { detail }));
}

/** Abonnement ; renvoie la fonction de désabonnement. */
export function onTypesChanged(listener: (detail: { paths?: string[]; functions?: string[] }) => void): () => void {
  const handler = (event: Event) => listener((event as CustomEvent).detail ?? {});
  window.addEventListener(TYPES_CHANGED_EVENT, handler);
  return () => window.removeEventListener(TYPES_CHANGED_EVENT, handler);
}

/** Glisser-déposer d'un type depuis l'arbre : `dataTransfer.setData(TYPE_DRAG_MIME, path)`. */
export const TYPE_DRAG_MIME = "application/x-uv-type";
