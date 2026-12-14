/**
 * Client du décompileur avancé Ghidra (bloc G8, `docs/CONTRACT-decompiler-advanced.md`).
 *
 * Partagé par le panneau d'options, le menu de constante, les menus variable / appel et le slice.
 * Les éditions passent par `POST /api/uv/edits` (journal, undo/redo).
 */
import { API_BASE } from "./service";
import type { EditState } from "./types";

export type Simplification = "decompile" | "normalize" | "register" | "param-id" | "firstpass";
export type CommentStyle = "cpp" | "c";

export interface DecompilerOptions {
  simplification: Simplification;
  showCasts: boolean;
  eliminateUnreachable: boolean;
  respectReadonly: boolean;
  maxInstructions: number;
  commentStyle: CommentStyle;
}

export const SIMPLIFICATIONS: readonly Simplification[] = ["decompile", "normalize", "register", "param-id", "firstpass"];

export interface DecompilerOptionsBody {
  options: DecompilerOptions;
  defaults: DecompilerOptions;
  limits: { maxInstructions: { min: number; max: number } };
}

export type DecompilerEditAction = "convert" | "equate" | "split-var" | "merge-vars" | "call-override";

/** `hex | dec | oct | bin | char | default | enum:<type>`. */
export type ConvertFormat = string;

export interface DecompilerEditResult extends Partial<EditState> {
  action: DecompilerEditAction;
  target: string;
  before: string;
  after: string;
}

export type SliceDirection = "forward" | "backward";

export interface SliceBody {
  function: string;
  token: string;
  direction: SliceDirection;
  tokens: string[];
  count: number;
}

export class GhidraDecompilerError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "GhidraDecompilerError";
  }
}

async function toError(response: Response): Promise<GhidraDecompilerError> {
  const fallback = `http-${response.status}`;
  try {
    const body = (await response.json()) as { error?: { code?: unknown; message?: unknown } };
    const error = body?.error ?? {};
    return new GhidraDecompilerError(
      response.status,
      typeof error.code === "string" ? error.code : fallback,
      typeof error.message === "string" ? error.message : `Request failed with status ${response.status}`,
    );
  } catch {
    return new GhidraDecompilerError(response.status, fallback, `Request failed with status ${response.status}`);
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, init);
  if (!response.ok) throw await toError(response);
  return (await response.json()) as T;
}

const JSON_HEADERS = { "Content-Type": "application/json" } as const;

/** Cible d'un opérande : `/address/0x401234/operand/1` (`-1` : l'opérande qui porte la constante). */
export function operandTarget(address: string, operandIndex = -1): string {
  return `/address/${address}/operand/${operandIndex}`;
}

export const ghidraDecompiler = {
  options(signal?: AbortSignal): Promise<DecompilerOptionsBody> {
    return call<DecompilerOptionsBody>("/decompiler/options", { signal });
  },
  setOptions(options: Partial<DecompilerOptions>, signal?: AbortSignal): Promise<DecompilerOptionsBody> {
    return call<DecompilerOptionsBody>("/decompiler/options", {
      method: "PUT",
      headers: JSON_HEADERS,
      body: JSON.stringify({ options }),
      signal,
    });
  },
  resetOptions(signal?: AbortSignal): Promise<DecompilerOptionsBody> {
    return call<DecompilerOptionsBody>("/decompiler/options", {
      method: "PUT",
      headers: JSON_HEADERS,
      body: JSON.stringify({ reset: true }),
      signal,
    });
  },
  /** Édition journalisée : voir le tableau 2.2 du contrat pour `target` / `value` / `token` / `constant`. */
  edit(
    body: { action: DecompilerEditAction; target: string; value: string; token?: string; constant?: string },
    signal?: AbortSignal,
  ): Promise<DecompilerEditResult> {
    return call<DecompilerEditResult>("/edits", {
      method: "POST",
      headers: JSON_HEADERS,
      body: JSON.stringify(body),
      signal,
    });
  },
  slice(fn: string, token: string, direction: SliceDirection, signal?: AbortSignal): Promise<SliceBody> {
    const query = new URLSearchParams({ function: fn, token, direction });
    return call<SliceBody>(`/decompile/slice?${query.toString()}`, { signal });
  },
};

/** Une édition ou un changement d'options a modifié le C : les vues le rechargent. */
export const DECOMPILER_CHANGED_EVENT = "uv:decompiler-changed";

export function notifyDecompilerChanged(): void {
  if (typeof window !== "undefined") window.dispatchEvent(new CustomEvent(DECOMPILER_CHANGED_EVENT));
}
