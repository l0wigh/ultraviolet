/**
 * Client des attributs de fonction et du frame de pile Ghidra (bloc G7, `docs/CONTRACT-function-attrs.md`).
 *
 * Partagé par le panneau Function et le menu contextuel. Les écritures d'attributs passent par
 * `POST /api/uv/edits` (journal, undo/redo) ; celles du frame par `POST /api/uv/functions/<id>/frame`.
 */
import { API_BASE } from "./service";
import type { EditState } from "./types";

export interface GhidraFunctionInfo {
  address: string;
  name: string;
  callingConvention: string;
  callingConventions: string[];
  noReturn: boolean;
  inline: boolean;
  varArgs: boolean;
  isThunk: boolean;
  signature: string;
}

export interface FrameVariable {
  offset: number;
  name: string;
  type: string;
  size: number;
  kind: "param" | "local";
  comment?: string;
}

export interface FrameBody {
  address: string;
  name: string;
  frame: {
    localSize: number;
    parameterSize: number;
    parameterOffset: number;
    returnAddressOffset: number;
    growsNegative: boolean;
  };
  variables: FrameVariable[];
}

export type FunctionAttributeAction = "set-cc" | "noreturn" | "clear-noreturn" | "inline" | "varargs";
export type FrameAction = "rename" | "retype" | "create" | "delete";

export interface FrameEditBody {
  action: FrameAction;
  offset: number;
  name?: string;
  type?: string;
}

export interface FrameEditResult extends Partial<EditState> {
  action: FrameAction;
  offset: number;
  before: FrameVariable | null;
  after: FrameVariable | null;
  frame: FrameBody;
}

export interface AttributeEditResult extends Partial<EditState> {
  action: FunctionAttributeAction;
  target: string;
  before: string;
  after: string;
}

export interface TargetType {
  path: string;
  name: string;
  kind: string;
  text: string;
  editable: boolean;
}

export class GhidraFunctionError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "GhidraFunctionError";
  }
}

async function toError(response: Response): Promise<GhidraFunctionError> {
  const fallback = `http-${response.status}`;
  try {
    const body = (await response.json()) as { error?: { code?: unknown; message?: unknown } };
    const error = body?.error ?? {};
    return new GhidraFunctionError(
      response.status,
      typeof error.code === "string" ? error.code : fallback,
      typeof error.message === "string" ? error.message : `Request failed with status ${response.status}`,
    );
  } catch {
    return new GhidraFunctionError(response.status, fallback, `Request failed with status ${response.status}`);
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

/** `/function/0x406920:ram` ou `0x406920` → segment d'URL (`encodeURIComponent` de ce que le contrat accepte). */
export function functionIdUrl(id: string): string {
  return encodeURIComponent(id);
}

/** Entrée de fonction (`0x406920`) d'une cible `/function/0x406920[:ram][/…]` ou `/address/0x406920`. */
export function functionEntryOf(target: string): string | null {
  const match = /^\/(?:function|address)\/(0x[0-9a-fA-F]+)(?::[A-Za-z0-9_]+)?$/.exec(target);
  return match ? match[1]! : null;
}

export const ghidraFunction = {
  attributes(id: string, signal?: AbortSignal): Promise<GhidraFunctionInfo> {
    return call<GhidraFunctionInfo>(`/functions/${functionIdUrl(id)}/attributes`, { signal });
  },
  frame(id: string, signal?: AbortSignal): Promise<FrameBody> {
    return call<FrameBody>(`/functions/${functionIdUrl(id)}/frame`, { signal });
  },
  frameEdit(id: string, body: FrameEditBody, signal?: AbortSignal): Promise<FrameEditResult> {
    return post<FrameEditResult>(`/functions/${functionIdUrl(id)}/frame`, body, signal);
  },
  /** `set-cc` (value = nom), `noreturn` / `clear-noreturn` (value = ""), `inline` / `varargs` (value = "true" | "false"). */
  set(action: FunctionAttributeAction, target: string, value: string, signal?: AbortSignal): Promise<AttributeEditResult> {
    return post<AttributeEditResult>("/edits", { action, target, value }, signal);
  },
};

/* ------------------------------------------------------------------ *
 * Rafraîchissement : toute écriture d'attribut ou de frame prévient le C.
 * ------------------------------------------------------------------ */
export const FUNCTION_CHANGED_EVENT = "uv:function-changed";

export function notifyFunctionChanged(): void {
  if (typeof window !== "undefined") window.dispatchEvent(new CustomEvent(FUNCTION_CHANGED_EVENT));
}
