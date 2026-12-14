/**
 * Client de la recherche multi-modes Ghidra (bloc G10, `docs/CONTRACT-search.md`).
 *
 * Utilisé par le panneau Search (`Ctrl+Shift+F`). La recherche historique (palette `Ctrl+P`, `GET /search`) reste
 * dans `indexSource`.
 */
import { API_BASE } from "./service";

export type SearchMode = "bytes" | "instruction" | "scalar" | "text" | "strings";
export const SEARCH_MODES: readonly SearchMode[] = ["bytes", "instruction", "scalar", "text", "strings"];
export const SEARCH_MODE_LABELS: Record<SearchMode, string> = {
  bytes: "Bytes",
  instruction: "Instruction",
  scalar: "Scalar",
  text: "Text",
  strings: "Strings",
};
export type SearchEncoding = "ascii" | "utf8" | "utf16";
export type SearchResultKind = "bytes" | "instruction" | "scalar" | "c" | "comment" | "label" | "listing" | "string";

export interface SearchRequest {
  mode: SearchMode;
  query: string;
  regex?: boolean;
  base?: "hex" | "dec";
  minLength?: number;
  encoding?: SearchEncoding;
  referencedOnly?: boolean;
  limit?: number;
  cursor?: string;
}

export interface SearchResult {
  /** Adresse du service. */
  address: string;
  function: string;
  functionId?: string;
  preview: string;
  kind: SearchResultKind;
  match?: { start: number; length: number };
  line?: number;
}

export interface SearchResponse {
  mode: SearchMode;
  engine: "ghidra";
  query: string;
  results: SearchResult[];
  truncated: boolean;
  partial: boolean;
  decompiledDone?: number;
  decompiledTotal?: number;
  nextCursor?: string;
  total?: number;
}

export class GhidraSearchError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "GhidraSearchError";
  }
}

async function toError(response: Response): Promise<GhidraSearchError> {
  const fallback = `http-${response.status}`;
  try {
    const body = (await response.json()) as { error?: { code?: unknown; message?: unknown } };
    const error = body?.error ?? {};
    return new GhidraSearchError(
      response.status,
      typeof error.code === "string" ? error.code : fallback,
      typeof error.message === "string" ? error.message : `Request failed with status ${response.status}`,
    );
  } catch {
    return new GhidraSearchError(response.status, fallback, `Request failed with status ${response.status}`);
  }
}

export const ghidraSearch = {
  async run(request: SearchRequest, signal?: AbortSignal): Promise<SearchResponse> {
    const response = await fetch(`${API_BASE}/search`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(request),
      signal,
    });
    if (!response.ok) throw await toError(response);
    return (await response.json()) as SearchResponse;
  },
};

/**
 * Validation instantanée d'un motif d'octets (même règle que le service) : `null` si valide, sinon le message.
 * Jetons séparés par des espaces : `HH` ou `??`.
 */
export function validateBytePattern(query: string): string | null {
  const tokens = query.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return null;
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index]!;
    if (token === "??" || /^[0-9a-fA-F]{2}$/.test(token)) continue;
    if (/^[0-9a-fA-F?]+$/.test(token) && token.length % 2 === 1) {
      return `Invalid byte pattern "${query.trim()}": odd number of hex nibbles at token ${index + 1}`;
    }
    return `Invalid byte pattern "${query.trim()}": unexpected token "${token}" at token ${index + 1}`;
  }
  if (tokens.every((token) => token === "??")) return `Invalid byte pattern "${query.trim()}": all wildcards`;
  if (tokens.length > 256) return `Invalid byte pattern "${query.trim()}": longer than 256 bytes`;
  return null;
}

/** Entrée d'historique : `<mode>: <motif>` plus les options utiles pour rejouer la recherche. */
export interface SearchHistoryEntry {
  mode: SearchMode;
  query: string;
  regex?: boolean;
  base?: "hex" | "dec";
  minLength?: number;
  encoding?: SearchEncoding;
  referencedOnly?: boolean;
}
