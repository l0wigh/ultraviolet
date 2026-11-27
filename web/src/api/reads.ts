/**
 * Lectures indexées du service (`/api/uv/index/*`, `xrefs`, `search`).
 *
 * Le service répond `202 { status }` tant que l'index de l'epoch courante se
 * construit : ces fonctions renvoient un résultat discriminé (`ready`) et
 * laissent l'appelant décider de réessayer (`useIndex` le fait toutes les ~1 s).
 * Aucune de ces routes n'est une requête d'artefact : elles ne passent pas par
 * la file du moteur, mais on évite de les lancer en rafale.
 */
import { API_BASE, ServiceError } from "./service";
import type {
  FunctionEntry,
  ImportEntry,
  IndexStatus,
  Indexed,
  SearchHit,
  StringEntry,
  XrefEntry,
} from "./types";

async function toError(response: Response): Promise<ServiceError> {
  const fallback = `http-${response.status}`;
  try {
    const body = (await response.json()) as { error?: { code?: string; message?: string } };
    return new ServiceError(
      response.status,
      body?.error?.code ?? fallback,
      body?.error?.message ?? `Request failed with status ${response.status}`,
    );
  } catch {
    return new ServiceError(response.status, fallback, `Request failed with status ${response.status}`);
  }
}

/** Lit une réponse `202` (index en construction) ou la charge sous `key`. */
async function readKeyed<T>(path: string, key: string, signal?: AbortSignal): Promise<Indexed<T>> {
  const response = await fetch(`${API_BASE}${path}`, { signal });
  if (response.status === 202) {
    const body = (await response.json()) as { status: IndexStatus };
    return { ready: false, status: body.status };
  }
  if (!response.ok) throw await toError(response);
  const body = (await response.json()) as { epoch: number } & Record<string, unknown>;
  return { ready: true, epoch: body.epoch, value: body[key] as T };
}

export function fetchIndexStatus(signal?: AbortSignal): Promise<IndexStatus> {
  return fetch(`${API_BASE}/index/status`, { signal }).then(async (response) => {
    if (!response.ok) throw await toError(response);
    return (await response.json()) as IndexStatus;
  });
}

export const fetchFunctions = (signal?: AbortSignal) =>
  readKeyed<FunctionEntry[]>("/index/functions", "functions", signal);

export const fetchImports = (signal?: AbortSignal) =>
  readKeyed<ImportEntry[]>("/index/imports", "imports", signal);

export const fetchStrings = (signal?: AbortSignal) =>
  readKeyed<StringEntry[]>("/index/strings", "strings", signal);

export const fetchXrefs = (target: string, signal?: AbortSignal) =>
  readKeyed<XrefEntry[]>(`/xrefs?target=${encodeURIComponent(target)}`, "callers", signal);

export interface SearchPayload {
  results: SearchHit[];
  truncated: boolean;
}

export type IndexedSearch =
  | { ready: true; epoch: number; value: SearchPayload }
  | { ready: false; status: IndexStatus };

/** `GET /api/uv/search` — le drapeau `truncated` accompagne les résultats. */
export async function searchCode(query: string, limit = 200, signal?: AbortSignal): Promise<IndexedSearch> {
  const response = await fetch(`${API_BASE}/search?q=${encodeURIComponent(query)}&limit=${limit}`, { signal });
  if (response.status === 202) {
    const body = (await response.json()) as { status: IndexStatus };
    return { ready: false, status: body.status };
  }
  if (!response.ok) throw await toError(response);
  const body = (await response.json()) as { epoch: number; results: SearchHit[]; truncated: boolean };
  return { ready: true, epoch: body.epoch, value: { results: body.results, truncated: body.truncated } };
}
