/**
 * Navigation : appels sortants, arbre d'appels, noms, exports et segments.
 *
 * Ces routes lisent l'index de lecture (ou les en-têtes du binaire) : elles ne
 * passent pas par le moteur d'artefacts.
 */
import { API_BASE, ServiceError } from "./service";
import type {
  CallGraph,
  ExportsPayload,
  NamesPayload,
  SegmentsPayload,
  XrefsFrom,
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

async function json<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, { signal });
  if (response.status === 202) {
    // index en construction : l'appelant réessaie (le service répond `202`)
    throw new ServiceError(202, "index-building", "The index is still being built");
  }
  if (!response.ok) throw await toError(response);
  return (await response.json()) as T;
}

export interface NavSource {
  xrefsFrom(functionId: string, signal?: AbortSignal): Promise<XrefsFrom>;
  callGraph(functionId: string, direction: "callers" | "callees", depth: number, signal?: AbortSignal): Promise<CallGraph>;
  names(signal?: AbortSignal): Promise<NamesPayload>;
  exports(signal?: AbortSignal): Promise<ExportsPayload>;
  segments(signal?: AbortSignal): Promise<SegmentsPayload>;
}

export const serviceNavSource: NavSource = {
  xrefsFrom: (functionId, signal) =>
    json<XrefsFrom>(`/xrefs/from?function=${encodeURIComponent(functionId)}`, signal),
  callGraph: (functionId, direction, depth, signal) =>
    json<CallGraph>(
      `/callgraph?function=${encodeURIComponent(functionId)}&direction=${direction}&depth=${depth}`,
      signal,
    ),
  names: (signal) => json<NamesPayload>("/index/names", signal),
  exports: (signal) => json<ExportsPayload>("/index/exports", signal),
  segments: (signal) => json<SegmentsPayload>("/index/segments", signal),
};
