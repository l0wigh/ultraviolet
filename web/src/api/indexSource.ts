/**
 * Source des lectures indexées : soit le service (`/api/uv/*`), soit les
 * échantillons embarqués en mode démo.
 *
 * L'interface ne connaît que cette interface : les panneaux (Functions, Imports,
 * Strings, recherche, Called by) sont identiques dans les deux modes.
 */
import {
  fetchFunctions,
  fetchImports,
  fetchStrings,
  fetchXrefs,
  searchCode,
  type SearchPayload,
} from "./reads";
import type {
  FunctionEntry,
  FunctionSummary,
  ImportEntry,
  IndexStatus,
  Indexed,
  SearchHit,
  StringEntry,
  XrefEntry,
} from "./types";

export interface IndexSource {
  functions(signal?: AbortSignal): Promise<Indexed<FunctionEntry[]>>;
  imports(signal?: AbortSignal): Promise<Indexed<ImportEntry[]>>;
  strings(signal?: AbortSignal): Promise<Indexed<StringEntry[]>>;
  xrefs(target: string, signal?: AbortSignal): Promise<Indexed<XrefEntry[]>>;
  search(query: string, limit: number, signal?: AbortSignal): Promise<Indexed<SearchPayload>>;
}

/** Source réelle : le service local. */
export const serviceIndexSource: IndexSource = {
  functions: fetchFunctions,
  imports: fetchImports,
  strings: fetchStrings,
  xrefs: fetchXrefs,
  search: searchCode,
};

/** Mode démo : tout est déjà « prêt » (aucune indexation à attendre). */
export function makeReady<T>(value: T): Indexed<T> {
  return { ready: true, epoch: 0, value };
}

export function buildingStatus(epoch: number, done: number, total: number): IndexStatus {
  return { epoch, state: "building", done, total };
}

export type { SearchHit };

/** Mode démo : index figé des échantillons embarqués. */
export function samplesIndexSource(samples: {
  functions(signal?: AbortSignal): Promise<Indexed<FunctionSummary[]>>;
  imports(signal?: AbortSignal): Promise<Indexed<ImportEntry[]>>;
  strings(signal?: AbortSignal): Promise<Indexed<StringEntry[]>>;
  xrefs(target: string, signal?: AbortSignal): Promise<Indexed<XrefEntry[]>>;
  search(query: string, limit: number, signal?: AbortSignal): Promise<Indexed<SearchPayload>>;
}): IndexSource {
  return {
    functions: async (signal) => {
      const result = await samples.functions(signal);
      if (!result.ready) return result;
      return {
        ready: true,
        epoch: 0,
        value: result.value.map((fn) => ({ id: fn.id, address: fn.address, name: fn.name, size: fn.size })),
      };
    },
    imports: samples.imports,
    strings: samples.strings,
    xrefs: samples.xrefs,
    search: samples.search,
  };
}
