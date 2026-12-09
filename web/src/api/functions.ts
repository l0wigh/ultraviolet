/**
 * Liste des fonctions du projet ouvert, sans le relais du daemon : elle vient de
 * `GET /api/uv/index/functions`, que le service sert pour rizin **et** Ghidra
 * (même logique que l'ancienne source daemon, sortie de `daemon.ts`).
 */
import { fetchFunctions } from "./reads";
import type { FunctionSummary } from "./types";

/** Statut 202 : l'index est encore en construction, l'UI peut réessayer. */
export class IndexBuildingError extends Error {
  readonly status = 202;

  constructor(message = "The function index is still building") {
    super(message);
    this.name = "IndexBuildingError";
  }
}

export async function listFunctions(signal?: AbortSignal): Promise<FunctionSummary[]> {
  const indexed = await fetchFunctions(signal);
  if (!indexed.ready) throw new IndexBuildingError();
  const functions: FunctionSummary[] = indexed.value.map((entry) => ({
    id: entry.id,
    name: entry.name,
    address: entry.address,
    size: entry.size ?? 0,
    kind: entry.id.includes(":Code_") ? "function" : "imported",
    ...(entry.relayOf ? { relayOf: entry.relayOf } : {}),
  }));
  if (functions.length === 0) throw new Error("/api/uv/index/functions: no function returned");
  return functions;
}

/** Source attendue par `useFunctions` : une seule liste, pas de statut moteur. */
export const serviceFunctionsSource = { listFunctions };
