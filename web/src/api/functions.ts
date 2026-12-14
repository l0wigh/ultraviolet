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

/**
 * Identifiant d'une fonction définie : `/function/0x<adresse>:<espace>` où l'espace est celui du
 * langage (`Code_x86_64` pour Rizin, `ram` pour Ghidra, `mem`… selon l'architecture). Tout le reste
 * (`/dynamic-function/…`, adresse sans espace) est un import.
 */
export function isFunctionId(id: string): boolean {
  return /^\/function\/0x[0-9a-f]+:[^/:\s]+$/i.test(id);
}

export async function listFunctions(signal?: AbortSignal): Promise<FunctionSummary[]> {
  return (await readFunctions(signal)).functions;
}

/** Liste + epoch de l'index (l'epoch sert de jeton de cache aux vues). */
export async function readFunctions(signal?: AbortSignal): Promise<{ epoch: number; functions: FunctionSummary[] }> {
  const indexed = await fetchFunctions(signal);
  if (!indexed.ready) throw new IndexBuildingError();
  const functions: FunctionSummary[] = indexed.value.map((entry) => ({
    id: entry.id,
    name: entry.name,
    address: entry.address,
    size: entry.size ?? 0,
    kind: isFunctionId(entry.id) ? "function" : "imported",
    ...(entry.relayOf ? { relayOf: entry.relayOf } : {}),
  }));
  if (functions.length === 0) throw new Error("/api/uv/index/functions: no function returned");
  return { epoch: indexed.epoch, functions };
}

/** Source attendue par `useFunctions` : une seule liste, pas de statut moteur. */
export const serviceFunctionsSource = { listFunctions };
