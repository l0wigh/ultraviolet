/**
 * Liste des fonctions du projet ouvert, **sans le relais du daemon** : elle vient
 * de l'index du service (`GET /api/uv/index/functions`), qui répond pour rizin
 * comme pour Ghidra et reste immédiat une fois la lecture faite.
 */
import { serviceIndexSource } from "./indexSource";
import type { FunctionSummary } from "./types";

export const serviceFunctionsSource: { listFunctions: (signal?: AbortSignal) => Promise<FunctionSummary[]> } = {
  listFunctions: async (signal) => {
    const page = await serviceIndexSource.functions(signal);
    // index en cours : on rend la liste vide et l'appelant réessaiera (l'édition
    // d'un nom relance `reload()`), jamais une erreur
    if (!page.ready) return [];
    return page.value.map((entry) => ({
      id: entry.id,
      name: entry.name,
      address: entry.address,
      size: entry.size ?? 0,
      kind: "function" as const,
    }));
  },
};
