/**
 * Relais PLT : les fonctions qui ne font que transmettre à un import
 * (`free_2` → `free`). Le service les marque avec `relayOf`.
 *
 * Règle d'affichage : masqués par défaut, sauf si l'utilisateur les a renommés
 * (le nom ne suit alors plus la convention `<import>_<n>`). La case
 * « Show PLT stubs » les rend tous visibles.
 */

/** Nom par défaut d'un relais : `<import>_<n>` (`strlen_2`, `free_3`). */
export function isDefaultStubName(name: string, relayOf: string): boolean {
  const target = relayOf.split("/").pop() ?? "";
  if (target.length === 0) return false;
  return new RegExp(`^${target.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}_\\d+$`).test(name);
}

/** Nom de l'import relayé, pour la mention « → free (import) ». */
export function relayTargetName(relayOf: string): string {
  return relayOf.split("/").pop() ?? relayOf;
}

/** Ce relais est-il masqué (non renommé et case décochée) ? */
export function isHiddenRelay(
  entry: { name: string; relayOf?: string; renamed?: boolean },
  showStubs: boolean,
): boolean {
  if (!entry.relayOf) return false;
  if (showStubs) return false;
  if (entry.renamed) return false;
  return isDefaultStubName(entry.name, entry.relayOf);
}

/** Suffixe affiché quand un relais est visible. */
export function relaySuffix(relayOf: string): string {
  return `→ ${relayTargetName(relayOf)} (import)`;
}
