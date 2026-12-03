/**
 * Aperçu au survol d'une cible de saut (façon hint d'IDA) : les 8 premières
 * instructions à partir de l'adresse visée.
 *
 * Rien de nouveau côté service : une cible interne se lit dans les
 * instructions déjà chargées, une cible externe réutilise le listing linéaire
 * existant (`/disasm/linear`).
 */
import type { AsmLine } from "./branch";

export interface PreviewLine {
  address: string;
  text: string;
}

/** Nombre d'instructions montrées. */
export const PREVIEW_LINES = 8;

/** Délai avant d'afficher (un survol de passage ne déclenche rien). */
export const PREVIEW_DELAY_MS = 400;

/**
 * Aperçu pris dans les instructions déjà rendues.
 * `null` : la cible n'est pas dans cette vue, il faut la charger.
 */
export function previewFromLines(address: string, lines: AsmLine[], textOf: (line: AsmLine) => string): PreviewLine[] | null {
  const index = lines.findIndex((line) => line.address === address);
  if (index < 0) return null;
  return lines.slice(index, index + PREVIEW_LINES).map((line) => ({ address: line.address, text: textOf(line) }));
}
