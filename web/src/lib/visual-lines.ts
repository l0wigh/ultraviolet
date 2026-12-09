/**
 * Liste **unique** des lignes visuelles de la vue ASM.
 *
 * C'est la source commune du rendu, de la gouttière et du défilement : sans
 * elle, insérer un label décale les flèches et la sélection (`index * 20 px`).
 * Les labels existants des moteurs priment sur un `loc_…` calculé.
 */
import type { AsmLine } from "./branch";
import type { BlockInfo } from "./block-labels";

export type VisualRow =
  | { type: "blank"; key: string }
  | { type: "label"; key: string; address: string; label: string; info: BlockInfo }
  | { type: "insn"; key: string; address: string; index: number }
  | { type: "sep"; key: string; after: string };

/**
 * @param labelOf label fourni par le moteur pour cette adresse (`RzInstruction.label`,
 *   `asm.label` du PTML l'ancien moteur) ; s'il existe, on n'ajoute pas de `loc_…`.
 */
export function visualRows(
  lines: AsmLine[],
  info: Map<string, BlockInfo>,
  labelOf: (address: string) => string | null = () => null,
): VisualRow[] {
  const rows: VisualRow[] = [];
  lines.forEach((line, index) => {
    const block = info.get(line.address) ?? null;
    if (block?.label && !labelOf(line.address)) {
      rows.push({ type: "blank", key: `blank:${line.address}` });
      rows.push({ type: "label", key: `label:${line.address}`, address: line.address, label: block.label, info: block });
    }
    rows.push({ type: "insn", key: `insn:${line.address}`, address: line.address, index });
    if (block?.endsBlock) rows.push({ type: "sep", key: `sep:${line.address}`, after: line.address });
  });
  return rows;
}

/** Adresse → indice de **sa ligne d'instruction** dans la liste visuelle. */
export function rowIndex(rows: VisualRow[]): Map<string, number> {
  const map = new Map<string, number>();
  rows.forEach((row, index) => {
    if (row.type === "insn") map.set(row.address, index);
  });
  return map;
}

/** Indices des lignes visuelles (pour la hauteur du SVG). */
export function visualHeight(rows: VisualRow[], rowHeight: number): number {
  return rows.length * rowHeight;
}
