/**
 * Liste **unique** des lignes visuelles de la vue ASM.
 *
 * C'est la source commune du rendu, de la gouttière et du défilement : sans
 * elle, insérer un label décale les flèches et la sélection (`index * 20 px`).
 * Les labels existants des moteurs priment sur un `loc_…` calculé.
 */
import type { AsmLine } from "./branch";
import type { BlockInfo } from "./block-labels";
import type { LineComments } from "../api/ghidra-symbols";

export type VisualRow =
  | { type: "blank"; key: string }
  | { type: "label"; key: string; address: string; label: string; info: BlockInfo; user?: boolean }
  /** G9 : une ligne de commentaire `plate` / `pre` / `post` (une ligne visuelle par ligne de texte). */
  | { type: "comment"; key: string; address: string; kind: "plate" | "pre" | "post"; text: string; first: boolean; last: boolean }
  | { type: "insn"; key: string; address: string; index: number }
  | { type: "sep"; key: string; after: string };

/**
 * @param labelOf label fourni par le moteur pour cette adresse (`CodeInstruction.label`,
 *   `asm.label` du PTML l'ancien moteur) ; s'il existe, on n'ajoute pas de `loc_…`.
 */
export function visualRows(
  lines: AsmLine[],
  info: Map<string, BlockInfo>,
  labelOf: (address: string) => string | null = () => null,
  extras: {
    /** G9 : commentaires de la ligne ; `plate` / `pre` au-dessus, `post` au-dessous. */
    commentsOf?: (address: string) => LineComments | undefined;
    /** G9 : le label du moteur (label utilisateur Ghidra) a sa propre ligne, au lieu de laisser la place à `loc_…`. */
    userLabels?: boolean;
  } = {},
): VisualRow[] {
  const rows: VisualRow[] = [];
  const commentRows = (address: string, kind: "plate" | "pre" | "post", text: string | undefined) => {
    if (!text) return [];
    const parts = text.split(/\r?\n/);
    return parts.map(
      (part, at): VisualRow => ({
        type: "comment",
        key: `comment:${kind}:${address}:${at}`,
        address,
        kind,
        text: part,
        first: at === 0,
        last: at === parts.length - 1,
      }),
    );
  };
  lines.forEach((line, index) => {
    const block = info.get(line.address) ?? null;
    const comments = extras.commentsOf?.(line.address);
    const userLabel = extras.userLabels ? labelOf(line.address) : null;
    if (userLabel) {
      rows.push({ type: "blank", key: `blank:${line.address}` });
      rows.push(...commentRows(line.address, "plate", comments?.plate));
      rows.push({
        type: "label",
        key: `label:${line.address}`,
        address: line.address,
        label: userLabel,
        info: block ?? { label: userLabel, xrefs: [], endsBlock: false },
        user: true,
      });
    } else if (block?.label && !labelOf(line.address)) {
      rows.push({ type: "blank", key: `blank:${line.address}` });
      rows.push(...commentRows(line.address, "plate", comments?.plate));
      rows.push({ type: "label", key: `label:${line.address}`, address: line.address, label: block.label, info: block });
    } else {
      rows.push(...commentRows(line.address, "plate", comments?.plate));
    }
    rows.push(...commentRows(line.address, "pre", comments?.pre));
    rows.push({ type: "insn", key: `insn:${line.address}`, address: line.address, index });
    rows.push(...commentRows(line.address, "post", comments?.post));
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
