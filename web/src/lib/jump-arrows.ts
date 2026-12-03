/**
 * Flèches de saut (façon IDA / OllyDbg) : placement en couloirs.
 *
 * Pur, sans DOM : des indices de ligne en entrée, des couloirs en sortie. La
 * gouttière (`components/JumpArrowGutter.tsx`) ne fait que dessiner.
 *
 * Règles :
 *  - une flèche par saut (`jump`/`cjump`) dont la cible est dans la vue ;
 *  - **couloir 0 = le plus proche du code**, et les sauts les plus courts y
 *    sont placés d'abord (règle IDA : les sauts courts restent près du texte) ;
 *  - deux flèches ne partagent un couloir que si leurs intervalles de lignes ne
 *    se chevauchent pas ;
 *  - au-delà de `maxLanes`, la flèche tombe dans le dernier couloir avec
 *    `overflow` (dessinée en pointillé) ;
 *  - les cibles hors de la vue partent dans `external` (simple talon ↗).
 *
 * Ordre de sortie : **`from` croissant** (stable, c'est l'ordre de dessin).
 */
import type { AsmLine, BranchKind } from "./branch";

export interface JumpArrow {
  /** Indices **visuels** des extrémités (labels et séparateurs compris). */
  from: number;
  to: number;
  /** Adresses des extrémités, pour l'affichage et le clic. */
  fromAddress: string;
  toAddress: string;
  kind: Extract<BranchKind, "jump" | "cjump">;
  lane: number;
  backward: boolean;
  overflow: boolean;
}

export interface ExternalJump {
  /** Indice visuel de la ligne qui saute. */
  from: number;
  fromAddress: string;
  target: string;
  kind: Extract<BranchKind, "jump" | "cjump">;
}

export interface ArrowLayout {
  arrows: JumpArrow[];
  external: ExternalJump[];
  lanes: number;
}

/**
 * @param rowOf indice de **ligne visuelle** d'une adresse (V3 insère des
 *   labels et des séparateurs : les flèches doivent viser l'instruction, pas
 *   son label). Identité par défaut.
 */
export function layoutArrows(
  lines: AsmLine[],
  maxLanes = 8,
  rowOf: (address: string) => number = (address) => lines.findIndex((line) => line.address === address),
): ArrowLayout {
  const known = new Set(lines.map((line) => line.address));
  const pending: Omit<JumpArrow, "lane" | "overflow">[] = [];
  const external: ExternalJump[] = [];
  for (const line of lines) {
    if ((line.kind !== "jump" && line.kind !== "cjump") || !line.target) continue;
    const from = rowOf(line.address);
    const to = rowOf(line.target);
    if (from < 0) continue;
    if (!known.has(line.target) || to < 0) {
      external.push({ from, fromAddress: line.address, target: line.target, kind: line.kind });
      continue;
    }
    if (to === from) continue;
    pending.push({
      from,
      to,
      fromAddress: line.address,
      toAddress: line.target,
      kind: line.kind,
      backward: to < from,
    });
  }

  // courts d'abord, puis ordre de la fonction : les sauts courts prennent le couloir 0
  pending.sort(
    (a, b) => Math.abs(a.to - a.from) - Math.abs(b.to - b.from) || Math.min(a.from, a.to) - Math.min(b.from, b.to),
  );

  const occupied: [number, number][][] = [];
  const withLane: JumpArrow[] = pending.map((arrow) => {
    const lo = Math.min(arrow.from, arrow.to);
    const hi = Math.max(arrow.from, arrow.to);
    let lane = occupied.findIndex((spans) => spans.every(([start, end]) => hi < start || lo > end));
    if (lane === -1) lane = occupied.length;
    const overflow = lane >= maxLanes;
    if (overflow) lane = maxLanes - 1;
    (occupied[lane] ??= []).push([lo, hi]);
    return { ...arrow, lane, overflow };
  });

  withLane.sort((a, b) => a.from - b.from);
  return {
    arrows: withLane,
    external,
    lanes: withLane.reduce((max, arrow) => Math.max(max, arrow.lane + 1), 0),
  };
}
