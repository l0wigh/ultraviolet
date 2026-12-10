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
 *  - les cibles hors de la vue, ou qui ne se résolvent pas en ligne visible
 *    (zone masquée, indice hors de la liste), partent dans `external` : un stub
 *    ↗/↘, **jamais** une flèche tronquée ;
 *  - un saut vers sa propre ligne (`jmp $`) part dans `loops` : la gouttière le
 *    dessine en petite boucle en C, il prend un couloir comme les autres.
 *
 * Ordre de sortie : **`from` croissant** (stable, c'est l'ordre de dessin).
 *
 * La **géométrie** (`arrowGeometry`) est ici aussi, pure : la gouttière ne fait
 * que dessiner, et les tests vérifient le tracé sans passer par le DOM.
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

/** Saut vers sa propre ligne : boucle en C, sans « vers » ni « depuis » distincts. */
export interface SelfLoop {
  /** Indice visuel de la ligne. */
  row: number;
  address: string;
  kind: Extract<BranchKind, "jump" | "cjump">;
  lane: number;
  overflow: boolean;
}

export interface ArrowLayout {
  arrows: JumpArrow[];
  external: ExternalJump[];
  lanes: number;
  /** Sauts vers leur propre ligne. */
  loops: SelfLoop[];
}

/**
 * @param rowOf indice de **ligne visuelle** d'une adresse (V3 insère des
 *   labels et des séparateurs : les flèches doivent viser l'instruction, pas
 *   son label). Identité par défaut.
 * @param rowCount nombre de lignes visuelles : un indice qui n'y tient pas
 *   (cible masquée, repliée) est une cible non résolue, donc un stub.
 */
export function layoutArrows(
  lines: AsmLine[],
  maxLanes = 8,
  rowOf: (address: string) => number = (address) => lines.findIndex((line) => line.address === address),
  rowCount?: number,
): ArrowLayout {
  const known = new Set(lines.map((line) => line.address));
  const resolved = (row: number) => Number.isInteger(row) && row >= 0 && (rowCount === undefined || row < rowCount);
  type Pending = Omit<JumpArrow, "lane" | "overflow">;
  const pending: Pending[] = [];
  const external: ExternalJump[] = [];
  for (const line of lines) {
    if ((line.kind !== "jump" && line.kind !== "cjump") || !line.target) continue;
    const from = rowOf(line.address);
    const to = rowOf(line.target);
    if (!resolved(from)) continue;
    if (!known.has(line.target) || !resolved(to)) {
      external.push({ from, fromAddress: line.address, target: line.target, kind: line.kind });
      continue;
    }
    pending.push({
      from,
      to,
      fromAddress: line.address,
      toAddress: line.target,
      kind: line.kind,
      backward: to < from,
    });
  }

  // courts d'abord (un saut sur place d'abord), puis ordre de la fonction :
  // les sauts courts prennent le couloir 0
  pending.sort(
    (a, b) => Math.abs(a.to - a.from) - Math.abs(b.to - b.from) || Math.min(a.from, a.to) - Math.min(b.from, b.to),
  );

  const occupied: [number, number][][] = [];
  const withLane = pending.map((arrow) => {
    const lo = Math.min(arrow.from, arrow.to);
    const hi = Math.max(arrow.from, arrow.to);
    let lane = occupied.findIndex((spans) => spans.every(([start, end]) => hi < start || lo > end));
    if (lane === -1) lane = occupied.length;
    const overflow = lane >= maxLanes;
    if (overflow) lane = maxLanes - 1;
    (occupied[lane] ??= []).push([lo, hi]);
    return { ...arrow, lane, overflow };
  });

  const arrows: JumpArrow[] = [];
  const loops: SelfLoop[] = [];
  for (const item of withLane) {
    if (item.from === item.to) {
      loops.push({ row: item.from, address: item.fromAddress, kind: item.kind, lane: item.lane, overflow: item.overflow });
    } else {
      arrows.push(item);
    }
  }
  arrows.sort((a, b) => a.from - b.from);
  loops.sort((a, b) => a.row - b.row);
  return {
    arrows,
    external,
    loops,
    lanes: withLane.reduce((max, arrow) => Math.max(max, arrow.lane + 1), 0),
  };
}

/** Sens d'un stub externe : la cible est avant (↗) ou après (↘) l'instruction, par adresse. */
export function externalDirection(fromAddress: string, target: string): "up" | "down" {
  const from = Number.parseInt(fromAddress.replace(/^0x/i, ""), 16);
  const to = Number.parseInt(target.replace(/^0x/i, ""), 16);
  return Number.isFinite(from) && Number.isFinite(to) && to < from ? "up" : "down";
}

// ---------------------------------------------------------------------------
// Géométrie (Direction A « Precision Chevrons »)
// ---------------------------------------------------------------------------

/** Largeur d'un couloir. */
export const LANE = 10;
/** Marge à gauche du couloir le plus éloigné. */
export const PAD_LEFT = 6;
/** Rayon des coins (`Q`, jamais `C` ni `S`). */
export const CORNER = 3.5;
/** Pointe fixe en px écran (`markerUnits="userSpaceOnUse"`) : ne grossit plus avec le trait. */
export const HEAD_W = 6;
export const HEAD_H = 7;
/** Écart entre la pointe et le bord droit de la gouttière. */
export const EDGE = 1;
/** Segment horizontal **visible** exigé entre le coin et la base de la pointe. */
export const MIN_RUN = 3;
/** Hauteur minimale du trajet vertical d'une flèche. */
export const MIN_STEM = 6;
/** Distance de l'origine (disque) au bord droit. */
export const ORIGIN_INSET = 3;
export const ORIGIN_R = 2;
export const ORIGIN_R_ACTIVE = 2.5;
/** Hauteur d'une boucle sur place : `y ± LOOP_H / 2`. */
export const LOOP_H = 12;
/** Distance du couloir 0 au bord droit : pointe + segment visible + coin, arrondie. */
export const LANE_INSET = Math.ceil(EDGE + HEAD_W + MIN_RUN + CORNER);

/** Largeur de la gouttière pour `lanes` couloirs (au moins un). */
export function gutterWidth(lanes: number): number {
  return PAD_LEFT + LANE_INSET + (Math.max(lanes, 1) - 1) * LANE;
}

/** Abscisse d'un couloir : le 0 est le plus proche du code. */
export function laneX(width: number, lane: number): number {
  return width - LANE_INSET - lane * LANE;
}

export interface ArrowGeometry {
  /** Tracé de la flèche : `M H Q V Q H`, coins arrondis. */
  d: string;
  /** Même tracé, sans les segments qui touchent la pointe et l'origine (sous-tracé du halo). */
  haloD: string;
  /** Longueur du trajet vertical rectiligne (entre les deux coins). */
  stem: number;
  /** Rayon effectif des coins. */
  corner: number;
  /** Segment horizontal visible entre le dernier coin et la base de la pointe. */
  run: number;
  /** Boîte de la pointe, en px. */
  head: { x0: number; x1: number; y0: number; y1: number };
  /** Disque d'origine. */
  origin: { cx: number; cy: number };
}

/**
 * Tracé orthogonal d'une flèche de `fromY` à `toY`, dans le couloir d'abscisse `x`
 * (`laneX(width, lane)`).
 *
 * Garanties (testées) : trajet vertical d'au moins `MIN_STEM` quand les deux
 * lignes sont à `2 * CORNER + MIN_STEM` px l'une de l'autre ou plus (c'est le cas
 * dès 20 px de ligne) ; segment horizontal d'au moins `MIN_RUN` entre le
 * coin et la pointe ; la pointe reste à droite du trait vertical.
 */
export function arrowGeometry(width: number, x: number, fromY: number, toY: number): ArrowGeometry {
  const dy = toY - fromY;
  const sign = dy >= 0 ? 1 : -1;
  const corner = Math.max(0, Math.min(CORNER, (Math.abs(dy) - MIN_STEM) / 2));
  const startX = width - ORIGIN_INSET;
  // le tracé s'arrête dans la pointe : `refX` du marqueur la place `HEAD_W - 3` px plus loin
  const tipX = width - EDGE;
  const endX = tipX - HEAD_W / 2;
  const d =
    corner > 0
      ? [
          `M ${startX} ${fromY}`,
          `H ${x + corner}`,
          `Q ${x} ${fromY} ${x} ${fromY + sign * corner}`,
          `V ${toY - sign * corner}`,
          `Q ${x} ${toY} ${x + corner} ${toY}`,
          `H ${endX}`,
        ].join(" ")
      : `M ${startX} ${fromY} H ${x} V ${toY} H ${endX}`;
  const haloEnd = width - LANE_INSET + CORNER + 1;
  const haloD =
    corner > 0
      ? [
          `M ${haloEnd} ${fromY}`,
          `H ${x + corner}`,
          `Q ${x} ${fromY} ${x} ${fromY + sign * corner}`,
          `V ${toY - sign * corner}`,
          `Q ${x} ${toY} ${x + corner} ${toY}`,
          `H ${haloEnd}`,
        ].join(" ")
      : `M ${haloEnd} ${fromY} H ${x} V ${toY} H ${haloEnd}`;
  return {
    d,
    haloD,
    stem: Math.abs(dy) - 2 * corner,
    corner,
    run: tipX - HEAD_W - (x + corner),
    head: { x0: tipX - HEAD_W, x1: tipX, y0: toY - HEAD_H / 2, y1: toY + HEAD_H / 2 },
    origin: { cx: startX, cy: fromY },
  };
}

/** Boucle en C d'un saut sur place : de `y - LOOP_H / 2` à `y + LOOP_H / 2`. */
export function loopGeometry(width: number, x: number, y: number): ArrowGeometry {
  return arrowGeometry(width, x, y - LOOP_H / 2, y + LOOP_H / 2);
}
