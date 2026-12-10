/**
 * Gouttière des flèches de saut, à gauche de la colonne des adresses.
 *
 * Direction A « Precision Chevrons » :
 *  - tracé orthogonal arrondi (`Q`), un disque à l'origine, une pointe fixe de
 *    6×7 px (`markerUnits="userSpaceOnUse"`) : elle ne grossit plus quand le
 *    trait passe à 2 px ;
 *  - un halo `--color-island` sous chaque flèche creuse les croisements ;
 *  - repos 1.5 px, actif ou survolé 2 px, inactives à 0.35 quand une ligne est
 *    sélectionnée, débordement (`overflow`) en tirets `3 2` ;
 *  - un saut hors de la vue est un stub ↗/↘ orienté et coloré selon son type ;
 *    un saut sur place est une petite boucle en C. **Jamais** de pointe posée
 *    sur la ligne : la géométrie (`arrowGeometry`) garantit un trajet vertical
 *    lisible et un segment horizontal visible avant la pointe.
 *
 * Les deux vues ASM rendent **toutes** les lignes à hauteur fixe, donc
 * `y = index * rowHeight + rowHeight / 2` suffit : aucune mesure du DOM, aucune
 * virtualisation. La hauteur du SVG vaut exactement celle des lignes (testé) :
 * un padding vertical posé sur la gouttière décalerait les flèches.
 *
 * Aucune couleur en dur : tout passe par les tokens `--color-arrow-*` et
 * `--color-island` (`index.css`, thème sombre et clair).
 */
import { useMemo, useState, type ReactNode } from "react";
import type { AsmLine } from "../lib/branch";
import {
  arrowGeometry,
  externalDirection,
  gutterWidth,
  HEAD_H,
  HEAD_W,
  laneX,
  layoutArrows,
  loopGeometry,
  ORIGIN_R,
  ORIGIN_R_ACTIVE,
  type ArrowGeometry,
} from "../lib/jump-arrows";

/** Chemin orthogonal d'une flèche dans le couloir d'abscisse `x` (voir `arrowGeometry`). */
export function orthogonalPath(width: number, x: number, fromY: number, toY: number): string {
  return arrowGeometry(width, x, fromY, toY).d;
}

interface Props {
  lines: AsmLine[];
  /** Adresse de l'instruction sélectionnée (met ses flèches en avant). */
  selected: string | null;
  rowHeight: number;
  /**
   * Suit le saut : la cible devient l'instruction sélectionnée. `from` est
   * l'instruction qui saute (l'origine à retrouver avec Échap).
   */
  onFollow: (target: string, from: string) => void;
  /**
   * Indice de ligne **visuelle** d'une adresse : V3 insère des labels et des
   * séparateurs, les flèches doivent viser l'instruction et non son label.
   */
  rowOf?: (address: string) => number;
  /** Hauteur totale (lignes visuelles) ; par défaut `lines.length`. */
  rowCount?: number;
}

const TONES = ["cjump", "jump", "loop", "active"] as const;
type Tone = (typeof TONES)[number];

const REST_WIDTH = 1.5;
const ACTIVE_WIDTH = 2;
const DIMMED_OPACITY = 0.35;

interface Drawn {
  strokeWidth: number;
  opacity: number;
  dash: string | undefined;
  halo: ReactNode;
  origin: ReactNode;
}

export function JumpArrowGutter({ lines, selected, rowHeight, onFollow, rowOf, rowCount }: Props) {
  const total = rowCount ?? lines.length;
  const { arrows, external, loops, lanes } = useMemo(
    () => layoutArrows(lines, 8, rowOf ?? ((address) => lines.findIndex((line) => line.address === address)), total),
    [lines, rowOf, total],
  );
  const [hovered, setHovered] = useState<string | null>(null);
  const width = gutterWidth(lanes);
  const height = total * rowHeight;
  const visualOf = rowOf ?? ((address: string) => lines.findIndex((line) => line.address === address));
  const selectedIndex = selected ? visualOf(selected) : -1;
  const hasSelection = selectedIndex >= 0;
  const y = (index: number) => index * rowHeight + rowHeight / 2;
  const isActive = (arrow: { from: number; to: number }) =>
    arrow.from === selectedIndex || arrow.to === selectedIndex;

  /** Parties communes à une flèche et à une boucle : trait, halo, disque d'origine. */
  const draw = (key: string, active: boolean, tone: Tone, geometry: ArrowGeometry, overflow: boolean): Drawn => {
    const emphasised = active || hovered === key;
    const strokeWidth = emphasised ? ACTIVE_WIDTH : REST_WIDTH;
    const opacity = emphasised || !hasSelection ? 1 : DIMMED_OPACITY;
    return {
      strokeWidth,
      opacity,
      dash: overflow ? "3 2" : undefined,
      halo: (
        <path
          data-arrow-halo
          d={geometry.haloD}
          fill="none"
          stroke="var(--color-island)"
          strokeWidth={strokeWidth + 2.5}
          strokeLinecap="round"
          style={{ pointerEvents: "none" }}
        />
      ),
      origin: (
        <circle
          data-arrow-origin
          cx={geometry.origin.cx}
          cy={geometry.origin.cy}
          r={emphasised ? ORIGIN_R_ACTIVE : ORIGIN_R}
          fill={`var(--color-arrow-${tone})`}
          opacity={opacity}
          style={{ pointerEvents: "none" }}
        />
      ),
    };
  };

  const items = [
    ...arrows.map((arrow) => ({ type: "arrow" as const, arrow, active: isActive(arrow) })),
    ...loops.map((loop) => ({ type: "loop" as const, loop, active: loop.row === selectedIndex })),
  ];
  // Les actives sont dessinées en dernier : au-dessus des autres.
  const ordered = [...items.filter((item) => !item.active), ...items.filter((item) => item.active)];

  return (
    <svg
      data-jump-arrows
      width={width}
      height={height}
      className="shrink-0 select-none"
      aria-hidden="true"
      style={{ overflow: "visible" }}
    >
      <defs>
        {TONES.map((tone) => (
          <marker
            key={tone}
            id={`uv-arrow-${tone}`}
            viewBox={`0 0 ${HEAD_W} ${HEAD_H}`}
            refX={HEAD_W / 2}
            refY={HEAD_H / 2}
            markerWidth={HEAD_W}
            markerHeight={HEAD_H}
            markerUnits="userSpaceOnUse"
            orient="auto"
          >
            <path d="M0,0.5 L6,3.5 L0,6.5 L1.5,3.5 z" fill={`var(--color-arrow-${tone})`} />
          </marker>
        ))}
      </defs>
      {ordered.map((item) => {
        if (item.type === "loop") {
          const { loop, active } = item;
          const key = `loop-${loop.row}`;
          const tone: Tone = active ? "active" : "loop";
          const geometry = loopGeometry(width, laneX(width, loop.lane), y(loop.row));
          const parts = draw(key, active, tone, geometry, loop.overflow);
          return (
            <g key={key}>
              {parts.halo}
              <path
                data-arrow-from={loop.address}
                data-arrow-to={loop.address}
                data-arrow-kind={loop.kind}
                data-arrow-loop="true"
                data-arrow-active={active ? "true" : undefined}
                data-arrow-overflow={loop.overflow ? "true" : undefined}
                d={geometry.d}
                fill="none"
                stroke={`var(--color-arrow-${tone})`}
                strokeWidth={parts.strokeWidth}
                strokeDasharray={parts.dash}
                opacity={parts.opacity}
                markerEnd={`url(#uv-arrow-${tone})`}
                style={{ pointerEvents: "stroke", cursor: "pointer" }}
                onMouseEnter={() => setHovered(key)}
                onMouseLeave={() => setHovered(null)}
                onClick={() => onFollow(loop.address, loop.address)}
              >
                <title>{`${loop.address} → ${loop.address}`}</title>
              </path>
              {parts.origin}
            </g>
          );
        }
        const { arrow, active } = item;
        const key = `${arrow.from}-${arrow.to}`;
        const tone: Tone = active ? "active" : arrow.backward ? "loop" : arrow.kind;
        const geometry = arrowGeometry(width, laneX(width, arrow.lane), y(arrow.from), y(arrow.to));
        const parts = draw(key, active, tone, geometry, arrow.overflow);
        return (
          <g key={key}>
            {parts.halo}
            <path
              data-arrow-from={arrow.fromAddress}
              data-arrow-to={arrow.toAddress}
              data-arrow-kind={arrow.kind}
              data-arrow-backward={arrow.backward ? "true" : undefined}
              data-arrow-active={active ? "true" : undefined}
              data-arrow-overflow={arrow.overflow ? "true" : undefined}
              d={geometry.d}
              fill="none"
              stroke={`var(--color-arrow-${tone})`}
              strokeWidth={parts.strokeWidth}
              strokeDasharray={parts.dash}
              opacity={parts.opacity}
              markerEnd={`url(#uv-arrow-${tone})`}
              style={{ pointerEvents: "stroke", cursor: "pointer" }}
              onMouseEnter={() => setHovered(key)}
              onMouseLeave={() => setHovered(null)}
              onClick={() => onFollow(arrow.toAddress, arrow.fromAddress)}
            >
              <title>{`${arrow.fromAddress} → ${arrow.toAddress}`}</title>
            </path>
            {parts.origin}
          </g>
        );
      })}
      {external.map((jump) => {
        const direction = externalDirection(jump.fromAddress, jump.target);
        const cy = y(jump.from);
        const active = jump.from === selectedIndex;
        const tone: Tone = active ? "active" : jump.kind === "cjump" ? "cjump" : "jump";
        // Icône 10×10 : flèche diagonale ↗ (cible avant) ou ↘ (cible après), à droite de tous les couloirs.
        const right = width - 4;
        const d =
          direction === "up"
            ? `M ${width - 10} ${cy + 2} L ${right} ${cy - 3} M ${width - 8} ${cy - 3} H ${right} V ${cy + 1}`
            : `M ${width - 10} ${cy - 2} L ${right} ${cy + 3} M ${width - 8} ${cy + 3} H ${right} V ${cy - 1}`;
        return (
          <path
            key={`x-${jump.from}`}
            data-arrow-external={jump.target}
            data-arrow-direction={direction}
            data-arrow-kind={jump.kind}
            data-arrow-active={active ? "true" : undefined}
            d={d}
            fill="none"
            stroke={`var(--color-arrow-${tone})`}
            strokeWidth={REST_WIDTH}
            strokeLinecap="round"
            strokeLinejoin="round"
            opacity={active || !hasSelection ? 0.9 : DIMMED_OPACITY}
          >
            <title>{`${jump.fromAddress} → ${jump.target}`}</title>
          </path>
        );
      })}
    </svg>
  );
}
