/**
 * Gouttière des flèches de saut, à gauche de la colonne des adresses.
 *
 * Les deux vues ASM rendent **toutes** les lignes à hauteur fixe, donc
 * `y = index * rowHeight + rowHeight / 2` suffit : aucune mesure du DOM, aucune
 * virtualisation. La hauteur du SVG vaut exactement celle des lignes (testé) :
 * un padding vertical posé sur la gouttière décalerait les flèches.
 *
 * Aucune couleur en dur : tout passe par les tokens `--color-arrow-*`
 * (`index.css`, thème sombre et clair).
 */
import { useMemo } from "react";
import type { AsmLine } from "../lib/branch";
import { layoutArrows } from "../lib/jump-arrows";

/** Largeur d'un couloir, en pixels. */
const LANE = 10;
/** Marge de chaque côté de la gouttière. */
const PAD = 6;

/** Rayon des coins : design v3 § 3 (angles droits arrondis, jamais de courbe en S). */
const CORNER = 4;

/**
 * Chemin orthogonal `M … H … Q … V … Q … H …` : deux coins de 4 px tracés avec `Q`
 * (pas de `C`, pas de `S`). Le rayon se réduit si les deux lignes sont voisines.
 */
export function orthogonalPath(width: number, laneX: number, fromY: number, toY: number): string {
  const dy = toY - fromY;
  const r = Math.min(CORNER, Math.abs(dy) / 2, Math.max(0, width - laneX));
  if (r <= 0) return `M ${width} ${fromY} H ${laneX} V ${toY} H ${width - 1}`;
  const s = dy > 0 ? 1 : -1;
  return [
    `M ${width} ${fromY}`,
    `H ${laneX + r}`,
    `Q ${laneX} ${fromY} ${laneX} ${fromY + s * r}`,
    `V ${toY - s * r}`,
    `Q ${laneX} ${toY} ${laneX + r} ${toY}`,
    `H ${width - 1}`,
  ].join(" ");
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

export function JumpArrowGutter({ lines, selected, rowHeight, onFollow, rowOf, rowCount }: Props) {
  const { arrows, external, lanes } = useMemo(
    () => layoutArrows(lines, 8, rowOf ?? ((address) => lines.findIndex((line) => line.address === address))),
    [lines, rowOf],
  );
  const width = PAD * 2 + Math.max(lanes, 1) * LANE;
  const height = (rowCount ?? lines.length) * rowHeight;
  const visualOf = rowOf ?? ((address: string) => lines.findIndex((line) => line.address === address));
  const selectedIndex = selected ? visualOf(selected) : -1;
  const y = (index: number) => index * rowHeight + rowHeight / 2;
  const x = (lane: number) => width - PAD - lane * LANE;
  const tones = ["cjump", "jump", "loop", "active"] as const;
  const isActive = (arrow: { from: number; to: number }) =>
    arrow.from === selectedIndex || arrow.to === selectedIndex;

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
        {tones.map((tone) => (
          <marker
            key={tone}
            id={`uv-arrow-${tone}`}
            viewBox="0 0 6 6"
            refX="5"
            refY="3"
            markerWidth="6"
            markerHeight="6"
            orient="auto"
          >
            <path d="M0,0 L6,3 L0,6 z" fill={`var(--color-arrow-${tone})`} />
          </marker>
        ))}
      </defs>
      {/* Les actives sont dessinées en dernier : au-dessus des autres. */}
      {[...arrows.filter((arrow) => !isActive(arrow)), ...arrows.filter(isActive)].map((arrow) => {
        const active = isActive(arrow);
        const tone = active ? "active" : arrow.backward ? "loop" : arrow.kind;
        const laneX = x(arrow.lane);
        return (
          <path
            key={`${arrow.from}-${arrow.to}`}
            data-arrow-from={arrow.fromAddress}
            data-arrow-to={arrow.toAddress}
            data-arrow-kind={arrow.kind}
            data-arrow-backward={arrow.backward ? "true" : undefined}
            data-arrow-active={active ? "true" : undefined}
            data-arrow-overflow={arrow.overflow ? "true" : undefined}
            d={orthogonalPath(width, laneX, y(arrow.from), y(arrow.to))}
            fill="none"
            stroke={`var(--color-arrow-${tone})`}
            strokeWidth={active ? 2.5 : 1.5}
            strokeDasharray={arrow.overflow ? "2 2" : undefined}
            opacity={active || selectedIndex < 0 ? 1 : 0.75}
            markerEnd={`url(#uv-arrow-${tone})`}
            style={{ pointerEvents: "stroke", cursor: "pointer" }}
            onClick={() => onFollow(arrow.toAddress, arrow.fromAddress)}
          >
            <title>{`${arrow.fromAddress} → ${arrow.toAddress}`}</title>
          </path>
        );
      })}
      {external.map((jump) => (
        <text
          key={`x-${jump.from}`}
          data-arrow-external={jump.target}
          x={width - PAD - 8}
          y={y(jump.from) + 4}
          fontSize="10"
          fill="var(--color-arrow-jump)"
        >
          ↗
        </text>
      ))}
    </svg>
  );
}
