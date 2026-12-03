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
            d={`M ${width} ${y(arrow.from)} H ${laneX} V ${y(arrow.to)} H ${width - 1}`}
            fill="none"
            stroke={`var(--color-arrow-${tone})`}
            strokeWidth={active ? 2.5 : 1.25}
            strokeDasharray={arrow.overflow ? "2 2" : undefined}
            opacity={active || selectedIndex < 0 ? 1 : 0.55}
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
