import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from "react";
import type { AsmLine } from "../lib/branch";
import { buildCfg } from "../lib/cfg";
import { layoutGraph } from "../lib/graph-layout";
import { useFollowStop } from "../lib/use-follow-stop";

export interface AsmGraphProps {
  /** Modèle commun, **déjà** passé par l'overlay des patchs. */
  lines: AsmLine[];
  /** Rendu d'une ligne par la vue parente (sélection, patchs, commentaires). */
  renderLine: (address: string) => ReactNode;
  /** Repli quand la mesure réelle n'est pas encore disponible. */
  maxChars: (blockLines: string[]) => number;
  /** Change quand le rendu des lignes change (octets affichés, échelle d'UI). */
  measureKey?: string | number;
  selected: string | null;
  /** Bloc à suivre : le `pc` pendant l'émulation, sinon la sélection. */
  focusAddress: string | null;
  /**
   * Mode Debug : numéro d'arrêt courant (`null` hors pause). Quand il est fourni,
   * le graphe ne recentre sur `focusAddress` qu'**une fois par arrêt** ; sans lui
   * (suivi de la sélection), il recentre comme avant quand le bloc sort de la vue.
   */
  followStop?: string | number | null;
  /** Compteur de « suis la sélection » : un clic du C sur le **même** bloc doit recadrer la vue. */
  followTick?: number;
  /** Issue du dernier saut (bloc A) : épaissit l'arête qui va être suivie. */
  takenEdge?: { from: string; outcome: "taken" | "not-taken" } | null;
  onSelect: (address: string) => void;
  /** Mesure injectée par les tests (jsdom n'a pas de mise en page). */
  metrics?: { charWidth: number; rowHeight: number };
}

const ZOOM_MIN = 0.4;
const ZOOM_MAX = 1.5;
const ZOOM_STEP = 0.1;
/** Déplacement (px) à partir duquel un appui sur le fond devient un glissé. */
const PAN_THRESHOLD = 3;
const PAD = 8;

const EDGE_CLASS: Record<string, string> = {
  taken: "stroke-graph-taken",
  fallthrough: "stroke-graph-fallthrough",
  jump: "stroke-graph-jump",
  next: "stroke-graph-jump",
};

/**
 * Vue graphe d'une fonction : blocs de base en couches et arêtes orthogonales.
 * Présentation pure — la sélection, les patchs et l'émulation viennent du parent
 * par `lines`, `renderLine`, `selected` et `focusAddress`.
 */
export function AsmGraph({
  lines,
  renderLine,
  maxChars,
  selected,
  focusAddress,
  followStop,
  followTick,
  takenEdge = null,
  onSelect,
  metrics,
  measureKey,
}: AsmGraphProps) {
  const scroller = useRef<HTMLDivElement | null>(null);
  const sample = useRef<HTMLSpanElement | null>(null);
  const [measured, setMeasured] = useState({ charWidth: 8, rowHeight: 20 });
  /** Largeur réelle de chaque ligne rendue (px), mesurée hors écran. */
  const [widths, setWidths] = useState<Record<string, number>>({});
  /**
   * La copie de mesure n'existe que le temps de lire les largeurs : sinon elle
   * duplique chaque ligne (`data-row`, `data-emu-pc`, boutons de point d'arrêt)
   * et les requêtes DOM de l'application tombent sur le fantôme.
   */
  const [measuring, setMeasuring] = useState(true);
  const measurer = useRef<HTMLDivElement | null>(null);
  const [scale, setScale] = useState(1);

  const active = metrics ?? measured;

  // mesure réelle : un échantillon de 10 caractères en `uv-code`, recalculé
  // quand la taille d'interface change (`--uv-ui-scale` bouge)
  useLayoutEffect(() => {
    if (metrics) return;
    const read = () => {
      const element = sample.current;
      if (!element) return;
      const width = element.getBoundingClientRect().width / 10;
      const height = element.getBoundingClientRect().height;
      if (width > 0) setMeasured({ charWidth: width, rowHeight: height > 0 ? height : 20 });
    };
    read();
    const observer = new ResizeObserver(read);
    if (sample.current) observer.observe(sample.current);
    return () => observer.disconnect();
  }, [metrics]);

  // mesure réelle : les lignes sont rendues hors écran en `width: max-content`,
  // puis on lit `scrollWidth` — l'estimation en caractères coupait le texte
  // remesure **seulement** quand les lignes ou la clé changent (pas au montage :
  // l'effet de mise en page ci-dessous s'en charge, sinon on boucle)
  const signature = useRef<string | null>(null);
  useEffect(() => {
    const key = `${String(measureKey)}:${lines.length}:${lines[0]?.address ?? ""}`;
    if (signature.current !== null && signature.current !== key) setMeasuring(true);
    signature.current = key;
  }, [lines, measureKey]);

  useLayoutEffect(() => {
    if (!measuring) return;
    const host = measurer.current;
    if (!host) return;
    const next: Record<string, number> = {};
    host.querySelectorAll<HTMLElement>("[data-measure]").forEach((element) => {
      const address = element.getAttribute("data-measure") ?? "";
      next[address] = element.scrollWidth;
    });
    setWidths((current) => {
      const keys = Object.keys(next);
      const same = keys.length === Object.keys(current).length && keys.every((key) => current[key] === next[key]);
      return same ? current : next;
    });
    setMeasuring(false);
  }, [lines, measureKey, measuring]);

  const cfg = useMemo(() => buildCfg(lines), [lines]);
  const layout = useMemo(
    () =>
      layoutGraph({
        cfg,
        size: (block) => {
          const measuredWidth = block.lines.reduce((widest, address) => Math.max(widest, widths[address] ?? 0), 0);
          return {
            width: Math.max(measuredWidth, maxChars(block.lines) * active.charWidth) + PAD * 2,
            // une ligne de label en tête de **chaque** bloc (alignement)
            height: (block.lines.length + 1) * active.rowHeight + PAD * 2,
          };
        },
      }),
    [active.charWidth, active.rowHeight, cfg, maxChars, widths],
  );

  // zoom : Ctrl+molette (0,4 à 1,5 par pas de 0,1), Ctrl+0 remet à 1
  useEffect(() => {
    const element = scroller.current;
    if (!element) return;
    const onWheel = (event: WheelEvent) => {
      if (!event.ctrlKey) return;
      event.preventDefault();
      setScale((current) => {
        const next = event.deltaY < 0 ? current + ZOOM_STEP : current - ZOOM_STEP;
        return Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, Math.round(next * 100) / 100));
      });
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.ctrlKey && (event.key === "0" || event.key === ")")) {
        event.preventDefault();
        setScale(1);
      }
    };
    element.addEventListener("wheel", onWheel, { passive: false });
    element.addEventListener("keydown", onKey);
    return () => {
      element.removeEventListener("wheel", onWheel);
      element.removeEventListener("keydown", onKey);
    };
  }, []);

  // glisser le fond : déplace la vue (comme la main d'un éditeur de graphe). Seul le fond
  // démarre un glissé : un clic sur une ligne, une sélection de texte dans un bloc ou le suivi
  // restent intacts. Seuil de 3 px pour ne pas voler un simple clic.
  const drag = useRef<{ x: number; y: number; left: number; top: number; id: number; moved: boolean } | null>(null);
  const [panning, setPanning] = useState(false);
  const onPanStart = (event: ReactPointerEvent<HTMLDivElement>) => {
    const element = scroller.current;
    if (!element || event.button !== 0 || event.target instanceof Element && event.target.closest("[data-graph-block]")) return;
    drag.current = {
      x: event.clientX,
      y: event.clientY,
      left: element.scrollLeft,
      top: element.scrollTop,
      id: event.pointerId,
      moved: false,
    };
  };
  const onPanMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    const element = scroller.current;
    const state = drag.current;
    if (!element || !state || state.id !== event.pointerId) return;
    const dx = event.clientX - state.x;
    const dy = event.clientY - state.y;
    if (!state.moved) {
      if (Math.abs(dx) < PAN_THRESHOLD && Math.abs(dy) < PAN_THRESHOLD) return;
      state.moved = true;
      setPanning(true);
      element.setPointerCapture?.(event.pointerId);
    }
    element.scrollLeft = state.left - dx;
    element.scrollTop = state.top - dy;
  };
  const onPanEnd = (event: ReactPointerEvent<HTMLDivElement>) => {
    const state = drag.current;
    if (!state || state.id !== event.pointerId) return;
    drag.current = null;
    setPanning(false);
    if (state.moved) scroller.current?.releasePointerCapture?.(event.pointerId);
  };

  // suivi : recentre le bloc du `pc` (ou de la sélection) s'il sort de la vue
  const focusBlock = focusAddress ? cfg.blockOf.get(focusAddress.toLowerCase()) ?? null : null;

  // cadrage initial : bloc d'entrée en haut et centré (ou celui de la sélection)
  const framed = useRef(false);
  useEffect(() => {
    const element = scroller.current;
    if (!element || framed.current || layout.blocks.length === 0) return;
    framed.current = true;
    const target =
      layout.blocks.find((block) => block.start === (focusBlock ?? layout.blocks[0].start)) ?? layout.blocks[0];
    const left = Math.max(0, target.x + target.width / 2 - element.clientWidth / 2);
    if (typeof element.scrollTo === "function") {
      element.scrollTo({ left, top: Math.max(0, target.y - 8), behavior: "auto" });
    } else {
      element.scrollLeft = left;
      element.scrollTop = Math.max(0, target.y - 8);
    }
  }, [focusBlock, layout]);
  /** Amène le bloc suivi dans la vue s'il en sort ; `false` tant qu'il n'est pas posé. */
  const revealFocus = (): boolean => {
    const element = scroller.current;
    if (!element || !focusBlock) return false;
    const placed = layout.blocks.find((block) => block.start === focusBlock);
    if (!placed) return false;
    const left = placed.x * scale;
    const top = placed.y * scale;
    const right = left + placed.width * scale;
    const bottom = top + placed.height * scale;
    // bloc plus haut que la vue (fonction d'un seul bloc) : centrer le bloc ne montre pas
    // l'instruction ; on amène la **ligne** voulue au centre
    if (placed.height * scale > element.clientHeight && focusAddress) {
      const row = element.querySelector<HTMLElement>(`[data-row="${focusAddress}"]`);
      if (row) {
        const box = row.getBoundingClientRect();
        const frame = element.getBoundingClientRect();
        if (box.height > 0) {
          const inView = box.top >= frame.top && box.bottom <= frame.bottom;
          if (!inView) {
            element.scrollTop = Math.max(0, element.scrollTop + box.top - frame.top - (element.clientHeight - box.height) / 2);
          }
          return true;
        }
      }
    }
    const visible =
      left >= element.scrollLeft &&
      top >= element.scrollTop &&
      right <= element.scrollLeft + element.clientWidth &&
      bottom <= element.scrollTop + element.clientHeight;
    if (visible) return true;
    const left2 = Math.max(0, left - (element.clientWidth - placed.width * scale) / 2);
    const top2 = Math.max(0, top - (element.clientHeight - placed.height * scale) / 2);
    if (typeof element.scrollTo !== "function") {
      // jsdom n'implémente pas `scrollTo`
      element.scrollLeft = left2;
      element.scrollTop = top2;
      return true;
    }
    element.scrollTo({
      left: left2,
      top: top2,
      behavior: "auto",
    });
    return true;
  };
  const revealRef = useRef(revealFocus);
  revealRef.current = revealFocus;
  // suivi de la sélection (hors pause du Debug) : à chaque changement de bloc, de graphe ou de zoom
  useEffect(() => {
    if (followStop != null) return;
    revealRef.current();
  }, [followStop, focusBlock, layout, scale, followTick]);
  // Debug : une seule fois par arrêt, jamais sur un rafraîchissement ni un zoom
  useFollowStop(followStop ?? null, () => revealRef.current());

  const activeEdge = useCallback(
    (kind: string, from: string) => {
      if (!takenEdge || takenEdge.from !== from) return null;
      const expected = takenEdge.outcome === "taken" ? "taken" : "fallthrough";
      if (kind !== expected) return "muted" as const;
      return "active" as const;
    },
    [takenEdge],
  );

  const entry = cfg.blocks[0]?.start ?? null;

  return (
    <div
      ref={scroller}
      data-asm-graph
      data-pane="asm"
      data-asm-scroller
      aria-label="Disassembly graph"
      tabIndex={0}
      // pas de `ptml` ici : `.ptml { white-space: pre }` casserait la mise en
      // page en couches (blocs de largeur nulle). Les couleurs passent par
      // `.ptml-tokens` posé sur chaque bloc.
      data-panning={panning ? "true" : undefined}
      onPointerDown={onPanStart}
      onPointerMove={onPanMove}
      onPointerUp={onPanEnd}
      onPointerCancel={onPanEnd}
      className={`relative h-full overflow-auto bg-night-violet ${panning ? "cursor-grabbing select-none" : "cursor-grab"}`}
    >
      <span
        ref={sample}
        aria-hidden="true"
        className="uv-code pointer-events-none absolute -z-10 opacity-0"
      >
        0000000000
      </span>

      {measuring ? (
      <div
        ref={measurer}
        aria-hidden="true"
        inert
        style={{
          position: "absolute",
          visibility: "hidden",
          width: "max-content",
          left: -99999,
          top: 0,
        }}
      >
        {lines.map((line) => (
          <div
            key={line.address}
            data-measure={line.address}
            className="ptml-tokens uv-code whitespace-pre text-[calc(11px*var(--uv-ui-scale))] leading-[var(--uv-code-row)]"
          >
            {renderLine(line.address)}
          </div>
        ))}
      </div>
      ) : null}

      <div
        style={{
          position: "relative",
          width: layout.width,
          height: layout.height,
          transform: `scale(${scale})`,
          transformOrigin: "0 0",
        }}
      >
        <svg
          data-graph-edges
          width={layout.width}
          height={layout.height}
          className="pointer-events-none absolute inset-0"
          aria-hidden="true"
        >
          <defs>
            {Object.entries(EDGE_CLASS).map(([kind, className]) => (
              <marker
                key={kind}
                id={`uv-graph-arrow-${kind}`}
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerWidth="6"
                markerHeight="6"
                orient="auto"
              >
                <path d="M0,0 L8,4 L0,8 z" className={className} fill="currentColor" />
              </marker>
            ))}
          </defs>
          {layout.edges.map((edge, index) => {
            const state = activeEdge(edge.kind, edge.from);
            const className = edge.back ? "stroke-arrow-loop" : EDGE_CLASS[edge.kind] ?? "stroke-graph-jump";
            return (
              <polyline
                key={`${edge.from}-${edge.to}-${index}`}
                data-edge-kind={edge.kind}
                data-edge-from={edge.from}
                data-edge-to={edge.to}
                data-edge-back={edge.back ? "true" : undefined}
                data-edge-active={state === "active" ? "true" : undefined}
                fill="none"
                strokeWidth={state === "active" ? 3 : 1.5}
                opacity={state === "muted" ? 0.4 : 1}
                markerEnd={`url(#uv-graph-arrow-${edge.back ? "jump" : edge.kind})`}
                className={`${className} ${className}-marker`}
                points={edge.points.map(([x, y]) => `${x},${y}`).join(" ")}
              />
            );
          })}
        </svg>

        {layout.blocks.map((block) => {
          const lines = cfg.blocks.find((item) => item.start === block.start)?.lines ?? [];
          return (
            <div
              key={block.start}
              data-graph-block={block.start}
              style={{
                position: "absolute",
                left: block.x,
                top: block.y,
                width: block.width,
                minHeight: block.height,
              }}
              className="ptml-tokens uv-code cursor-default rounded-sm border border-glass-white-10 bg-void-plum pr-1 text-[calc(11px*var(--uv-ui-scale))] leading-[var(--uv-code-row)]"
            >
              {block.start === entry ? (
                <div className="px-1 opacity-0" data-graph-label-placeholder aria-hidden="true">
                  loc_
                </div>
              ) : (
                <div className="px-1 text-dim-fog" data-graph-label>
                  loc_{block.start}
                </div>
              )}
              {lines.map((address) => (
                <div
                  key={address}
                  data-graph-line={address}
                  className={selected === address ? "bg-glass-white-04" : undefined}
                  onClick={() => onSelect(address)}
                >
                  {renderLine(address)}
                </div>
              ))}
            </div>
          );
        })}
      </div>
    </div>
  );
}
