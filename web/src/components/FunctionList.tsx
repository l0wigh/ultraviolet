import { useLayoutPrefs } from "../lib/layout-prefs";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { FunctionSummary } from "../api";

/** 26 px à 13 px d'interface ; suit l'échelle sinon. */
const ROW_HEIGHT_BASE = 26;
const OVERSCAN = 8;

interface Props {
  items: FunctionSummary[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}

/**
 * Liste virtualisée : seules les lignes visibles sont montées. Le prototype doit
 * tenir des milliers d'entrées (un binaire réel en expose facilement 10 000), et
 * une liste naïve fige le navigateur bien avant.
 */
export function FunctionList({ items, selectedId, onSelect }: Props) {
  const { uiSize } = useLayoutPrefs();
  /** Hauteur de ligne : 26 px à 13 px d'interface, suit l'échelle sinon. */
  const ROW_HEIGHT = Math.round((ROW_HEIGHT_BASE * uiSize) / 13);
  const viewport = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [height, setHeight] = useState(600);

  useEffect(() => {
    const element = viewport.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => setHeight(entry.contentRect.height));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const onScroll = useCallback((event: React.UIEvent<HTMLDivElement>) => {
    setScrollTop(event.currentTarget.scrollTop);
  }, []);

  const { start, end } = useMemo(() => {
    const first = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
    const last = Math.min(items.length, Math.ceil((scrollTop + height) / ROW_HEIGHT) + OVERSCAN);
    return { start: first, end: last };
  }, [scrollTop, height, items.length]);

  return (
    <div
      ref={viewport}
      onScroll={onScroll}
      className="relative h-full overflow-y-auto"
      aria-label="Function list"
      role="listbox"
      tabIndex={0}
    >
      <div style={{ height: items.length * ROW_HEIGHT }} className="relative">
        {items.slice(start, end).map((item, index) => {
          const absolute = start + index;
          const selected = item.id === selectedId;
          return (
            <button
              key={item.id}
              type="button"
              role="option"
              aria-selected={selected}
              onClick={() => onSelect(item.id)}
              style={{ top: absolute * ROW_HEIGHT, height: ROW_HEIGHT }}
              className={[
                "absolute inset-x-0 flex items-center gap-2 px-3 text-left",
                "text-[calc(13px*var(--uv-ui-scale))] leading-[18px] font-mono truncate",
                selected
                  ? "bg-glass-white-04 text-soft-quartz halo-active"
                  : "text-ash-lilac hover:bg-glass-white-02 hover:text-soft-quartz",
              ].join(" ")}
              title={`${item.name} — ${item.address}`}
            >
              <span className="w-[9px] shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">
                {item.kind === "thunk" ? "t" : item.kind === "imported" ? "i" : "ƒ"}
              </span>
              <span className="truncate">{item.name}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}
