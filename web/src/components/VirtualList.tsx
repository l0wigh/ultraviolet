import { useEffect, useRef, useState } from "react";

interface Props<T> {
  items: readonly T[];
  rowHeight: number;
  /** Nombre de lignes rendues au-delà de la fenêtre visible. */
  overscan?: number;
  renderRow: (item: T, index: number) => React.ReactNode;
  rowKey: (item: T, index: number) => string;
  empty?: React.ReactNode;
  /** Libellé d'accessibilité de la liste. */
  label: string;
  onActivate?: (item: T) => void;
}

/**
 * Liste virtualisée générique : seules les lignes visibles sont montées.
 *
 * Indispensable ici : 5 000 fonctions et 50 000 chaînes sont attendues sur un
 * vrai binaire, et une liste naïve fige le navigateur bien avant.
 */
export function VirtualList<T>({
  items,
  rowHeight,
  overscan = 8,
  renderRow,
  rowKey,
  empty,
  label,
  onActivate,
}: Props<T>) {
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

  // La liste a changé (filtre, onglet, projet) : on revient en haut.
  useEffect(() => {
    if (viewport.current) viewport.current.scrollTop = 0;
    setScrollTop(0);
  }, [items]);

  if (items.length === 0 && empty !== undefined) {
    return <div className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">{empty}</div>;
  }

  const start = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
  const end = Math.min(items.length, Math.ceil((scrollTop + height) / rowHeight) + overscan);

  return (
    <div
      ref={viewport}
      onScroll={(event) => setScrollTop(event.currentTarget.scrollTop)}
      className="relative h-full overflow-y-auto"
      aria-label={label}
      role="listbox"
      tabIndex={0}
    >
      <div style={{ height: items.length * rowHeight }} className="relative">
        {items.slice(start, end).map((item, index) => {
          const absolute = start + index;
          return (
            <div
              key={rowKey(item, absolute)}
              role="option"
              aria-selected={false}
              style={{ top: absolute * rowHeight, height: rowHeight }}
              onClick={onActivate ? () => onActivate(item) : undefined}
              className="absolute inset-x-0 flex items-center"
            >
              {renderRow(item, absolute)}
            </div>
          );
        })}
      </div>
    </div>
  );
}
