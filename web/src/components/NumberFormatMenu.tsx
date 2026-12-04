/**
 * Menu contextuel de format d'un littéral numérique (comme IDA) : clic droit
 * sur un `c.constant` du C ou un `asm.immediate-value` du désassemblage.
 *
 * Le menu ne change rien au moteur : il rend un choix à l'appelant, qui
 * réaffiche le littéral et persiste la préférence via `/api/uv/display`.
 * Interface en anglais, fermeture par Échap ou clic ailleurs, navigation au
 * clavier (flèches, Home/End, Entrée).
 */
import { useEffect, useMemo, useRef, useState } from "react";
import {
  FORMAT_LABELS,
  availableFormats,
  formatExample,
  otherBases,
  type NumberFormat,
  type NumericLiteral,
} from "../lib/number";

export interface NumberFormatMenuProps {
  literal: NumericLiteral;
  /** Format courant (`null` = rendu du moteur). */
  current: NumberFormat | null;
  /** Position du clic, en coordonnées de fenêtre. */
  x: number;
  y: number;
  onPick: (format: NumberFormat | null) => void;
  onClose: () => void;
}

export function NumberFormatMenu({ literal, current, x, y, onPick, onClose }: NumberFormatMenuProps) {
  const formats = useMemo(() => availableFormats(literal), [literal]);
  const items = useMemo(
    () => [...formats.map((format) => ({ kind: "format" as const, format })), { kind: "default" as const }],
    [formats],
  );
  const [active, setActive] = useState(() => 0);
  const menuRef = useRef<HTMLDivElement | null>(null);

  const choose = (index: number) => {
    const item = items[index];
    if (!item) return;
    onPick(item.kind === "default" ? null : item.format);
    onClose();
  };

  // Clic ailleurs : fermeture. `mousedown` couvre aussi le clic droit.
  useEffect(() => {
    const onPointerDown = (event: MouseEvent) => {
      if (menuRef.current && event.target instanceof Node && menuRef.current.contains(event.target)) return;
      onClose();
    };
    document.addEventListener("mousedown", onPointerDown, true);
    return () => document.removeEventListener("mousedown", onPointerDown, true);
  }, [onClose]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key === "ArrowDown") {
        event.preventDefault();
        setActive((value) => (value + 1) % items.length);
        return;
      }
      if (event.key === "ArrowUp") {
        event.preventDefault();
        setActive((value) => (value - 1 + items.length) % items.length);
        return;
      }
      if (event.key === "Home") {
        event.preventDefault();
        setActive(0);
        return;
      }
      if (event.key === "End") {
        event.preventDefault();
        setActive(items.length - 1);
        return;
      }
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        choose(active);
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  });

  return (
    <div
      ref={menuRef}
      role="menu"
      aria-label="Number format"
      data-number-menu="1"
      className="fixed z-50 min-w-[240px] rounded-md border border-glass-white-10 bg-night-violet/95 py-1 font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz shadow-xl backdrop-blur"
      style={{ left: x, top: y }}
      onContextMenu={(event) => event.preventDefault()}
    >
      <div className="px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-wide text-ash-lilac">Number format</div>
      {items.map((item, index) => {
        const label = item.kind === "default" ? "Default" : FORMAT_LABELS[item.format];
        const example = item.kind === "default" ? literal.text : formatExample(literal, item.format);
        const isCurrent =
          item.kind === "default" ? current === null : current === item.format;
        return (
          <button
            key={item.kind === "default" ? "default" : item.format}
            type="button"
            role="menuitem"
            aria-checked={isCurrent}
            data-number-option={item.kind === "default" ? "default" : item.format}
            className={`flex w-full items-center justify-between gap-6 px-3 py-[3px] text-left transition ${
              index === active ? "bg-glass-white-10 text-soft-quartz" : "text-muted-steel hover:bg-glass-white-04"
            }`}
            onMouseEnter={() => setActive(index)}
            onClick={() => choose(index)}
          >
            <span>{label}</span>
            <span className="text-muted-steel">{example}</span>
          </button>
        );
      })}
      <div
        data-number-info="1"
        className="mt-1 border-t border-glass-white-10 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-muted-steel"
        title={literal.text}
      >
        {otherBases(literal)}
      </div>
    </div>
  );
}
