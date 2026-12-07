import { useEffect, useMemo, useRef, useState } from "react";
import type { FunctionSummary } from "../api/types";
import { searchFunctions } from "../lib/fuzzy";

interface Props {
  functions: FunctionSummary[];
  onOpen: (id: string) => void;
  onClose: () => void;
}

/**
 * Palette `Ctrl+P` / `Cmd+P` : recherche floue par nom ou par adresse (préfixe
 * `0x`), navigation au clavier, Entrée pour ouvrir, Échap ou clic extérieur
 * pour fermer.
 */
export function CommandPalette({ functions, onOpen, onClose }: Props) {
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const panel = useRef<HTMLDivElement | null>(null);

  const results = useMemo(() => searchFunctions(functions, query, 50), [functions, query]);

  useEffect(() => {
    setActive(0);
  }, [query]);

  useEffect(() => {
    const onPointerDown = (event: PointerEvent) => {
      const node = event.target as Node | null;
      if (node && panel.current?.contains(node)) return;
      onClose();
    };
    document.addEventListener("pointerdown", onPointerDown, true);
    return () => document.removeEventListener("pointerdown", onPointerDown, true);
  }, [onClose]);

  const open = (id: string) => {
    onOpen(id);
    onClose();
  };

  return (
    <div className="absolute inset-0 z-30 bg-[var(--color-scrim)]" data-testid="palette-backdrop">
      <div
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-label="Go to function"
        className="mx-auto mt-16 flex w-[560px] flex-col overflow-hidden rounded-2xl border border-glass-white-10 bg-night-violet shadow-xl"
      >
        <input
          autoComplete="off"
          autoFocus
          value={query}
          aria-label="Search functions"
          placeholder="Search a function by name or 0x address"
          onChange={(event) => setQuery(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Escape") {
              event.preventDefault();
              onClose();
            } else if (event.key === "ArrowDown") {
              event.preventDefault();
              setActive((current) => Math.min(results.length - 1, current + 1));
            } else if (event.key === "ArrowUp") {
              event.preventDefault();
              setActive((current) => Math.max(0, current - 1));
            } else if (event.key === "Enter" && results[active]) {
              event.preventDefault();
              open(results[active].id);
            }
          }}
          className="border-b border-glass-white-10 bg-transparent px-4 py-3 font-mono text-[calc(13px*var(--uv-ui-scale))] text-soft-quartz placeholder:text-dim-fog focus:outline-none"
        />
        <ul className="max-h-[320px] overflow-y-auto py-1" role="listbox" aria-label="Palette results">
          {results.length === 0 ? (
            <li className="px-4 py-2 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">No function matches</li>
          ) : (
            results.map((item, index) => (
              <li key={item.id}>
                <button
                  type="button"
                  role="option"
                  aria-selected={index === active}
                  onMouseEnter={() => setActive(index)}
                  onClick={() => open(item.id)}
                  className={[
                    "flex w-full items-center gap-3 px-4 py-[6px] text-left font-mono text-[calc(12px*var(--uv-ui-scale))]",
                    index === active ? "bg-glass-white-04 text-soft-quartz" : "text-ash-lilac",
                  ].join(" ")}
                >
                  <span className="truncate">{item.name}</span>
                  <span className="ml-auto shrink-0 text-dim-fog">{item.address}</span>
                </button>
              </li>
            ))
          )}
        </ul>
        <p className="border-t border-glass-white-10 px-4 py-2 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
          ↑↓ to move · Enter to open · Esc to close
        </p>
      </div>
    </div>
  );
}
