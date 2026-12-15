import { useEffect, useId, useRef, useState } from "react";
import { Segmented } from "./Segmented";

/**
 * Outils de l'en-tête « Disassembly » (maquette v3) : une seule ligne.
 * À droite du titre : Calls, Explain, mini-segmenté Linear / CFG ; les options
 * rares (flèches de saut, octets d'opcode, nombre d'instructions) sont dans le
 * petit menu « … ». Mêmes cases à cocher que l'ancienne rangée : mêmes noms
 * accessibles, mêmes préférences.
 */
interface Props {
  instructions?: number;
  /** Absent : pas de bouton Calls. */
  onCalls?: () => void;
  callsOpen?: boolean;
  /** Absent : pas de Linear / CFG ni d'options (rien à régler). */
  graph?: boolean;
  onGraph?: (value: boolean) => void;
  showArrows: boolean;
  onArrows: (value: boolean) => void;
  explain: boolean;
  onExplain: (value: boolean) => void;
  showBytes: boolean;
  onBytes: (value: boolean) => void;
  /** Mnémonique et registres en majuscules (L3). Absent : pas d'option. */
  upperCase?: boolean;
  onUpperCase?: (value: boolean) => void;
}

const PILL =
  "inline-flex h-[22px] cursor-pointer items-center rounded-md border border-border px-[9px] text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac transition hover:text-soft-quartz";

export function DisasmTools({
  instructions,
  onCalls,
  callsOpen,
  graph,
  onGraph,
  showArrows,
  onArrows,
  explain,
  onExplain,
  showBytes,
  onBytes,
  upperCase,
  onUpperCase,
}: Props) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const menuId = useId();

  useEffect(() => {
    if (!open) return;
    const onDown = (event: MouseEvent) => {
      if (root.current && !root.current.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.stopImmediatePropagation();
      setOpen(false);
      button.current?.focus();
    };
    window.addEventListener("mousedown", onDown, true);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("mousedown", onDown, true);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [open]);

  return (
    <div
      ref={root}
      data-disasm-tools=""
      className="relative flex min-w-0 shrink-0 items-center justify-end gap-[6px] whitespace-nowrap text-[calc(11px*var(--uv-ui-scale))] text-t2"
    >
      {onCalls ? (
        <button type="button" onClick={onCalls} aria-pressed={Boolean(callsOpen)} className={`${PILL} ${callsOpen ? "bg-elevated text-t1" : ""}`}>
          Calls
        </button>
      ) : null}
      {onGraph ? (
        <>
          <label className={`${PILL} ${explain ? "bg-elevated text-t1" : ""} focus-within:outline focus-within:outline-1 focus-within:outline-iris-bright`}>
            <input
              type="checkbox"
              className="sr-only"
              aria-label="Show mnemonic explanations"
              checked={explain}
              onChange={(event) => onExplain(event.target.checked)}
            />
            Explain
          </label>
          <div title="Graph view (Space)">
            <Segmented
              label="Graph view"
              size="sm"
              segments={[
                { id: "linear", label: "Linear", pressed: !graph, onClick: () => onGraph(false) },
                { id: "cfg", label: "CFG", pressed: Boolean(graph), onClick: () => onGraph(true) },
              ]}
            />
          </div>
          <button
            ref={button}
            type="button"
            aria-label="More disassembly options"
            aria-haspopup="true"
            aria-expanded={open}
            aria-controls={open ? menuId : undefined}
            onClick={() => setOpen((value) => !value)}
            className={`${PILL} w-[26px] justify-center px-0 ${open ? "bg-elevated text-t1" : ""}`}
          >
            …
          </button>
          {open ? (
            <div
              id={menuId}
              role="group"
              aria-label="Disassembly options"
              className="absolute right-0 top-full z-30 mt-1 flex w-[210px] flex-col gap-1 rounded-lg border border-border bg-island p-2 shadow-lg"
            >
              {instructions !== undefined ? <span className="text-t3">{instructions} instructions</span> : null}
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  aria-label="Show jump arrows"
                  checked={showArrows}
                  onChange={(event) => onArrows(event.target.checked)}
                />
                Arrows
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  aria-label="Show opcode bytes"
                  checked={showBytes}
                  onChange={(event) => onBytes(event.target.checked)}
                />
                Show opcode bytes
              </label>
              {onUpperCase ? (
                <label className="flex items-center gap-2" title="Mnemonics and registers only; names and comments keep their case">
                  <input
                    type="checkbox"
                    aria-label="Uppercase mnemonics and registers"
                    checked={Boolean(upperCase)}
                    onChange={(event) => onUpperCase(event.target.checked)}
                  />
                  Uppercase
                </label>
              ) : null}
            </div>
          ) : null}
        </>
      ) : null}
    </div>
  );
}
