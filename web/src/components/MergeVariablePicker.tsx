/**
 * Sélecteur de la variable à fusionner (G8, « Merge variables… ») : les autres variables de la fonction,
 * une liste à choisir (flèches + Entrée, clic). L'erreur du service reste dans le popover.
 */
import { useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactElement } from "react";
import { useMenuEscape } from "../lib/use-menu-escape";
import { CANCEL_CLASS, CARD_BODY_CLASS, CARD_CLASS, CARD_HEAD_CLASS, CARD_TITLE_CLASS, KeyCap } from "./InlineEditor";

export interface MergeVariablePickerProps {
  /** Variable conservée (celle du jeton visé). */
  name: string;
  /** Autres variables de la fonction (noms affichés dans le C). */
  candidates: string[];
  anchor?: { x: number; y: number } | null;
  /** Fusionne `name` avec `other` ; rejette avec le message du service si l'édition échoue. */
  onPick: (other: string) => Promise<void>;
  onClose: () => void;
}

export function MergeVariablePicker({ name, candidates, anchor = null, onPick, onClose }: MergeVariablePickerProps): ReactElement {
  const [active, setActive] = useState(0);
  useMenuEscape(true, onClose);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const list = useRef<HTMLUListElement | null>(null);

  async function pick(other: string | undefined) {
    if (!other || busy) return;
    setBusy(true);
    setError(null);
    try {
      await onPick(other);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
      setBusy(false);
    }
  }

  /** Les touches du sélecteur ne remontent pas aux raccourcis du C. */
  function onKeyDown(event: ReactKeyboardEvent<HTMLElement>) {
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive((index) => Math.min(index + 1, Math.max(candidates.length - 1, 0)));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive((index) => Math.max(index - 1, 0));
    } else if (event.key === "Enter") {
      event.preventDefault();
      void pick(candidates[active]);
    }
  }

  const style = anchor
    ? { left: Math.max(8, Math.min(anchor.x, window.innerWidth - 328)), top: Math.max(8, Math.min(anchor.y, window.innerHeight - 300)) }
    : { left: "50%", top: "20%", transform: "translateX(-50%)" };

  return (
    <div
      className="fixed inset-0 z-50"
      data-merge-variables
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div role="dialog" aria-label="Merge variables" onKeyDown={onKeyDown} style={style} className={`${CARD_CLASS} absolute w-[320px] max-w-full`}>
        <div className={CARD_HEAD_CLASS}>
          <span className={`${CARD_TITLE_CLASS} min-w-0 truncate`}>
            Merge <span className="font-mono text-iris-soft">{name}</span> with
          </span>
          <KeyCap>Esc</KeyCap>
        </div>
        <div className={CARD_BODY_CLASS}>
          {candidates.length === 0 ? (
            <p className="px-1 py-2 text-[calc(11.5px*var(--uv-ui-scale))] text-t3">No other variables in this function</p>
          ) : (
            <ul
              ref={list}
              role="listbox"
              aria-label="Variables"
              tabIndex={0}
              autoFocus
              className="max-h-[220px] overflow-y-auto focus:outline-none"
            >
              {candidates.map((candidate, index) => (
                <li
                  key={candidate}
                  role="option"
                  aria-selected={index === active}
                  onMouseEnter={() => setActive(index)}
                  onClick={() => void pick(candidate)}
                  className={`cursor-pointer rounded-md px-2 py-1 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t1 ${index === active ? "bg-elevated outline-[1px] outline-border" : ""}`}
                >
                  {candidate}
                </li>
              ))}
            </ul>
          )}
          {error ? (
            <p
              role="alert"
              className="rounded-md border border-danger-line bg-danger-tint/15 px-2 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] leading-[1.35] text-danger"
            >
              {error}
            </p>
          ) : null}
          <div className="flex justify-end">
            <button type="button" className={CANCEL_CLASS} onClick={onClose}>
              Cancel
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
