/**
 * Popover « Override call signature » (G8) : champ C pour la signature du site d'appel, `Clear override`,
 * `Cancel`, `Apply`. Une signature invalide (400) s'affiche sous le champ, qui passe en erreur.
 */
import { useState, type KeyboardEvent as ReactKeyboardEvent, type ReactElement } from "react";
import { ghidraDecompiler, GhidraDecompilerError } from "../api/ghidra-decompiler";
import { useMenuEscape } from "../lib/use-menu-escape";
import { CANCEL_CLASS, CARD_BODY_CLASS, CARD_CLASS, CARD_HEAD_CLASS, CARD_TITLE_CLASS, fieldBorder, KeyCap, SAVE_CLASS } from "./InlineEditor";
import { SECONDARY_CLASS } from "./InlineRefPopover";

export interface CallOverridePopoverProps {
  /** Adresse (service) de l'instruction d'appel. */
  callAddress: string;
  /** Nom de la fonction appelée, pour l'en-tête. */
  calleeName: string;
  anchor?: { x: number; y: number } | null;
  onClose: () => void;
  /** Édition acceptée : le parent recharge le C. */
  onApplied: (result: { cleared: boolean }) => void;
}

const FIELD_CLASS =
  "h-[26px] w-full rounded-md border bg-well px-2.5 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:outline-none";

export function describeOverrideError(cause: unknown): string {
  if (cause instanceof GhidraDecompilerError && cause.status === 400) return `Invalid call signature: ${cause.message}`;
  return cause instanceof Error ? cause.message : String(cause);
}

export function CallOverridePopover({ callAddress, calleeName, anchor = null, onClose, onApplied }: CallOverridePopoverProps): ReactElement {
  const [signature, setSignature] = useState("");
  useMenuEscape(true, onClose);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function send(value: string) {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await ghidraDecompiler.edit({ action: "call-override", target: `/address/${callAddress}`, value });
      onApplied({ cleared: value === "" });
    } catch (cause) {
      setError(describeOverrideError(cause));
      setBusy(false);
    }
  }

  /** Les touches du popover ne remontent pas aux raccourcis du C. */
  function onKeyDown(event: ReactKeyboardEvent<HTMLElement>) {
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    } else if (event.key === "Enter" && event.target instanceof HTMLInputElement) {
      event.preventDefault();
      if (signature.trim()) void send(signature.trim());
    }
  }

  const style = anchor
    ? { left: Math.max(8, Math.min(anchor.x, window.innerWidth - 408)), top: Math.max(8, Math.min(anchor.y, window.innerHeight - 220)) }
    : { left: "50%", top: "20%", transform: "translateX(-50%)" };

  return (
    <div
      className="fixed inset-0 z-50"
      data-call-override
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div role="dialog" aria-label="Override call signature" onKeyDown={onKeyDown} style={style} className={`${CARD_CLASS} absolute w-[400px] max-w-full`}>
        <div className={CARD_HEAD_CLASS}>
          <span className={`${CARD_TITLE_CLASS} min-w-0 truncate`}>
            Override call signature <span className="font-mono text-iris-soft">{calleeName}</span>
          </span>
          <KeyCap>Esc</KeyCap>
        </div>
        <div className={CARD_BODY_CLASS}>
          <input
            aria-label="Call signature"
            aria-invalid={error ? true : undefined}
            autoFocus
            autoComplete="off"
            spellCheck={false}
            placeholder="int f(char *s, int n)"
            value={signature}
            disabled={busy}
            onChange={(event) => setSignature(event.target.value)}
            className={`${FIELD_CLASS} ${fieldBorder(error)}`}
          />
          {error ? (
            <p
              role="alert"
              className="rounded-md border border-danger-line bg-danger-tint/15 px-2 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] leading-[1.35] text-danger"
            >
              {error}
            </p>
          ) : null}
          <div className="flex items-center justify-between gap-2">
            <button type="button" className={SECONDARY_CLASS} disabled={busy} onClick={() => void send("")}>
              Clear override
            </button>
            <div className="flex items-center gap-1.5">
              <button type="button" className={CANCEL_CLASS} onClick={onClose}>
                Cancel
              </button>
              <button type="button" className={SAVE_CLASS} disabled={busy || signature.trim() === ""} onClick={() => void send(signature.trim())}>
                Apply
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
