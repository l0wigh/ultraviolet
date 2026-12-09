/**
 * Éditeur d'assembleur d'un patch (`Shift+A`).
 *
 * Le champ est prérempli avec l'instruction de la ligne. Chaque frappe part en
 * `POST /api/uv/patches {kind:"asm", dryRun:true}` après 150 ms et affiche
 * `bytes (n bytes)` ainsi que les instructions recouvertes. `pa` encode au plus
 * court : le complément en NOP est le cas **normal**, et l'aperçu le dit.
 * Entrée écrit le patch, Échap annule ; `assemble-failed` s'affiche sans fermer.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import type { PatchPreview } from "../api/types";
import { service } from "../api/service";

/** Debounce de l'aperçu `dryRun`. */
export const PREVIEW_DEBOUNCE_MS = 150;

export interface PatchAsmEditorProps {
  address: string;
  /** Instruction d'origine (préremplissage). */
  initial: string;
  /** Écrit le patch ; le parent applique les effets. */
  onCommit: (address: string, asm: string) => Promise<void>;
  onCancel: () => void;
  /** Aperçu injecté par les tests ; par défaut `service.createPatch`. */
  preview?: (address: string, asm: string) => Promise<PatchPreview>;
}

export function PatchAsmEditor({ address, initial, onCommit, onCancel, preview }: PatchAsmEditorProps) {
  const [value, setValue] = useState(initial);
  const [result, setResult] = useState<PatchPreview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const busy = useRef(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  /**
   * Le focus est posé **sans** défilement : `autoFocus` faisait sauter la vue
   * en bas du listing, la ligne éditée sortait de l'écran.
   */
  useEffect(() => {
    inputRef.current?.focus({ preventScroll: true });
  }, []);

  const dryRun = useCallback(
    async (asm: string) => {
      const call =
        preview ??
        ((at: string, text: string) =>
          service.createPatch({ kind: "asm", address: at, asm: text, dryRun: true }).then((payload) => {
            if (!("preview" in payload)) throw new Error("No preview returned.");
            return payload.preview;
          }));
      return call(address, asm);
    },
    [address, preview],
  );

  // Aperçu pendant la frappe (150 ms), silencieux en cas d'échec réseau.
  useEffect(() => {
    const text = value.trim();
    if (text.length === 0) {
      setResult(null);
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      dryRun(text)
        .then((payload) => {
          if (cancelled) return;
          setResult(payload);
          setError(null);
        })
        .catch((cause: unknown) => {
          if (cancelled) return;
          setResult(null);
          // `assemble-failed` : l'instruction fautive est dans le message
          setError(cause instanceof Error ? cause.message : String(cause));
        });
    }, PREVIEW_DEBOUNCE_MS);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [dryRun, value]);

  const submit = useCallback(async () => {
    if (busy.current) return;
    busy.current = true;
    setSaving(true);
    try {
      await onCommit(address, value.trim());
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
      setSaving(false);
    } finally {
      busy.current = false;
    }
  }, [address, onCommit, value]);

  const bytes = result ? `${result.patched.replace(/(.{2})/g, "$1 ").trim()} (${result.size} bytes)` : null;
  const overlaps = (result?.overwritten.length ?? 0) > 1;

  return (
    <form
      data-patch-editor={address}
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
      className="mt-1 flex shrink-0 flex-col gap-1 rounded-md border border-horizon-glow/50 bg-night-violet p-2"
    >
      <div className="flex items-center gap-2">
        <span className="font-mono text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">{address}</span>
        <input
          autoComplete="off"
          spellCheck={false}
          ref={inputRef}
          aria-label="Assembly"
          value={value}
          disabled={saving}
          onChange={(event) => setValue(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Escape") {
              event.preventDefault();
              onCancel();
            }
            if (event.key === "Enter") {
              event.preventDefault();
              void submit();
            }
          }}
          className="min-w-0 flex-1 rounded-md border border-glass-white-10 bg-glass-white-04 px-2 py-[2px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none"
        />
        <button
          type="submit"
          disabled={saving}
          className="rounded-md border border-horizon-glow/60 bg-horizon-glow/15 px-3 py-[2px] text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz disabled:opacity-50"
        >
          {saving ? "Saving…" : "Patch"}
        </button>
        <button type="button" onClick={onCancel} className="rounded-md border border-glass-white-10 px-3 py-[2px] text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac">
          Cancel
        </button>
      </div>
      {bytes ? (
        <p data-patch-preview="" className="font-mono text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac">
          bytes {bytes}
        </p>
      ) : null}
      {result && result.overwritten.length > 0 ? (
        <p
          data-patch-overwritten=""
          className={["text-[calc(11px*var(--uv-ui-scale))]", overlaps ? "text-warning" : "text-dim-fog"].join(" ")}
        >
          overwrites: {result.overwritten.join(" · ")}
          {overlaps ? " — the tail is NOP-filled so no instruction is cut" : ""}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="text-[calc(11px*var(--uv-ui-scale))] text-danger">
          {error}
        </p>
      ) : null}
    </form>
  );
}
