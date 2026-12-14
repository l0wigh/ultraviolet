import { useEffect, useRef } from "react";
import type { TypeUsage } from "../api/ghidra-types";
import { CANCEL_CLASS, CARD_BODY_CLASS, CARD_CLASS, CARD_HEAD_CLASS, CARD_TITLE_CLASS } from "./InlineEditor";

/** Nombre d'usages nommés dans le message ; le reste est résumé par « +N more ». */
const SHOWN_USAGES = 3;

function usageLabel(usage: TypeUsage): string {
  if (usage.function) return `${usage.function} (${usage.kind})`;
  if (usage.kind === "field") return `${(usage.owner ?? "struct").split("/").pop()} field`;
  return `${usage.address ?? "global"} (${usage.kind})`;
}

/** `main (local), parse (param), +2 more` : vide si le service n'a renvoyé aucun usage. */
export function describeUsages(usages: TypeUsage[], usageCount: number): string {
  const labels = [...new Set(usages.map(usageLabel))];
  if (labels.length === 0) return "";
  const shown = labels.slice(0, SHOWN_USAGES);
  const hidden = Math.max(usageCount, usages.length) - shown.length;
  return hidden > 0 ? `${shown.join(", ")}, +${hidden} more` : shown.join(", ");
}

const DANGER_CLASS =
  "h-[26px] rounded-md border border-danger px-3 text-[calc(12px*var(--uv-ui-scale))] font-medium text-danger hover:bg-danger/10 disabled:opacity-50";

interface Props {
  name: string;
  usageCount: number;
  usages: TypeUsage[];
  busy?: boolean;
  /** Échec de la suppression forcée (le dialogue reste ouvert). */
  failure?: string | null;
  onCancel: () => void;
  onConfirm: () => void;
}

/** Suppression d'un type référencé (`409 type-in-use`) : prévient, puis `remove(path, true)` sur « Delete anyway ». */
export function TypeDeleteDialog({ name, usageCount, usages, busy = false, failure = null, onCancel, onConfirm }: Props) {
  const cancelRef = useRef<HTMLButtonElement>(null);
  const list = describeUsages(usages, usageCount);
  useEffect(() => {
    cancelRef.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      onCancel();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onCancel]);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50" data-type-delete-dialog>
      <div
        role="alertdialog"
        aria-modal="true"
        aria-label={`Delete ${name}?`}
        className={`${CARD_CLASS} w-[400px] max-w-[calc(100vw-32px)]`}
      >
        <div className={CARD_HEAD_CLASS}>
          <h2 className={`${CARD_TITLE_CLASS} min-w-0 truncate`}>Delete {name}?</h2>
        </div>
        <div className={CARD_BODY_CLASS}>
          <p
            role="alert"
            className="rounded-md border border-amber bg-amber/10 px-2.5 py-2 text-[calc(12px*var(--uv-ui-scale))] text-t1"
          >
            Referenced in {usageCount} {usageCount === 1 ? "place" : "places"}
            {list ? ` (${list})` : ""}. Deleting it reverts those to undefined *.
          </p>
          {failure ? <p className="text-[calc(11.5px*var(--uv-ui-scale))] text-danger">{failure}</p> : null}
          <div className="flex justify-end gap-2 pt-1">
            <button ref={cancelRef} type="button" onClick={onCancel} className={CANCEL_CLASS}>
              Cancel
            </button>
            <button type="button" onClick={onConfirm} disabled={busy} className={DANGER_CLASS}>
              {busy ? "Deleting…" : "Delete anyway"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
