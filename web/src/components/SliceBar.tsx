/**
 * Barre de slice (G8) : bandeau fin sous l'en-tête du C — `Forward slice: <jeton> · <N> tokens`, sélecteur
 * Forward | Backward et `Clear`. Le surlignage lui-même est posé par `slice-highlight.ts`.
 */
import type { SliceDirection } from "../api/ghidra-decompiler";
import { CANCEL_CLASS } from "./InlineEditor";
import { Segmented } from "./Segmented";

export interface SliceBarProps {
  direction: SliceDirection;
  /** Nom du jeton d'origine, tel qu'affiché dans le C. */
  token: string;
  count: number;
  /** Une requête est en cours : le compteur est celui du résultat précédent. */
  loading?: boolean;
  onDirection: (direction: SliceDirection) => void;
  onClear: () => void;
}

export function sliceLabel(direction: SliceDirection, token: string, count: number): string {
  return `${direction === "forward" ? "Forward" : "Backward"} slice: ${token} · ${count} ${count === 1 ? "token" : "tokens"}`;
}

export function SliceBar({ direction, token, count, loading = false, onDirection, onClear }: SliceBarProps) {
  return (
    <div
      data-slice-bar
      aria-busy={loading || undefined}
      className="flex shrink-0 items-center gap-2 border-b border-border bg-well px-3.5 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] text-t2"
    >
      <span role="status" className="min-w-0 flex-1 truncate font-mono text-t1">
        {sliceLabel(direction, token, count)}
      </span>
      <Segmented
        label="Slice direction"
        size="sm"
        segments={[
          { id: "forward", label: "Forward", pressed: direction === "forward", onClick: () => onDirection("forward") },
          { id: "backward", label: "Backward", pressed: direction === "backward", onClick: () => onDirection("backward") },
        ]}
      />
      <button type="button" className={CANCEL_CLASS} onClick={onClear}>
        Clear
      </button>
    </div>
  );
}
