/**
 * Normalisation de l'état d'historique renvoyé par le service.
 *
 * Le contrat (`docs/CONTRACT-edit.md`) décrit `{ epoch, undo, redo, canUndo,
 * canRedo }`, mais l'annulation d'une action **structurelle** sur ghidra répond
 * aujourd'hui `{ action: "restore", value: "code", code: null, canUndo,
 * canRedo }` — sans `undo`, `redo` ni `epoch`. Lire `state.undo.length` y lève
 * une exception de rendu qui vidait toute la page.
 *
 * L'UI ne suppose donc jamais la forme : `normalizeEditState` garantit les
 * tableaux et les booléens, et retombe sur `epoch: 0` quand il manque.
 */
import type { Edit, EditState } from "../api/types";

type Loose = Partial<EditState> & {
  action?: string;
  value?: unknown;
  canUndo?: boolean;
  canRedo?: boolean;
  epoch?: number;
};

const asArray = (value: unknown): Edit[] => (Array.isArray(value) ? (value as Edit[]) : []);

/**
 * La réponse porte-t-elle l'historique ? (`canUndo` ou `undo`). Une réponse d'édition qui n'en dit rien
 * ne doit pas être lue comme « rien à annuler » (UV-003) : l'appelant relit `/edits`.
 */
export function carriesEditHistory(payload: unknown): boolean {
  const state = (payload ?? {}) as Loose;
  return typeof state.canUndo === "boolean" || Array.isArray(state.undo);
}

export function normalizeEditState(payload: unknown): EditState {
  const state = (payload ?? {}) as Loose;
  const undo = asArray(state.undo);
  const redo = asArray(state.redo);
  return {
    epoch: typeof state.epoch === "number" ? state.epoch : 0,
    undo,
    redo,
    // un service qui ne renvoie que `canUndo`/`canRedo` reste exploitable
    canUndo: typeof state.canUndo === "boolean" ? state.canUndo : undo.length > 0,
    canRedo: typeof state.canRedo === "boolean" ? state.canRedo : redo.length > 0,
  };
}

/** Libellé de la prochaine annulation, sans supposer que `undo` existe. */
export function undoLabel(state: EditState | null | undefined): string | null {
  const entry = state?.undo?.[(state.undo?.length ?? 0) - 1];
  return entry?.label ?? null;
}

/** Libellé du prochain rétablissement. */
export function redoLabel(state: EditState | null | undefined): string | null {
  const entry = state?.redo?.[(state.redo?.length ?? 0) - 1];
  return entry?.label ?? null;
}
