/**
 * Menu « Patch » d'une instruction ASM, commun aux trois moteurs.
 *
 * Les entrées et leurs raccourcis sont ceux du clavier (Shift+A, Shift+N,
 * Shift+J, Shift+R) ; aucune logique de patch ici : le parent applique.
 */
import { useEffect, type ReactNode } from "react";
import { MenuGroups, MenuItem } from "./MenuItem";

export interface PatchMenuActions {
  address: string;
  /** Saut conditionnel : « Invert jump » n'existe que là. */
  conditional: boolean;
  /** L'instruction est couverte par un patch : « Revert patch » apparaît. */
  patched: boolean;
  /** `undefined` : l'éditeur d'assembleur n'est pas disponible (démo). */
  onAssemble?: (address: string) => void;
  onNop: (address: string) => void;
  onInvert: (address: string) => void;
  onRevert: (address: string) => void;
}

/** Une action de patch applicable : source unique du menu clic droit et de la barre du pied. */
export interface PatchEntry {
  id: "assemble" | "nop" | "invert" | "revert";
  /** Libellé complet (menu). */
  label: string;
  /** Libellé court (barre du pied). */
  short: string;
  shortcut: string;
  run: () => void;
}

/** Actions disponibles pour cette instruction, dans l'ordre : règles communes au menu et à la barre. */
export function patchEntries(actions: PatchMenuActions): PatchEntry[] {
  const entries: PatchEntry[] = [];
  if (actions.onAssemble) {
    const assemble = actions.onAssemble;
    entries.push({ id: "assemble", label: "Patch instruction…", short: "Patch…", shortcut: "Shift+A", run: () => assemble(actions.address) });
  }
  entries.push({ id: "nop", label: "NOP instruction", short: "NOP", shortcut: "Shift+N", run: () => actions.onNop(actions.address) });
  if (actions.conditional) {
    entries.push({ id: "invert", label: "Invert jump", short: "Invert", shortcut: "Shift+J", run: () => actions.onInvert(actions.address) });
  }
  if (actions.patched) {
    entries.push({ id: "revert", label: "Revert patch", short: "Revert", shortcut: "Shift+R", run: () => actions.onRevert(actions.address) });
  }
  return entries;
}

/** Entrées du groupe « patch » (à insérer dans un menu existant). */
export function patchMenuItems(actions: PatchMenuActions, close: () => void): ReactNode[] {
  return patchEntries(actions).map((entry) => (
    <MenuItem key={`patch-${entry.id}`} shortcut={entry.shortcut} onClick={() => { close(); entry.run(); }}>
      {entry.label}
    </MenuItem>
  ));
}

/** Menu autonome (vue ASM l'ancien moteur) : groupe « patch » seul, fermé par Échap ou un clic ailleurs. */
export function PatchMenu({
  x,
  y,
  onClose,
  ...actions
}: PatchMenuActions & { x: number; y: number; onClose: () => void }) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        // Échap ferme le menu, pas la vue derrière (capture + arrêt)
        event.preventDefault();
        event.stopImmediatePropagation();
        onClose();
      }
    };
    const onDown = (event: MouseEvent) => {
      if (event.target instanceof HTMLElement && event.target.closest("[data-patch-menu]")) return;
      onClose();
    };
    window.addEventListener("keydown", onKey, true);
    window.addEventListener("mousedown", onDown);
    return () => {
      window.removeEventListener("keydown", onKey, true);
      window.removeEventListener("mousedown", onDown);
    };
  }, [onClose]);
  return (
    <div
      role="menu"
      aria-label="Patch"
      data-patch-menu
      style={{ position: "fixed", left: x, top: y }}
      className="z-50 min-w-[200px] rounded-lg border border-glass-white-10 bg-night-violet p-1 text-[calc(12px*var(--uv-ui-scale))] shadow-lg"
    >
      <MenuGroups groups={[{ name: "patch", items: patchMenuItems(actions, onClose) }]} />
    </div>
  );
}
