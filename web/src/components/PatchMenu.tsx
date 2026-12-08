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

/** Entrées du groupe « patch » (à insérer dans un menu existant). */
export function patchMenuItems(actions: PatchMenuActions, close: () => void): ReactNode[] {
  const items: ReactNode[] = [];
  if (actions.onAssemble) {
    const assemble = actions.onAssemble;
    items.push(
      <MenuItem key="patch-asm" shortcut="Shift+A" onClick={() => { close(); assemble(actions.address); }}>
        Patch instruction…
      </MenuItem>,
    );
  }
  items.push(
    <MenuItem key="patch-nop" shortcut="Shift+N" onClick={() => { close(); actions.onNop(actions.address); }}>
      NOP instruction
    </MenuItem>,
  );
  if (actions.conditional) {
    items.push(
      <MenuItem key="patch-invert" shortcut="Shift+J" onClick={() => { close(); actions.onInvert(actions.address); }}>
        Invert jump
      </MenuItem>,
    );
  }
  if (actions.patched) {
    items.push(
      <MenuItem key="patch-revert" shortcut="Shift+R" onClick={() => { close(); actions.onRevert(actions.address); }}>
        Revert patch
      </MenuItem>,
    );
  }
  return items;
}

/** Menu autonome (vue ASM rev.ng) : groupe « patch » seul, fermé par Échap ou un clic ailleurs. */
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
      className="z-50 min-w-[200px] rounded border border-glass-white-10 bg-night-violet p-1 text-[calc(12px*var(--uv-ui-scale))] shadow-lg"
    >
      <MenuGroups groups={[{ name: "patch", items: patchMenuItems(actions, onClose) }]} />
    </div>
  );
}
