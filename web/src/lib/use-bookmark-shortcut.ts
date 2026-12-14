/**
 * `Ctrl+D` : pose / modifie un signet sur la ligne ASM ou Listing sélectionnée (G9, SPEC § 1.4 et § 4).
 *
 * - `preventDefault()` : sinon le navigateur ouvre « Ajouter aux favoris » ;
 * - inactif dans un champ de saisie ; ne capte jamais `d` seul (define-data) ni `Ctrl+Shift+D` ;
 * - la ligne ciblée est celle que les vues marquent `data-selected="true"` (`data-row`), dans le Listing quand
 *   il a le focus, sinon dans l'ASM.
 */
import { useEffect, useRef } from "react";
import { focusIsEditable, keyZone } from "./focus";

export interface BookmarkTarget {
  /** Adresse telle que la ligne la porte (`data-row`). */
  address: string;
  element: HTMLElement;
}

/** Ligne sélectionnée de la vue qui a le clavier ; `null` quand aucune ligne d'adresse n'est sélectionnée. */
export function selectedRow(): BookmarkTarget | null {
  const zone = keyZone();
  const panes = zone === "listing" ? ['[data-pane="listing"]', '[data-pane="asm"]'] : ['[data-pane="asm"]', '[data-pane="listing"]'];
  for (const pane of panes) {
    const element = document.querySelector<HTMLElement>(`${pane} [data-row][data-selected="true"]`);
    const address = element?.getAttribute("data-row");
    if (element && address) return { address, element };
  }
  return null;
}

const FLASH_ON = 400;
const FLASH_FADE = 450;

/**
 * Flash de confirmation (SPEC § 3) : surlignage 400 ms puis fondu 450 ms, par l'attribut `data-uv-flash`
 * (feuille `index.css`). Relit la ligne par adresse : la vue a pu la recréer entre-temps.
 */
export function flashRow(address: string, fallback?: HTMLElement | null): void {
  const find = (): HTMLElement | null => {
    const escaped = typeof CSS !== "undefined" && CSS.escape ? CSS.escape(address) : address;
    return document.querySelector<HTMLElement>(`[data-row="${escaped}"]`) ?? (fallback?.isConnected ? fallback : null);
  };
  const element = find();
  if (!element) return;
  element.setAttribute("data-uv-flash", "on");
  window.setTimeout(() => {
    const current = find() ?? element;
    current.setAttribute("data-uv-flash", "fade");
    window.setTimeout(() => (find() ?? current).removeAttribute("data-uv-flash"), FLASH_FADE);
  }, FLASH_ON);
}

/** Pose l'écouteur `Ctrl+D` ; `onOpen` reçoit la ligne ciblée. Sans ligne sélectionnée, la touche est quand même absorbée. */
export function useBookmarkShortcut(enabled: boolean, onOpen: (target: BookmarkTarget) => void): void {
  const handler = useRef(onOpen);
  handler.current = onOpen;
  useEffect(() => {
    if (!enabled) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() !== "d" || !(event.ctrlKey || event.metaKey) || event.shiftKey || event.altKey) return;
      if (event.defaultPrevented || focusIsEditable()) return;
      const target = event.target as HTMLElement | null;
      if (target && (["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName) || target.isContentEditable)) return;
      event.preventDefault();
      const row = selectedRow();
      if (row) handler.current(row);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [enabled]);
}
