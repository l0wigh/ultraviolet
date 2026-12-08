/**
 * Roving tabindex partagé par les groupes de boutons à choix unique
 * (segments de vue, onglets du panneau latéral, onglets du tiroir Debug).
 *
 * Un seul élément du groupe est dans l'ordre de tabulation (l'actif, sinon le
 * premier) ; ← → déplacent le focus avec bouclage, Début/Fin vont aux
 * extrémités. Le focus ne change que le focus : l'activation reste celle du
 * groupe (clic, Entrée, Espace).
 */
import { useCallback, useRef, type KeyboardEvent } from "react";

/** Marqueur posé sur chaque élément participant. */
export const ROVING_ITEM = "data-roving-item";

export function useRovingTabindex(activeIndex: number, count: number) {
  const ref = useRef<HTMLDivElement | null>(null);
  const tabbable = activeIndex >= 0 && activeIndex < count ? activeIndex : 0;

  const onKeyDown = useCallback((event: KeyboardEvent<HTMLElement>) => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const items = Array.from(ref.current?.querySelectorAll<HTMLElement>(`[${ROVING_ITEM}]:not([disabled])`) ?? []);
    if (items.length === 0) return;
    const current = items.indexOf(document.activeElement as HTMLElement);
    let next = -1;
    if (event.key === "ArrowRight") next = (current + 1) % items.length;
    else if (event.key === "ArrowLeft") next = (current <= 0 ? items.length : current) - 1;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = items.length - 1;
    if (next < 0) return;
    event.preventDefault();
    items[next]?.focus();
    items[next]?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }, []);

  /** Props à poser sur le i-ième élément. */
  const itemProps = (index: number) => ({ [ROVING_ITEM]: "", tabIndex: index === tabbable ? 0 : -1 }) as const;

  return { ref, onKeyDown, itemProps };
}
