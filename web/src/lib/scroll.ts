/**
 * Position de défilement conservée à travers un rechargement de contenu.
 *
 * Le C est rechargé après une édition : si c'est la même fonction, la vue doit
 * rester où elle était. Si le nouveau contenu est plus court, la position est
 * bornée — mais uniquement quand la mise en page est connue : jsdom renvoie
 * `scrollHeight = 0`, et borner à zéro y perdrait la valeur testée.
 */
export interface ScrollPosition {
  top: number;
  left: number;
}

export interface ScrollBox {
  scrollHeight: number;
  clientHeight: number;
  scrollWidth: number;
  clientWidth: number;
}

export function clampScroll(position: ScrollPosition, box: ScrollBox): ScrollPosition {
  const maxTop = Math.max(0, box.scrollHeight - box.clientHeight);
  const maxLeft = Math.max(0, box.scrollWidth - box.clientWidth);
  return {
    top: box.scrollHeight > 0 ? Math.min(position.top, maxTop) : position.top,
    left: box.scrollWidth > 0 ? Math.min(position.left, maxLeft) : position.left,
  };
}

/** Applique une position bornée à un élément défilant. */
export function restoreScroll(element: HTMLElement | null, position: ScrollPosition | null): void {
  if (!element || !position) return;
  const bounded = clampScroll(position, element);
  element.scrollTop = bounded.top;
  element.scrollLeft = bounded.left;
}
