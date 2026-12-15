/**
 * Défilement de suivi pour le split view.
 *
 * En split, la vue « en face » doit suivre la sélection, mais **seulement**
 * quand la ligne concernée n'est pas déjà entièrement visible : sinon chaque
 * frappe ferait sauter la vue. Le défilement ne touche que le conteneur de la
 * vue opposée (jamais la page, jamais la vue de travail).
 */
export interface FollowResult {
  scrolled: boolean;
  /** `already-visible` : rien à faire ; `nearest` : mise en vue ; `center` : hors champ. */
  reason: "missing" | "already-visible" | "nearest" | "center";
}

/** Bornes d'un élément, ou `null` si la mise en page n'est pas disponible. */
function boxOf(element: Element): { top: number; bottom: number } | null {
  const rect = (element as HTMLElement).getBoundingClientRect?.();
  if (!rect) return null;
  if (rect.width === 0 && rect.height === 0 && rect.top === 0 && rect.bottom === 0) return null;
  return { top: rect.top, bottom: rect.bottom };
}

export function followIntoView(
  container: HTMLElement | null | undefined,
  target: HTMLElement | null | undefined,
  scrollIntoView: (options?: ScrollIntoViewOptions) => void = (options) =>
    target?.scrollIntoView?.(options),
): FollowResult {
  if (!container || !target) return { scrolled: false, reason: "missing" };

  const view = boxOf(container);
  const line = boxOf(target);
  // pas de mise en page (jsdom) : on laisse `scrollIntoView` décider, sur le
  // seul élément visé, et on ne touche jamais au conteneur parent.
  if (!view || !line) {
    scrollIntoView({ block: "nearest", inline: "nearest" });
    return { scrolled: true, reason: "nearest" };
  }

  const visible = line.top >= view.top && line.bottom <= view.bottom;
  if (visible) return { scrolled: false, reason: "already-visible" };

  const above = line.top < view.top;
  scrollIntoView({ block: "center", inline: "nearest" });
  return { scrolled: true, reason: above ? "center" : "nearest" };
}

/** Rectangle minimal d'une plage (ligne C rendue en `Range`). */
export interface RectBox {
  top: number;
  bottom: number;
}

/**
 * Suit une **plage** (Range du C) dans son conteneur défilant, en n'ajustant
 * que `scrollTop` du conteneur. La ligne est centrée dès qu'elle n'est pas
 * entièrement visible ; si elle l'est déjà, rien ne bouge (sinon chaque frappe
 * ferait sauter le volet).
 */
export function followRectIntoView(
  container: HTMLElement | null | undefined,
  target: RectBox | null | undefined,
): FollowResult {
  if (!container || !target) return { scrolled: false, reason: "missing" };
  const view = container.getBoundingClientRect?.();
  if (!view || (view.height === 0 && view.top === 0 && view.bottom === 0)) {
    return { scrolled: false, reason: "missing" };
  }
  const visible = target.top >= view.top && target.bottom <= view.bottom;
  if (visible) return { scrolled: false, reason: "already-visible" };

  const viewport = view.height;
  const height = Math.max(0, target.bottom - target.top);
  const offset = target.top - view.top;
  // position du haut de la ligne pour la centrer dans le volet
  const centered = offset - (viewport - height) / 2;
  container.scrollTop += centered;
  return { scrolled: true, reason: target.top < view.top ? "center" : "nearest" };
}

/**
 * Suit une **ligne de hauteur fixe** d'une liste virtualisée (le désassemblage linéaire) : la
 * ligne n'est pas forcément dans le DOM, sa position se calcule (`index * rowHeight`). Même règle
 * que les autres suivis : rien ne bouge si la ligne est entièrement visible, sinon elle est
 * **centrée** (jamais collée au bord). Seul `scrollTop` du conteneur est modifié.
 */
export function followRowIntoView(
  container: HTMLElement | null | undefined,
  index: number,
  rowHeight: number,
  fallbackViewport = 400,
): FollowResult {
  if (!container || index < 0 || !(rowHeight > 0)) return { scrolled: false, reason: "missing" };
  const viewport = container.clientHeight > 0 ? container.clientHeight : fallbackViewport;
  const top = index * rowHeight;
  const bottom = top + rowHeight;
  if (top >= container.scrollTop && bottom <= container.scrollTop + viewport) {
    return { scrolled: false, reason: "already-visible" };
  }
  const above = top < container.scrollTop;
  container.scrollTop = Math.max(0, top - (viewport - rowHeight) / 2);
  return { scrolled: true, reason: above ? "center" : "nearest" };
}
