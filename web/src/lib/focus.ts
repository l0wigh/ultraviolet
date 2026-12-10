/**
 * Vrai quand le focus est dans un champ de saisie : les vues ignorent alors
 * leurs raccourcis clavier.
 *
 * Extrait de `PtmlView`, supprimé avec le moteur retiré, car les autres vues
 * (désassemblage, appels) en dépendent aussi.
 */
export function focusIsEditable(): boolean {
  const element = document.activeElement as HTMLElement | null;
  if (!element) return false;
  const tag = element.tagName.toLowerCase();
  return tag === "input" || tag === "textarea" || tag === "select" || element.isContentEditable;
}

/**
 * Vue qui détient le clavier quand plusieurs sont montées (le Listing en volet à
 * côté du C ou de l'ASM). Les raccourcis sont posés sur `window` : sans ce
 * routage, `P`, `U`, `D`, les flèches… agiraient dans les deux vues à la fois.
 *
 * Lu sur l'élément qui a le **focus** (c'est la cible de toute vraie touche) ;
 * `null` quand le focus est ailleurs (corps de page) : la vue ASM garde alors
 * ses raccourcis, le Listing en volet ne répond pas.
 */
export function keyZone(): "listing" | "view" | null {
  const element = document.activeElement;
  if (!(element instanceof Element)) return null;
  if (element.closest('[data-pane="listing"]')) return "listing";
  if (element.closest('[data-pane="asm"], [data-pane="c"]')) return "view";
  return null;
}
