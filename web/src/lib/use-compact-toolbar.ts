/**
 * Barre d'actions du workspace : sous 1280 px, les actions secondaires (Analysis, Scripts, Compare)
 * passent dans le menu « More » au lieu de pousser la barre hors de l'écran.
 *
 * Le seuil est une media query (`max-width`), pas une mesure du DOM : le rendu ne dépend que de la largeur
 * de la fenêtre. Sans `matchMedia` (jsdom) ou avec un `matchMedia` qui répond « non » à tout, la barre
 * reste complète : les tests qui ne s'intéressent pas à la largeur n'ont rien à régler.
 */
import { useSyncExternalStore } from "react";

export const COMPACT_TOOLBAR_QUERY = "(max-width: 1279px)";

function subscribe(onChange: () => void): () => void {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return () => undefined;
  const query = window.matchMedia(COMPACT_TOOLBAR_QUERY);
  query.addEventListener?.("change", onChange);
  return () => query.removeEventListener?.("change", onChange);
}

function snapshot(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  return window.matchMedia(COMPACT_TOOLBAR_QUERY).matches === true;
}

/** `true` quand la fenêtre est plus étroite que 1280 px. */
export function useCompactToolbar(): boolean {
  return useSyncExternalStore(subscribe, snapshot, () => false);
}
