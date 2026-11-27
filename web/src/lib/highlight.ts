/**
 * Surlignage de la ligne C suivie, par l'**API CSS Custom Highlight**
 * (`CSS.highlights` + `::highlight()`), disponible dans Chromium.
 *
 * Choisie plutôt qu'un calque `div` positionné en absolu parce qu'elle ne
 * touche ni au DOM ni aux styles du PTML : aucune `span` insérée (le clic sur
 * une expression reste intact, ce que la version précédente cassait), aucun
 * élément ajouté dans le conteneur, et le surlignage suit le texte
 * automatiquement au défilement et au redimensionnement — il n'y a donc rien à
 * recalculer. Le calque, lui, aurait demandé de repositionner une boîte à
 * chaque `scroll` et `resize`, et aurait changé `innerHTML` du conteneur.
 *
 * Si l'API manque (autres navigateurs, jsdom), `setSyncHighlight` rend `false`
 * et l'appelant garde le défilement : la fonctionnalité dégrade sans casser.
 */

/** Nom du surlignage, utilisé par la règle `::highlight()` de `index.css`. */
export const SYNC_HIGHLIGHT = "ultraviolet-sync-line";

interface HighlightRegistry {
  set: (name: string, highlight: unknown) => void;
  delete: (name: string) => void;
}

interface HighlightCtor {
  new (...ranges: Range[]): unknown;
}

function registry(): { highlights: HighlightRegistry; Highlight: HighlightCtor } | null {
  const css = (globalThis as { CSS?: { highlights?: HighlightRegistry } }).CSS;
  const ctor = (globalThis as { Highlight?: HighlightCtor }).Highlight;
  if (!css?.highlights || typeof ctor !== "function") return null;
  return { highlights: css.highlights, Highlight: ctor };
}

/** Applique le surlignage à une plage ; `false` si l'API n'est pas disponible. */
export function setSyncHighlight(range: Range | null): boolean {
  const api = registry();
  if (!api) return false;
  try {
    if (!range) {
      api.highlights.delete(SYNC_HIGHLIGHT);
      return true;
    }
    api.highlights.set(SYNC_HIGHLIGHT, new api.Highlight(range));
    return true;
  } catch {
    return false;
  }
}

/** Retire le surlignage de synchronisation. */
export function clearSyncHighlight(): void {
  registry()?.highlights.delete(SYNC_HIGHLIGHT);
}

/** L'API est-elle utilisable dans ce navigateur ? */
export function syncHighlightSupported(): boolean {
  return registry() !== null;
}
