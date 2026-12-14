/**
 * Surlignage du slice (G8) par l'**API CSS Custom Highlight**, sur le même modèle que `highlight.ts` :
 * aucune modification du DOM du C, des `Range` posés dans `CSS.highlights` sous le nom
 * `ultraviolet-slice` (règle `::highlight(ultraviolet-slice)` de `index.css`).
 *
 * Les éléments à surligner sont ceux qui portent `data-token-id` (`t<index>`, contrat G8 § 0).
 */

/** Nom du surlignage, utilisé par la règle `::highlight()` de `index.css`. */
export const SLICE_HIGHLIGHT = "ultraviolet-slice";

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

/** Un `Range` par élément `[data-token-id]` du conteneur dont l'identifiant est dans `ids` (ordre du document). */
export function rangesForTokens(container: ParentNode, ids: readonly string[]): Range[] {
  if (ids.length === 0) return [];
  const wanted = new Set(ids);
  const ranges: Range[] = [];
  for (const element of container.querySelectorAll<HTMLElement>("[data-token-id]")) {
    const id = element.getAttribute("data-token-id");
    if (!id || !wanted.has(id)) continue;
    const range = document.createRange();
    range.selectNodeContents(element);
    ranges.push(range);
  }
  return ranges;
}

/** Surligne ces plages (aucune : retire le surlignage) ; `false` si l'API n'est pas disponible. */
export function setSliceHighlight(ranges: readonly Range[]): boolean {
  const api = registry();
  if (!api) return false;
  try {
    if (ranges.length === 0) api.highlights.delete(SLICE_HIGHLIGHT);
    else api.highlights.set(SLICE_HIGHLIGHT, new api.Highlight(...ranges));
    return true;
  } catch {
    return false;
  }
}

/** Retire le surlignage du slice. */
export function clearSliceHighlight(): void {
  registry()?.highlights.delete(SLICE_HIGHLIGHT);
}
