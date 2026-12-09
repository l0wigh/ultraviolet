/**
 * Localisation d'une ligne C dans un PTML de l'ancien moteur, **sans toucher au DOM**.
 *
 * Le PTML ne pose pas un élément par ligne : des `div` imbriqués en
 * `display: contents` portent les jetons, et les retours à la ligne vivent
 * **dans les nœuds de texte**. Un `Range` construit sur ces nœuds couvre donc
 * exactement la ligne demandée, quelle que soit la structure, et son rectangle
 * (`getBoundingClientRect`) sert au défilement comme au surlignage — sans aucun
 * `span` inséré, ce qui laisse le clic sur les expressions intact.
 */

export interface TextNodeSpan {
  node: Text;
  /** Décalage du nœud dans le texte concaténé du conteneur. */
  start: number;
  /** Décalage de fin (exclu). */
  end: number;
}

/** Nœuds de texte du conteneur, avec leurs décalages dans le texte concaténé. */
export function textNodes(container: Node): TextNodeSpan[] {
  const spans: TextNodeSpan[] = [];
  const walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT);
  let offset = 0;
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const text = node as Text;
    const length = text.length;
    spans.push({ node: text, start: offset, end: offset + length });
    offset += length;
  }
  return spans;
}

/** Texte complet du conteneur, tel que le parcourt la correspondance. */
export function containerText(container: Node): string {
  return (container.textContent ?? "").replace(/\r\n?/g, "\n");
}

export interface LineSpan {
  /** Décalage du premier caractère de la ligne. */
  start: number;
  /** Décalage de fin, **hors** retour à la ligne. */
  end: number;
}

/**
 * Bornes d'une ligne (1 = première) dans le texte concaténé du conteneur.
 * `null` si la ligne n'existe pas (numéro hors document).
 */
export function lineSpan(container: Node, line: number): LineSpan | null {
  if (!Number.isFinite(line) || line < 1) return null;
  const text = containerText(container);
  let start = 0;
  let current = 1;
  for (let index = 0; index < text.length; index += 1) {
    if (current === line) break;
    if (text[index] === "\n") {
      current += 1;
      start = index + 1;
    }
  }
  if (current < line) return null;
  const newline = text.indexOf("\n", start);
  const end = newline < 0 ? text.length : newline;
  return { start, end };
}

/** Texte exact d'une ligne (sans le retour à la ligne final). */
export function textOfLine(container: Node, line: number): string | null {
  const span = lineSpan(container, line);
  if (!span) return null;
  return containerText(container).slice(span.start, span.end);
}

/** Convertit un décalage global en (nœud, décalage local) ; dernier nœud par défaut. */
function locate(spans: TextNodeSpan[], offset: number): { span: TextNodeSpan; offset: number } | null {
  if (spans.length === 0) return null;
  for (const span of spans) {
    if (offset < span.end) return { span, offset: Math.max(0, offset - span.start) };
  }
  const last = spans[spans.length - 1]!;
  return { span: last, offset: last.node.length };
}

/**
 * `Range` couvrant exactement la ligne demandée. Le conteneur n'est pas
 * modifié : la plage ne fait que désigner des nœuds existants.
 */
export function rangeForLine(container: HTMLElement, line: number): Range | null {
  const span = lineSpan(container, line);
  if (!span) return null;
  const spans = textNodes(container);
  const start = locate(spans, span.start);
  const end = locate(spans, span.end);
  if (!start || !end) return null;
  const range = document.createRange();
  range.setStart(start.span.node, start.offset);
  range.setEnd(end.span.node, end.offset);
  return range;
}
