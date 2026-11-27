/**
 * Filtrage et recherche floue, côté client.
 *
 * Les listes peuvent faire des dizaines de milliers d'entrées (5 000 fonctions,
 * 50 000 chaînes) : le filtre est une passe unique sur une chaîne déjà en
 * minuscules, sans expression régulière par élément, et les listes affichées
 * sont virtualisées par le composant.
 */

export interface ScoredMatch {
  score: number;
  /** Indices des caractères retenus dans le texte cible (surlignage). */
  indices: number[];
}

/** Recherche floue : sous-séquence, bonus pour les préfixes et les débuts de mot. */
export function fuzzyMatch(query: string, target: string): ScoredMatch | null {
  const needle = query.trim().toLowerCase();
  if (needle.length === 0) return { score: 0, indices: [] };
  const haystack = target.toLowerCase();
  const indices: number[] = [];
  let position = 0;
  let score = 0;

  for (let index = 0; index < needle.length; index += 1) {
    const found = haystack.indexOf(needle[index], position);
    if (found < 0) return null;
    indices.push(found);
    // bonus : caractère consécutif, début de chaîne ou début de mot
    if (found === position && index > 0) score += 8;
    if (found === 0) score += 12;
    if (found > 0 && /[\s_/.:-]/.test(haystack[found - 1])) score += 6;
    score += Math.max(0, 4 - (found - position));
    position = found + 1;
  }
  // les correspondances courtes sur un texte long sont moins bonnes
  score -= Math.min(20, Math.floor(target.length / 40));
  return { score, indices };
}

/** Filtre générique : garde l'ordre d'entrée, matching sur un ou plusieurs champs. */
export function filterBy<T>(
  items: readonly T[],
  query: string,
  fields: (item: T) => (string | undefined)[],
): T[] {
  const needle = query.trim().toLowerCase();
  if (needle.length === 0) return items as T[];
  const out: T[] = [];
  for (const item of items) {
    for (const field of fields(item)) {
      if (field && field.toLowerCase().includes(needle)) {
        out.push(item);
        break;
      }
    }
  }
  return out;
}

export interface HighlightPart {
  text: string;
  match: boolean;
}

/** Découpe un texte en morceaux surlignés / non surlignés (recherche littérale). */
export function highlightParts(text: string, term: string): HighlightPart[] {
  const needle = term.trim();
  if (needle.length === 0) return [{ text, match: false }];
  const lowerText = text.toLowerCase();
  const lowerNeedle = needle.toLowerCase();
  const parts: HighlightPart[] = [];
  let cursor = 0;

  for (;;) {
    const found = lowerText.indexOf(lowerNeedle, cursor);
    if (found < 0) break;
    if (found > cursor) parts.push({ text: text.slice(cursor, found), match: false });
    parts.push({ text: text.slice(found, found + needle.length), match: true });
    cursor = found + needle.length;
  }
  if (cursor < text.length) parts.push({ text: text.slice(cursor), match: false });
  return parts.length > 0 ? parts : [{ text, match: false }];
}

/** Palette : fonctions triées par score, adresse acceptée en préfixe `0x`. */
export function searchFunctions<T extends { name: string; address: string; id: string }>(
  items: readonly T[],
  query: string,
  limit = 50,
): T[] {
  const needle = query.trim();
  if (needle.length === 0) return items.slice(0, limit);
  const scored: { item: T; score: number }[] = [];
  for (const item of items) {
    const byName = fuzzyMatch(needle, item.name);
    const byAddress = needle.toLowerCase().startsWith("0x") ? fuzzyMatch(needle, item.address) : null;
    const best = Math.max(byName?.score ?? -Infinity, byAddress?.score ?? -Infinity);
    if (best > -Infinity) scored.push({ item, score: best });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, limit).map((entry) => entry.item);
}
