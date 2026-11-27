/**
 * Analyse des expressions de type saisies à la main.
 *
 * Le contrat accepte `<nom de type> [const] [*…] [ [N] ]`. Pour
 * l'autocomplétion, on sépare ce qui désigne un type de ce qui le qualifie :
 * `const char *` → base `char`, préfixe `const `, suffixe ` *`.
 */

export function splitTypeInput(input: string): { qualifier: string; base: string; suffix: string } {
  let rest = input;
  let qualifier = "";
  const leading = /^\s*const\s+/i.exec(rest);
  if (leading) {
    qualifier = "const ";
    rest = rest.slice(leading[0].length);
  }

  // suffixe : étoiles et éventuel tableau en fin d'expression
  const trailing = /((?:\s*\*)*)(\s*\[\s*\d*\s*\])?\s*$/.exec(rest);
  let suffix = "";
  if (trailing) {
    suffix = `${trailing[1] ?? ""}${trailing[2] ?? ""}`;
    rest = rest.slice(0, rest.length - trailing[0].length);
  }

  return { qualifier, base: rest.trim(), suffix };
}

/** Filtre les types par préfixe, en tolérant `const`, `*` et `[N]`. */
export function filterTypes<T extends { name: string }>(types: readonly T[], input: string, limit = 20): T[] {
  const { base } = splitTypeInput(input);
  const needle = base.toLowerCase();
  const out: T[] = [];
  for (const type of types) {
    if (needle.length === 0 || type.name.toLowerCase().startsWith(needle)) out.push(type);
    if (out.length >= limit) break;
  }
  return out;
}

/** Remplace la base par le type choisi, en conservant les qualificatifs saisis. */
export function completeType(input: string, name: string): string {
  const { qualifier, suffix } = splitTypeInput(input);
  return `${qualifier}${name}${suffix}`;
}
