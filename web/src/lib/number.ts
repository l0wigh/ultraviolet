/**
 * Littéraux numériques du C et du désassemblage : lecture, conversion, suffixes.
 *
 * Le rendu est fait par l'interface (le texte du moteur ne change pas), comme
 * pour les opérandes du désassemblage. Un littéral C comme `33UL` est un
 * `unsigned long` : le format choisi **garde le suffixe** pour rester du C
 * valide (`0x21UL`), et le survol explique le suffixe.
 */

export type NumberFormat = "hex" | "dec" | "signed" | "char" | "binary";

/** Ordre du menu contextuel. */
export const NUMBER_FORMATS: NumberFormat[] = ["hex", "dec", "signed", "char", "binary"];

export interface NumericLiteral {
  /** Valeur non signée, telle qu'écrite dans le littéral. */
  value: bigint;
  /** Suffixe C tel qu'écrit (`UL`, `ll`…), vide s'il n'y en a pas. */
  suffix: string;
  /** Taille en bits déduite du suffixe (`L`/`LL` → 64, sinon 32). */
  bits: 32 | 64;
  /** `u`/`U` présent dans le suffixe. */
  unsigned: boolean;
  /** Texte d'origine, rendu si l'on revient au défaut. */
  text: string;
}

const SUFFIX_RE = /^(u|l|ul|lu|ll|ull|llu|ull|ulll)?$/i;

/** Lit un littéral entier (hexadécimal, binaire ou décimal) avec suffixe C. */
export function parseLiteral(text: string): NumericLiteral | null {
  const trimmed = text.trim();
  if (trimmed.length === 0) return null;
  const match = /^(0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)([A-Za-z]+)?$/.exec(trimmed);
  if (!match) return null;
  const digits = match[1]!;
  const suffix = match[2] ?? "";
  if (!SUFFIX_RE.test(suffix)) return null;
  let value: bigint;
  try {
    if (/^0[xX]/.test(digits)) value = BigInt(digits);
    else if (/^0[bB]/.test(digits)) value = BigInt(`0b${digits.slice(2)}`);
    else value = BigInt(digits);
  } catch {
    return null;
  }
  const lower = suffix.toLowerCase();
  const hasUnsigned = lower.startsWith("u") || lower.endsWith("u") || lower.includes("u");
  const wide = lower.includes("l");
  return { value, suffix, bits: wide ? 64 : 32, unsigned: hasUnsigned, text: trimmed };
}

/** Interprétation en complément à deux, pour la taille du littéral. */
export function signedValue(literal: NumericLiteral): bigint {
  const width = BigInt(literal.bits);
  const limit = 1n << (width - 1n);
  if (literal.value < limit) return literal.value;
  return literal.value - (1n << width);
}

/** Le littéral n'a de sens « signé » que s'il est négatif en complément à deux. */
export function hasSignedView(literal: NumericLiteral): boolean {
  return !literal.unsigned && signedValue(literal) < 0n;
}

/** Caractère imprimable (ASCII visible, hors guillemet simple et antislash). */
export function printableChar(value: bigint): string | null {
  if (value < 32n || value > 126n) return null;
  const character = String.fromCharCode(Number(value));
  if (character === "'" || character === "\\") return null;
  return character;
}

/** Formats proposés pour un littéral, dans l'ordre du menu. */
export function availableFormats(literal: NumericLiteral): NumberFormat[] {
  return NUMBER_FORMATS.filter((format) => {
    if (format === "signed") return hasSignedView(literal);
    if (format === "char") return printableChar(literal.value) !== null;
    return true;
  });
}

/** Rendu d'un littéral dans un format, suffixe C conservé. */
export function renderLiteral(literal: NumericLiteral, format: NumberFormat | null): string {
  if (format === null) return literal.text;
  switch (format) {
    case "hex":
      return `0x${literal.value.toString(16)}${literal.suffix}`;
    case "dec":
      return `${literal.value.toString(10)}${literal.suffix}`;
    case "signed": {
      const signed = signedValue(literal);
      return `${signed.toString(10)}${literal.suffix}`;
    }
    case "char": {
      const character = printableChar(literal.value);
      return character === null ? literal.text : `'${character}'`;
    }
    case "binary":
      return `0b${literal.value.toString(2)}${literal.suffix}`;
  }
}

/** Libellés du menu (interface en anglais). */
export const FORMAT_LABELS: Record<NumberFormat, string> = {
  hex: "Hexadecimal",
  dec: "Decimal",
  signed: "Signed decimal",
  char: "Character",
  binary: "Binary",
};

/** Exemple affiché à droite de chaque entrée. */
export function formatExample(literal: NumericLiteral, format: NumberFormat): string {
  return renderLiteral(literal, format);
}

/**
 * Description du suffixe C : « unsigned long (64-bit) », « long long », etc.
 * `null` sans suffixe (il n'y a alors rien à expliquer).
 */
export function describeSuffix(suffix: string): string | null {
  if (suffix.length === 0) return null;
  const lower = suffix.toLowerCase();
  const unsigned = lower.includes("u");
  const longs = (lower.match(/l/g) ?? []).length;
  const base = longs >= 2 ? "long long" : longs === 1 ? "long" : "int";
  const type = unsigned ? `unsigned ${base}` : base;
  const bits = longs >= 1 ? 64 : 32;
  return `${type} (${bits}-bit)`;
}

/** Infobulle d'un littéral suffixé : « 33UL = 33, unsigned long (64-bit) ». */
export function literalTooltip(literal: NumericLiteral): string | null {
  const description = describeSuffix(literal.suffix);
  if (description === null) return null;
  return `${literal.text} = ${literal.value.toString(10)}, ${description}`;
}

/** Valeur dans les autres bases, pour la ligne d'information du menu. */
export function otherBases(literal: NumericLiteral): string {
  const parts = [`0x${literal.value.toString(16)}`, literal.value.toString(10), `0b${literal.value.toString(2)}`];
  const character = printableChar(literal.value);
  if (character !== null) parts.push(`'${character}'`);
  if (hasSignedView(literal)) parts.push(`${signedValue(literal).toString(10)} signed`);
  return parts.join(" · ");
}

/* --- Clés d'affichage ----------------------------------------------------- */

/**
 * Clé stable d'un littéral du C, telle que documentée dans
 * `web/docs/number-format.md` :
 *
 *   c:<id fonction>:<adresse d'instruction>:<valeur>
 *
 * L'adresse d'instruction vient de la location `/instruction/…` qui entoure le
 * span (l'ancien moteur) ou de `lines[].addresses` (décompilateur) ; elle survit à une
 * régénération du C, contrairement au numéro de ligne.
 *
 * Repli quand aucune instruction n'est identifiée :
 *
 *   c:<id fonction>:<valeur>:<n>   (n = n-ième occurrence, 1-based)
 */
export function cNumberKey(options: {
  functionId: string;
  value: string;
  instruction?: string | null;
  occurrence?: number;
}): string {
  const functionId = options.functionId;
  const value = options.value;
  if (options.instruction) return `c:${functionId}:${options.instruction}:${value}`;
  return `c:${functionId}:${value}:${options.occurrence ?? 1}`;
}

/** Clé d'un immédiat du désassemblage : `<adresse instruction>#<index opérande>`. */
export function assemblyNumberKey(address: string, operandIndex: number): string {
  return `${address}#${operandIndex}`;
}

/* --- Persistance dans `/api/uv/display` ----------------------------------- */

/**
 * Le service n'accepte que `hex`, `dec`, `char` et `null` comme valeur de
 * `format` (validation stricte côté service, non modifiée ici). Les deux
 * formats supplémentaires vivent donc dans la **clé** :
 *
 *   hex | dec | char  →  entrée `<clé de base>` = `<format>`
 *   binary | signed   →  entrée `<clé de base>~<format>` = `dec`
 *
 * `format: null` (Default) supprime l'entrée, comme pour les opérandes.
 */
export const KEY_FORMAT_SEPARATOR = "~";

const PERSISTED: NumberFormat[] = ["hex", "dec", "char", "binary", "signed"];
const SERVICE_FORMATS = new Set(["hex", "dec", "char"]);

export interface StoredNumberFormat {
  /** Clé à envoyer au service. */
  key: string;
  /** Valeur `format` acceptée par le service (`null` = Default). */
  format: "hex" | "dec" | "char" | null;
}

export function storeNumberFormat(baseKey: string, format: NumberFormat | null): StoredNumberFormat {
  // Default, ou format inconnu : l'entrée est supprimée côté service.
  if (format === null || !isNumberFormat(format)) return { key: baseKey, format: null };
  if (SERVICE_FORMATS.has(format)) return { key: baseKey, format: format as "hex" | "dec" | "char" };
  return { key: `${baseKey}${KEY_FORMAT_SEPARATOR}${format}`, format: "dec" };
}

export function isNumberFormat(value: unknown): value is NumberFormat {
  return typeof value === "string" && (PERSISTED as string[]).includes(value);
}

/**
 * Format effectif d'une clé de base dans la carte `operands` renvoyée par
 * `/api/uv/display`. La forme `<clé>~<format>` gagne sur `<clé>`.
 */
export function formatFor(operands: Record<string, string> | null | undefined, baseKey: string): NumberFormat | null {
  if (!operands) return null;
  // forme marquée : `<clé>~<format>`
  const prefix = `${baseKey}${KEY_FORMAT_SEPARATOR}`;
  for (const format of PERSISTED) {
    if (SERVICE_FORMATS.has(format)) continue;
    if (operands[`${prefix}${format}`] !== undefined) return format;
  }
  // forme directe : `<clé>` = `<format>`
  const direct = operands[baseKey];
  return isNumberFormat(direct) ? direct : null;
}
