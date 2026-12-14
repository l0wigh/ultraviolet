/**
 * Tokenizer Java minimal pour l'éditeur de scripts (G12).
 *
 * Il ne comprend pas la grammaire : il découpe le texte en morceaux et leur donne un nom de jeton
 * `c.*` déjà stylé par `.ptml-tokens` (`index.css`), donc aucun nouveau token de couleur. Invariant :
 * la concaténation des `text` redonne exactement la source (le calque coloré reste aligné sur le
 * `<textarea>` transparent, caractère pour caractère).
 */

/** Jetons `c.*` de `index.css` que ce tokenizer produit. */
export type JavaToken =
  | "c.keyword"
  | "c.type"
  | "c.function"
  | "c.macro"
  | "c.constant"
  | "c.string_literal"
  | "c.comment"
  | "c.operator";

export interface JavaSpan {
  text: string;
  /** Absent : texte neutre (identifiants, espaces, ponctuation). */
  token?: JavaToken;
}

const KEYWORDS = new Set([
  "abstract", "assert", "break", "case", "catch", "class", "continue", "default", "do", "else", "enum", "extends",
  "final", "finally", "for", "if", "implements", "import", "instanceof", "interface", "native", "new", "package",
  "private", "protected", "public", "return", "static", "strictfp", "super", "switch", "synchronized", "this",
  "throw", "throws", "transient", "try", "var", "volatile", "while", "record", "yield",
]);

const PRIMITIVES = new Set(["boolean", "byte", "char", "double", "float", "int", "long", "short", "void"]);

const LITERALS = new Set(["true", "false", "null"]);

const OPERATORS = "+-*/%=<>!&|^~?:";

const isIdentStart = (char: string) => /[A-Za-z_$]/.test(char);
const isIdentPart = (char: string) => /[A-Za-z0-9_$]/.test(char);
const isDigit = (char: string) => char >= "0" && char <= "9";

/** Découpe `source` en morceaux colorables. Toujours total : un texte étrange reste neutre. */
export function tokenizeJava(source: string): JavaSpan[] {
  const spans: JavaSpan[] = [];
  let plain = "";
  const flush = () => {
    if (plain.length > 0) {
      spans.push({ text: plain });
      plain = "";
    }
  };
  const push = (text: string, token: JavaToken) => {
    flush();
    spans.push({ text, token });
  };

  let index = 0;
  while (index < source.length) {
    const char = source[index];
    const next = source[index + 1];

    // commentaire de ligne
    if (char === "/" && next === "/") {
      let end = source.indexOf("\n", index);
      if (end < 0) end = source.length;
      push(source.slice(index, end), "c.comment");
      index = end;
      continue;
    }
    // commentaire de bloc (jusqu'à la fin du texte s'il n'est pas fermé)
    if (char === "/" && next === "*") {
      const close = source.indexOf("*/", index + 2);
      const end = close < 0 ? source.length : close + 2;
      push(source.slice(index, end), "c.comment");
      index = end;
      continue;
    }
    // chaîne ou caractère, avec échappements ; s'arrête à la fin de la ligne si non fermée
    if (char === '"' || char === "'") {
      let end = index + 1;
      while (end < source.length && source[end] !== char && source[end] !== "\n") {
        end += source[end] === "\\" && end + 1 < source.length && source[end + 1] !== "\n" ? 2 : 1;
      }
      if (source[end] === char) end += 1;
      push(source.slice(index, end), "c.string_literal");
      index = end;
      continue;
    }
    // annotation : @Override, @category (dans un commentaire, déjà traité plus haut)
    if (char === "@" && next !== undefined && isIdentStart(next)) {
      let end = index + 1;
      while (end < source.length && (isIdentPart(source[end]) || source[end] === ".")) end += 1;
      push(source.slice(index, end), "c.macro");
      index = end;
      continue;
    }
    // nombre : décimal, hexadécimal, flottant, suffixes L/f/d, séparateurs `_`
    if (isDigit(char) || (char === "." && next !== undefined && isDigit(next))) {
      let end = index + 1;
      while (end < source.length && /[0-9A-Za-z_.]/.test(source[end])) {
        // `1.` suivi d'un identifiant n'est pas un flottant : `1.toString` n'existe pas en Java, on reste simple
        end += 1;
      }
      push(source.slice(index, end), "c.constant");
      index = end;
      continue;
    }
    // identifiant ou mot-clé
    if (isIdentStart(char)) {
      let end = index + 1;
      while (end < source.length && isIdentPart(source[end])) end += 1;
      const word = source.slice(index, end);
      if (KEYWORDS.has(word)) push(word, "c.keyword");
      else if (PRIMITIVES.has(word)) push(word, "c.type");
      else if (LITERALS.has(word)) push(word, "c.constant");
      else {
        // `nom(` : appel ou déclaration de méthode ; `Majuscule` : type (convention Java)
        let probe = end;
        while (probe < source.length && (source[probe] === " " || source[probe] === "\t")) probe += 1;
        if (source[probe] === "(" && !/^[A-Z]/.test(word)) push(word, "c.function");
        else if (/^[A-Z]/.test(word) && !/^[A-Z0-9_]+$/.test(word)) push(word, "c.type");
        else if (/^[A-Z][A-Z0-9_]+$/.test(word)) push(word, "c.constant");
        else plain += word;
      }
      index = end;
      continue;
    }
    // opérateurs : une série consécutive = un morceau
    if (OPERATORS.includes(char)) {
      let end = index + 1;
      while (end < source.length && OPERATORS.includes(source[end])) {
        // ne pas avaler le début d'un commentaire (`x = y; //…` n'arrive pas ici, mais `+//` oui)
        if (source[end] === "/" && (source[end + 1] === "/" || source[end + 1] === "*")) break;
        end += 1;
      }
      push(source.slice(index, end), "c.operator");
      index = end;
      continue;
    }
    plain += char;
    index += 1;
  }
  flush();
  return spans;
}
