/**
 * Garde-fou : aucune auto-complétion native du navigateur dans l'UI.
 *
 * Firefox (et les autres navigateurs) proposent par défaut l'historique de ce
 * que l'utilisateur a déjà tapé. Dans Ultraviolet, seules les complétions
 * propres à l'application (barre de commandes, palette…) doivent apparaître :
 * tout champ de saisie texte (`<input>` sans type ou texte, `<textarea>`) doit
 * donc porter `autoComplete="off"`. Les cases à cocher, boutons radio,
 * curseurs, sélecteurs de couleur et fichiers sont exclus (pas de saisie).
 */
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

/** Types sans saisie texte : le navigateur n'y propose rien, on les ignore. */
const EXCLUDED_TYPES = new Set([
  "checkbox",
  "radio",
  "range",
  "color",
  "file",
  "submit",
  "button",
  "reset",
  "hidden",
  "image",
]);

/** Liste récursive des .tsx hors tests. */
function listTsxFiles(directory: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(resolve(directory), { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`;
    if (entry.isDirectory()) {
      files.push(...listTsxFiles(path));
    } else if (entry.name.endsWith(".tsx") && !entry.name.includes(".test.")) {
      files.push(path);
    }
  }
  return files;
}

/**
 * Extrait une balise JSX ouverte `<input …` / `<textarea …` : le `>` final
 * n'est pas celui d'une expression `{…}` (ex. flèche `=>`) ni d'une chaîne.
 */
function readTag(source: string, tagStart: number): string {
  let braceDepth = 0;
  let quote: string | null = null;
  for (let i = tagStart; i < source.length; i += 1) {
    const char = source[i];
    if (quote) {
      if (char === quote) {
        quote = null;
      }
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
    } else if (char === "{") {
      braceDepth += 1;
    } else if (char === "}") {
      braceDepth -= 1;
    } else if (char === ">" && braceDepth === 0) {
      return source.slice(tagStart, i);
    }
  }
  return source.slice(tagStart);
}

function collectFields(): { file: string; tag: string }[] {
  const fields: { file: string; tag: string }[] = [];
  for (const file of listTsxFiles(resolve(__dirname, ".."))) {
    const source = readFileSync(resolve(file), "utf8");
    for (const match of source.matchAll(/<(input|textarea)\b/g)) {
      const tag = readTag(source, match.index ?? 0);
      const typeMatch = /\stype="([a-z]+)"/.exec(tag);
      if (typeMatch && EXCLUDED_TYPES.has(typeMatch[1])) {
        continue;
      }
      fields.push({ file, tag });
    }
  }
  return fields;
}

describe("auto-complétion native du navigateur désactivée", () => {
  it("aucun champ texte ne manque autoComplete=\"off\"", () => {
    const fields = collectFields();
    expect(fields.length).toBeGreaterThan(0);
    const missing = fields.filter((field) => !/\sautoComplete="off"/.test(field.tag));
    expect(
      missing.map((field) => `${field.file}: ${field.tag.replace(/\s+/g, " ").slice(0, 120)}`),
      "champs sans autoComplete=\"off\"",
    ).toEqual([]);
  });
});
