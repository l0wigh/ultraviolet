/**
 * Garde-fou : aucune classe de couleur ne doit référencer un token inexistant.
 *
 * `bg-prussian-deep` et `text-dim-steel` n'existent pas dans `index.css` : selon
 * la propriété, Tailwind ne produit alors **aucune** règle, et le fond d'un
 * dialogue reste transparent (seul le voile noir se voit). Le test relève toutes
 * les classes couleur des composants et vérifie que le nom est un token déclaré
 * (`--color-…`) ou un mot-clé Tailwind (`transparent`, `current`, `black`…).
 */
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

/** Préfixes qui portent une couleur (`bg-`, `text-`, `border-`…). */
const PREFIXES = [
  "bg",
  "text",
  "border",
  "border-x",
  "border-y",
  "border-t",
  "border-r",
  "border-b",
  "border-l",
  "ring",
  "fill",
  "stroke",
  "from",
  "via",
  "to",
  "outline",
  "divide",
  "decoration",
  "shadow",
  "accent",
  "caret",
  "placeholder",
];

/** Suffixes de classes qui ne sont **pas** des couleurs (utilitaires Tailwind). */
const NON_COLOUR = new Set([
  // côtés / axes / positions
  "l-2", "b", "t", "l", "r", "x", "y", "s", "e", "0", "2", "4", "8", "x-2", "y-2",
  "left", "right", "center", "justify", "start", "end", "top", "bottom",
  // tailles de police et de texte
  "xs", "sm", "base", "lg", "xl", "2xl", "3xl", "4xl", "5xl", "6xl", "7xl", "8xl", "9xl",
  "body", "caption", "subheading", "heading", "display", "code",
  "thin", "extralight", "light", "normal", "medium", "semibold", "bold", "extrabold",
  "black", "white", "italic", "not-italic",
  // retours à la ligne, décorations, contours
  "wrap", "nowrap", "balance", "pretty", "clip", "ellipsis", "truncate",
  "solid", "dashed", "dotted", "double", "hidden", "collapse", "separate", "none",
  "underline", "overline", "line-through", "no-underline", "offset", "spacing",
  "inherit", "current", "transparent", "full", "auto", "fit", "min", "max",
  // direction d'un dégradé (le départ `from-night-violet` reste contrôlé)
  "linear-to-r", "linear-to-l",
]);

/** Mots-clés et valeurs autorisés sans token (Tailwind ou CSS). */
const KEYWORDS = new Set([
  "transparent",
  "current",
  "inherit",
  "initial",
  "black",
  "white",
  "none",
  "auto",
  "left",
  "right",
  "center",
  "justify",
  "start",
  "end",
  "clip",
  "ellipsis",
  "balance",
  "pretty",
  "wrap",
  "nowrap",
  "lg",
  "md",
  "sm",
  "xl",
  "xl",
]);

function sources(directory = "src"): [string, string][] {
  const found: [string, string][] = [];
  for (const entry of readdirSync(resolve(directory), { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`;
    if (entry.isDirectory()) {
      found.push(...sources(path));
      continue;
    }
    if (!/\.tsx$/.test(entry.name) || entry.name.includes(".test.")) continue;
    found.push([path, readFileSync(resolve(path), "utf8")]);
  }
  return found;
}

/** Tokens réellement déclarés dans la feuille de style. */
function declaredTokens(): Set<string> {
  const css = readFileSync(resolve("src/index.css"), "utf8");
  const names = new Set<string>();
  for (const match of css.matchAll(/--color-([a-z0-9-]+):/g)) names.add(match[1]);
  return names;
}

/** Classes couleur d'un source, préfixe retiré (variantes `hover:` incluses). */
function colourClasses(source: string): string[] {
  const out: string[] = [];
  for (const match of source.matchAll(/[a-z0-9:\-/[\]]+/g)) {
    const raw = match[0];
    const className = raw.includes("/") && !raw.startsWith("[") ? raw.split("/")[0] : raw;
    const prefix = PREFIXES.find(
      (item) => className === item || className.startsWith(`${item}-`),
    );
    if (!prefix) continue;
    const rest = className.slice(prefix.length + 1);
    // `text-[calc(…)]`, `bg-[#fff]` : arbitraires, hors sujet (palette-guard)
    const name = rest.split("/")[0];
    if (name.length === 0 || name.startsWith("[") || name.includes("[")) continue;
    if (NON_COLOUR.has(name)) continue;
    out.push(name);
  }
  return out;
}

describe("couleurs des composants", () => {
  it("n'utilise que des tokens déclarés (ou un mot-clé Tailwind)", () => {
    const tokens = declaredTokens();
    const files = sources();
    expect(files.length).toBeGreaterThan(20);

    const offenders: string[] = [];
    for (const [path, source] of files) {
      for (const name of colourClasses(source)) {
        if (KEYWORDS.has(name) || tokens.has(name)) continue;
        offenders.push(`${path}: ${name}`);
      }
    }
    expect([...new Set(offenders)]).toEqual([]);
  });
});
