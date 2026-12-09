/**
 * Garde-fou : aucune couleur de palette Tailwind ni aucun hex en dur dans les
 * composants. Les couleurs passent par les tokens de `src/index.css` — c'est ce
 * qui permet au thème clair de fonctionner sans dupliquer les composants, et
 * c'est ce que vérifie `contrast.test.ts`.
 *
 * Un test a déjà échoué à cause de ça : le bandeau stale de l'ancien moteur et le badge
 * `READY` étaient en `orange-*`/`emerald-*`, invisibles en clair.
 */
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

/** Tous les composants sous `src/`, tests et déclarations exclus. */
function sources(directory = "src"): [string, string][] {
  const found: [string, string][] = [];
  for (const entry of readdirSync(resolve(directory), { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`;
    if (entry.isDirectory()) {
      found.push(...sources(path));
      continue;
    }
    if (!/\.tsx?$/.test(entry.name) || entry.name.includes(".test.") || entry.name.endsWith(".d.ts")) continue;
    found.push([path, readFileSync(resolve(path), "utf8")]);
  }
  return found;
}

/**
 * Le fond génératif dessine sur un <canvas> : il compose des couleurs RGBA
 * (écran, flou, particules), ce que les classes et variables CSS ne savent pas
 * faire. Sa palette y est donc écrite en hex, en deux jeux (sombre / clair),
 * alignés sur les tokens `shell`, `iris-*`, `flare` de index.css.
 */
const CANVAS_PALETTE = new Set(["src/lib/backdrop-engine.ts"]);
const files = sources().filter(([path]) => !CANVAS_PALETTE.has(path));

const PALETTE =
  /\b(?:text|bg|border|ring|from|to|via|divide|outline|decoration|shadow|accent|caret|fill|stroke|placeholder)-(?:red|orange|amber|emerald|green|teal|cyan|yellow|rose|sky|blue|indigo|violet|fuchsia|pink|lime|slate|zinc|neutral|gray|grey|stone)-\d{2,3}\b(\/\d+)?/;

const HEX = /#[0-9a-fA-F]{3,8}\b/;



describe("couleurs des composants", () => {
  it("trouve bien des fichiers à inspecter (le glob ne peut pas être vide)", () => {
    expect(files.length).toBeGreaterThan(30);
  });

  it("n'utilise aucune couleur de palette Tailwind", () => {
    const offenders: string[] = [];
    for (const [path, source] of files) {
      source.split("\n").forEach((line, index) => {
        const match = line.match(PALETTE);
        if (match) offenders.push(`${path}:${index + 1} ${match[0]}`);
      });
    }
    expect(offenders).toEqual([]);
  });

  it("n'utilise aucun hex en dur", () => {
    const offenders: string[] = [];
    for (const [path, source] of files) {
      source.split("\n").forEach((line, index) => {
        const match = line.match(HEX);
        if (match) offenders.push(`${path}:${index + 1} ${match[0]}`);
      });
    }
    expect(offenders).toEqual([]);
  });

  it("passe par les tokens sémantiques d'état", () => {
    const joined = files.map(([, source]) => source).join("\n");
    // les états ont un token dédié : si quelqu'un réintroduit une couleur en
    // dur, il perd aussi cette couverture
    expect(joined).toMatch(/text-danger|bg-danger-tint|border-danger-line/);
    expect(joined).toMatch(/text-warning|bg-warning-tint|border-warning-line/);
    expect(joined).toMatch(/text-success|bg-success-tint|border-success-line/);
  });
});
