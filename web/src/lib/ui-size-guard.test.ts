/**
 * Garde-fou : plus aucune taille de texte de l'interface en dur.
 *
 * Le curseur « UI size » (11–16 px) agit par `--uv-ui-scale` : toute taille de
 * texte de l'UI doit donc être écrite `text-[calc(Npx*var(--uv-ui-scale))]`.
 * Un `text-[12px]` en dur rendrait le réglage inopérant sur cet élément — c'est
 * exactement le défaut qui a motivé ce garde-fou.
 *
 * Le code (`.uv-code`, `--uv-code-size`) est hors sujet : ses tailles viennent
 * d'une autre variable, et la classe `.uv-code` neutralise les tailles héritées.
 */
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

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

const files = sources();

/** `text-[12px]`, `text-[11px]`… mais pas `text-[calc(12px*var(…))]`. */
const HARD_CODED = /\btext-\[\d+px\]/;
/** Toute taille de texte doit passer par l'échelle de l'interface. */
const SCALED = /text-\[calc\(\d+px\*var\(--uv-ui-scale\)\)\]/;

describe("tailles de texte de l'interface", () => {
  it("ne contient aucune taille en dur hors échelle", () => {
    const offenders: string[] = [];
    for (const [path, source] of files) {
      source.split("\n").forEach((line, index) => {
        const match = line.match(HARD_CODED);
        if (match) offenders.push(`${path}:${index + 1} ${match[0]}`);
      });
    }
    expect(offenders).toEqual([]);
  });

  it("utilise bien l'échelle de l'interface", () => {
    const scaled = files.filter(([, source]) => SCALED.test(source)).length;
    expect(scaled).toBeGreaterThan(10);
  });
});
