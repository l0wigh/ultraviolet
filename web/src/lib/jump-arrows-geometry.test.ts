/**
 * Flèches de saut, direction A : la géométrie garantit, pour **toute** flèche
 * dessinée, un trajet vertical lisible et une pointe qui ne se pose ni sur le
 * trait ni sur le disque d'origine (le « talon » : pointe de 15 px perchée sur
 * la verticale, sans segment horizontal, d'un couloir 0 actif).
 */
import { describe, expect, it } from "vitest";
import type { AsmLine } from "./branch";
import {
  arrowGeometry,
  CORNER,
  externalDirection,
  gutterWidth,
  HEAD_H,
  HEAD_W,
  laneX,
  layoutArrows,
  LOOP_H,
  loopGeometry,
  MIN_RUN,
  MIN_STEM,
  ORIGIN_R_ACTIVE,
} from "./jump-arrows";

const line = (address: string, kind: AsmLine["kind"] = "other", target: string | null = null): AsmLine => ({
  mnemonic: "",
  address,
  kind,
  target,
  targetFunction: null,
});

const ROW_HEIGHTS = [20, 22, 24, 30, 40]; // 10 à 20 px de police : `codeRowHeight`
const ACTIVE_STROKE = 2;

/** Invariants d'une flèche : trajet lisible, pointe à part. */
function expectLegible(width: number, lane: number, fromY: number, toY: number) {
  const x = laneX(width, lane);
  const g = arrowGeometry(width, x, fromY, toY);
  const where = `largeur ${width} couloir ${lane} ${fromY}→${toY}`;
  expect(g.stem, `trajet vertical (${where})`).toBeGreaterThanOrEqual(MIN_STEM);
  expect(g.run, `segment horizontal avant la pointe (${where})`).toBeGreaterThanOrEqual(MIN_RUN);
  // la pointe est strictement à droite du trait vertical (le trait actif compris)
  expect(g.head.x0, `pointe à droite du trait (${where})`).toBeGreaterThan(x + ACTIVE_STROKE / 2);
  // la pointe est sur la ligne cible, avec sa hauteur fixe
  expect(g.head.y1 - g.head.y0).toBe(HEAD_H);
  expect(g.head.x1 - g.head.x0).toBe(HEAD_W);
  // la pointe ne recouvre pas le disque d'origine (lignes différentes)
  const gap = Math.abs(toY - fromY) - (HEAD_H / 2 + ORIGIN_R_ACTIVE);
  expect(gap, `pointe / disque d'origine (${where})`).toBeGreaterThan(0);
  expect(g.corner).toBeLessThanOrEqual(CORNER);
  return g;
}

describe("arrowGeometry : aucun bout de flèche posé sur la ligne", () => {
  it("toute flèche, tous couloirs, toutes hauteurs de ligne, 1 à 30 lignes d'écart, dans les deux sens", () => {
    let checked = 0;
    for (const rowHeight of ROW_HEIGHTS) {
      for (const lanes of [1, 3, 8]) {
        const width = gutterWidth(lanes);
        for (let lane = 0; lane < lanes; lane++) {
          for (let rows = 1; rows <= 30; rows++) {
            const fromY = 10 * rowHeight + rowHeight / 2;
            expectLegible(width, lane, fromY, fromY + rows * rowHeight);
            expectLegible(width, lane, fromY, fromY - rows * rowHeight);
            checked += 2;
          }
        }
      }
    }
    expect(checked).toBeGreaterThan(1000);
  });

  it("le couloir 0 laisse un segment horizontal visible : la cause du talon (1 px avant)", () => {
    const width = gutterWidth(1);
    const g = arrowGeometry(width, laneX(width, 0), 100, 160);
    // avant : le dernier segment faisait 1 px et la pointe active 15 px ; maintenant ≥ 3 px visibles
    expect(g.run).toBeGreaterThanOrEqual(MIN_RUN);
    expect(g.d).toMatch(/^M [\d.]+ 100 H [\d.]+ Q [\d.]+ 100 [\d.]+ [\d.]+ V [\d.]+ Q [\d.]+ 160 [\d.]+ 160 H [\d.]+$/);
    expect(g.d).not.toMatch(/[CcSsAaTt]/);
  });

  it("une flèche vers la ligne voisine (en avant et en arrière) est lisible à toutes les hauteurs de ligne", () => {
    for (const rowHeight of ROW_HEIGHTS) {
      const width = gutterWidth(2);
      const y = 5 * rowHeight + rowHeight / 2;
      const forward = expectLegible(width, 0, y, y + rowHeight);
      const backward = expectLegible(width, 0, y, y - rowHeight);
      expect(forward.stem).toBeGreaterThanOrEqual(rowHeight - 2 * CORNER);
      expect(backward.stem).toBeCloseTo(forward.stem);
    }
  });

  it("une boucle sur place : trajet vertical lisible, dans sa ligne, pointe à part", () => {
    for (const rowHeight of ROW_HEIGHTS) {
      const width = gutterWidth(1);
      const y = 3 * rowHeight + rowHeight / 2;
      const g = loopGeometry(width, laneX(width, 0), y);
      expect(g.stem).toBeGreaterThanOrEqual(MIN_STEM);
      expect(g.run).toBeGreaterThanOrEqual(MIN_RUN);
      expect(g.origin.cy).toBe(y - LOOP_H / 2);
      expect(g.head.y0).toBeGreaterThanOrEqual(y - rowHeight / 2);
      expect(g.head.y1).toBeLessThanOrEqual(y + rowHeight / 2);
      expect(g.head.y0 - (g.origin.cy + ORIGIN_R_ACTIVE)).toBeGreaterThan(0);
      expect(g.d).not.toMatch(/[CcSsAaTt]/);
    }
  });

  it("le halo ne touche ni la pointe ni le disque d'origine", () => {
    const width = gutterWidth(3);
    const g = arrowGeometry(width, laneX(width, 1), 100, 220);
    const xs = [...g.haloD.matchAll(/H (-?[\d.]+)/g)].map((match) => Number(match[1]));
    for (const x of xs) expect(x).toBeLessThan(g.head.x0 - 2);
  });
});

describe("layoutArrows : sauts sur place et cibles non résolues", () => {
  it("un saut sur sa propre ligne sort en boucle, pas en flèche, et prend un couloir", () => {
    const layout = layoutArrows([line("0x1"), line("0x2", "jump", "0x2"), line("0x3", "cjump", "0x2")]);
    expect(layout.loops).toEqual([{ row: 1, address: "0x2", kind: "jump", lane: 0, overflow: false }]);
    expect(layout.arrows.map((arrow) => [arrow.from, arrow.to])).toEqual([[2, 1]]);
    // la flèche 2→1 recouvre la ligne 1 : elle n'a pas le couloir de la boucle
    expect(layout.arrows[0]!.lane).toBe(1);
    expect(layout.lanes).toBe(2);
  });

  it("une boucle partage un couloir avec une flèche qui ne la recouvre pas", () => {
    const layout = layoutArrows([line("0x1", "jump", "0x2"), line("0x2"), line("0x3", "jump", "0x3")]);
    expect(layout.loops[0]!.lane).toBe(0);
    expect(layout.arrows[0]!.lane).toBe(0);
    expect(layout.lanes).toBe(1);
  });

  it("une cible hors de la fonction, masquée (-1) ou hors de la liste visible : externe", () => {
    const lines = [line("0x10", "jump", "0x999"), line("0x11", "jump", "0x13"), line("0x12", "cjump", "0x14"), line("0x13"), line("0x14")];
    const hidden = (address: string) => (address === "0x13" ? -1 : lines.findIndex((entry) => entry.address === address));
    const layout = layoutArrows(lines, 8, hidden, 4); // 0x14 est la ligne 4 : hors d'une liste de 4
    expect(layout.arrows).toEqual([]);
    expect(layout.external.map((jump) => jump.target)).toEqual(["0x999", "0x13", "0x14"]);
  });

  it("une origine non résolue est ignorée (rien à dessiner), jamais une flèche sans point de départ", () => {
    const lines = [line("0x10", "jump", "0x11"), line("0x11")];
    const layout = layoutArrows(lines, 8, (address) => (address === "0x10" ? -1 : 1));
    expect(layout.arrows).toEqual([]);
    expect(layout.external).toEqual([]);
  });

  it("externalDirection : avant ↗, après ↘, illisible ↘", () => {
    expect(externalDirection("0x100", "0x80")).toBe("up");
    expect(externalDirection("0x100", "0x200")).toBe("down");
    expect(externalDirection("0x100", "reloc.puts")).toBe("down");
  });
});
