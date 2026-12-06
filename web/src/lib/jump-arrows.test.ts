import { describe, expect, it } from "vitest";
import type { AsmLine } from "./branch";
import { layoutArrows } from "./jump-arrows";

const line = (address: string, kind: AsmLine["kind"] = "other", target: string | null = null): AsmLine => ({
  mnemonic: "",
  address,
  kind,
  target,
  targetFunction: null,
});

/**
 * Ordre d'arrivée des flèches : **par ligne de départ croissante**.
 * (Le placement est calculé « courts d'abord » pour que les sauts courts
 * restent près du code, mais la sortie est triée par `from` — c'est ce que la
 * gouttière parcourt, et l'ordre est stable d'un rendu à l'autre.)
 */
describe("layoutArrows", () => {
  const lines = [
    line("0x10"),
    line("0x11", "cjump", "0x15"),
    line("0x12"),
    line("0x13", "jump", "0x14"),
    line("0x14"),
    line("0x15"),
    line("0x16", "cjump", "0x10"),
    line("0x17", "jump", "0x999"),
  ];
  const { arrows, external, lanes } = layoutArrows(lines);

  it("une flèche par saut interne, talon pour l'externe", () => {
    expect(arrows.map((a) => [a.from, a.to])).toEqual([
      [1, 5],
      [3, 4],
      [6, 0],
    ]);
    expect(external).toEqual([{ from: 7, fromAddress: "0x17", target: "0x999", kind: "jump" }]);
  });

  it("court = couloir 0 ; imbriqué = couloir supérieur", () => {
    expect(arrows.find((a) => a.from === 3)?.lane).toBe(0);
    expect(arrows.find((a) => a.from === 1)?.lane).toBe(1);
    expect(arrows.find((a) => a.from === 6)?.lane).toBe(2);
    expect(lanes).toBe(3);
  });

  it("marque les sauts arrière (boucles)", () => {
    expect(arrows.find((a) => a.from === 6)?.backward).toBe(true);
    expect(arrows.find((a) => a.from === 1)?.backward).toBe(false);
  });

  it("deux sauts disjoints partagent un couloir", () => {
    const r = layoutArrows([line("0x1", "jump", "0x2"), line("0x2"), line("0x3", "jump", "0x4"), line("0x4")]);
    expect(r.arrows.map((a) => a.lane)).toEqual([0, 0]);
  });

  it("au-delà de maxLanes : dernier couloir, overflow", () => {
    const nested = Array.from({ length: 20 }, (_, i) => line(`0x${(i + 1).toString(16)}`, "jump", `0x${(40 - i).toString(16)}`));
    const tail = Array.from({ length: 20 }, (_, i) => line(`0x${(21 + i).toString(16)}`));
    const r = layoutArrows([...nested, ...tail], 8);
    expect(Math.max(...r.arrows.map((a) => a.lane))).toBe(7);
    expect(r.arrows.some((a) => a.overflow)).toBe(true);
  });

  it("un saut vers sa propre ligne ne produit pas de flèche", () => {
    expect(layoutArrows([line("0x1", "jump", "0x1")]).arrows).toEqual([]);
  });
});
