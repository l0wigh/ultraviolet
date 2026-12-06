import { describe, expect, it } from "vitest";
import { buildCfg, type Cfg, type CfgBlock } from "./cfg";
import type { AsmLine } from "./branch";
import { GAP_X, GAP_Y, layoutGraph, type LayoutInput } from "./graph-layout";

const L = (
  address: string,
  kind: AsmLine["kind"] = "other",
  target: string | null = null,
  mnemonic = "mov",
): AsmLine => ({ address, kind, target, targetFunction: null, mnemonic });

const SIZE = (block: CfgBlock) => ({ width: 200 + block.lines.length * 4, height: 40 + block.lines.length * 18 });

const layout = (lines: AsmLine[]) => layoutGraph({ cfg: buildCfg(lines), size: SIZE });

describe("layoutGraph", () => {
  it("diamant : couches 0/1/2 et deux blocs côte à côte", () => {
    const graph = layout([
      L("0x00", "cjump", "0x10", "jne"),
      L("0x08", "jump", "0x20", "jmp"),
      L("0x10", "jump", "0x20", "jmp"),
      L("0x20", "ret", null, "ret"),
    ]);
    const byStart = new Map(graph.blocks.map((block) => [block.start, block]));
    expect(byStart.get("0x00")?.layer).toBe(0);
    expect(byStart.get("0x08")?.layer).toBe(1);
    expect(byStart.get("0x10")?.layer).toBe(1);
    expect(byStart.get("0x20")?.layer).toBe(2);

    const left = byStart.get("0x08")!;
    const right = byStart.get("0x10")!;
    expect(left.y).toBe(right.y);
    expect(left.x).not.toBe(right.x);
    expect(byStart.get("0x20")!.y).toBeGreaterThan(left.y);
  });

  it("boucle : une arête arrière part du bas de B et arrive en haut de A", () => {
    const graph = layout([L("0x00"), L("0x10", "cjump", "0x00", "jne"), L("0x14", "ret", null, "ret")]);
    const back = graph.edges.filter((edge) => edge.back);
    expect(back).toHaveLength(1);
    const from = graph.blocks.find((block) => block.start === back[0].from)!;
    const to = graph.blocks.find((block) => block.start === back[0].to)!;
    expect(back[0].points[0]).toEqual([expect.any(Number), from.y + from.height]);
    expect(back[0].points.at(-1)).toEqual([expect.any(Number), to.y]);
  });

  it("aucun chevauchement sur 50 graphes aléatoires", () => {
    const random = mulberry32(42);
    for (let round = 0; round < 50; round += 1) {
      const cfg = randomCfg(random);
      const graph = layoutGraph({ cfg, size: SIZE });
      for (let i = 0; i < graph.blocks.length; i += 1) {
        for (let j = i + 1; j < graph.blocks.length; j += 1) {
          const a = graph.blocks[i];
          const b = graph.blocks[j];
          const overlap =
            a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
          expect(overlap, `blocs ${a.start} et ${b.start} superposés (graphe ${round})`).toBe(false);
        }
      }
      // les espacements sont respectés
      expect(graph.width).toBeGreaterThan(0);
      expect(graph.height).toBeGreaterThan(0);
    }
  });

  it("est déterministe", () => {
    const lines = [L("0x00", "cjump", "0x10", "jne"), L("0x08"), L("0x10", "ret", null, "ret")];
    const first = JSON.stringify(layout(lines));
    const second = JSON.stringify(layout(lines));
    expect(first).toBe(second);
  });

  it("tient 400 blocs et 600 arêtes en moins de 150 ms", () => {
    const random = mulberry32(7);
    const cfg = randomCfg(random, 400, 600);
    const started = performance.now();
    layoutGraph({ cfg, size: SIZE } satisfies LayoutInput);
    const elapsed = performance.now() - started;
    expect(cfg.blocks.length).toBeGreaterThan(300);
    expect(elapsed).toBeLessThan(150);
  });
});

/** PRNG déterministe (même suite à chaque exécution). */
function mulberry32(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = state;
    value = Math.imul(value ^ (value >>> 15), value | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}

/** Graphe aléatoire : blocs chaînés avec sauts vers l'avant et quelques boucles. */
function randomCfg(random: () => number, blocks = 1 + Math.floor(random() * 40), edgeTarget = 0): Cfg {
  const count = Math.max(1, blocks);
  const starts = Array.from({ length: count }, (_, index) => `0x${(index * 0x10).toString(16)}`);
  const cfg: Cfg = { blocks: [], edges: [], blockOf: new Map() };
  for (let index = 0; index < count; index += 1) {
    const start = starts[index];
    const lines = Array.from({ length: 1 + Math.floor(random() * 4) }, (_, at) => `0x${(index * 0x10 + at * 4).toString(16)}`);
    cfg.blocks.push({ start, lines });
    lines.forEach((address) => cfg.blockOf.set(address, start));
  }
  const wanted = edgeTarget > 0 ? edgeTarget : Math.max(1, count - 1);
  for (let index = 0; index < wanted; index += 1) {
    const fromIndex = Math.floor(random() * count);
    const roll = random();
    const toIndex =
      roll < 0.15 && fromIndex > 0
        ? Math.floor(random() * fromIndex) // arête arrière
        : fromIndex + 1 + Math.floor(random() * Math.max(1, Math.min(4, count - fromIndex - 1)));
    if (toIndex >= count || toIndex === fromIndex) continue;
    const kind = roll < 0.45 ? "taken" : roll < 0.75 ? "fallthrough" : roll < 0.9 ? "jump" : "next";
    cfg.edges.push({ from: starts[fromIndex], to: starts[toIndex], kind });
  }
  expect(GAP_X).toBeGreaterThan(0);
  expect(GAP_Y).toBeGreaterThan(0);
  return cfg;
}
