import { describe, expect, it } from "vitest";
import { buildCfg } from "./cfg";
import type { AsmLine } from "./branch";

const L = (
  address: string,
  kind: AsmLine["kind"] = "other",
  target: string | null = null,
  mnemonic = "mov",
): AsmLine => ({ address, kind, target, targetFunction: null, mnemonic });

describe("buildCfg", () => {
  it("découpe aux cibles et après les sauts ; arêtes taken / fallthrough / jump", () => {
    const lines = [
      L("0x10"),
      L("0x12", "cjump", "0x20", "jne"), // bloc A
      L("0x18"),
      L("0x1a", "jump", "0x24", "jmp"), // bloc B
      L("0x20"), // bloc C (cible)
      L("0x24", "ret", null, "ret"), // bloc D
    ];
    const cfg = buildCfg(lines);
    expect(cfg.blocks.map((b) => b.start)).toEqual(["0x10", "0x18", "0x20", "0x24"]);
    expect(cfg.blocks.map((b) => b.lines)).toEqual([
      ["0x10", "0x12"],
      ["0x18", "0x1a"],
      ["0x20"],
      ["0x24"],
    ]);
    expect(cfg.edges).toEqual([
      { from: "0x10", to: "0x20", kind: "taken" },
      { from: "0x10", to: "0x18", kind: "fallthrough" },
      { from: "0x18", to: "0x24", kind: "jump" },
      { from: "0x20", to: "0x24", kind: "next" },
    ]);
    expect(cfg.blockOf.get("0x1a")).toBe("0x18");
  });

  it("cible hors fonction : pas d'arête ; call ne coupe pas le bloc", () => {
    const cfg = buildCfg([
      L("0x10", "call", "0x999", "call"),
      L("0x15", "cjump", "0x999", "je"),
      L("0x17", "ret", null, "ret"),
    ]);
    expect(cfg.blocks.map((b) => b.start)).toEqual(["0x10", "0x17"]);
    expect(cfg.edges).toEqual([{ from: "0x10", to: "0x17", kind: "fallthrough" }]);
  });
});
