import { describe, expect, it } from "vitest";
import type { AsmLine } from "./branch";
import { blockInfo } from "./block-labels";

const line = (address: string, kind: AsmLine["kind"] = "other", target: string | null = null): AsmLine => ({
  mnemonic: "",
  address,
  kind,
  target,
  targetFunction: null,
});

const LINES = [
  line("0x1001846", "cjump", "0x100196f"),
  line("0x1001922", "cjump", "0x100196f"),
  line("0x100196f"),
  line("0x1001980", "ret"),
  line("0x1001990", "jump", "0x1001846"),
];

describe("blockInfo", () => {
  it("donne un label `loc_` et les xrefs entrantes d'une cible", () => {
    expect(blockInfo(LINES).get("0x100196f")).toEqual({
      label: "loc_100196f",
      xrefs: [
        { from: "0x1001846", kind: "cjump", backward: false },
        { from: "0x1001922", kind: "cjump", backward: false },
      ],
      endsBlock: false,
    });
  });

  it("marque la fin de bloc après un ret ou un jmp", () => {
    const info = blockInfo(LINES);
    expect(info.get("0x1001980")?.endsBlock).toBe(true);
    expect(info.get("0x1001990")?.endsBlock).toBe(true);
    expect(info.get("0x1001846")?.endsBlock).toBe(false);
  });

  it("note le sens d'un saut arrière (boucle)", () => {
    const info = blockInfo(LINES);
    expect(info.get("0x1001846")?.xrefs).toEqual([{ from: "0x1001990", kind: "jump", backward: true }]);
  });

  it("ignore une cible hors de la fonction", () => {
    const info = blockInfo([line("0x1", "jump", "0x999")]);
    expect(info.get("0x1")?.label).toBeNull();
    expect([...info.values()].some((value) => value.label !== null)).toBe(false);
  });

  it("n'invente pas de label pour la première instruction", () => {
    expect(blockInfo(LINES).get("0x1001846")?.label).toBe("loc_1001846");
    // mais une fonction sans saut entrant n'a aucun label
    expect(blockInfo([line("0x10"), line("0x11")]).get("0x10")?.label).toBeNull();
  });
});
