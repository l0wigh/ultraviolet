import { describe, expect, it } from "vitest";
import type { AsmLine } from "./branch";
import { blockInfo } from "./block-labels";
import { rowIndex, visualHeight, visualRows } from "./visual-lines";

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
];

describe("visualRows", () => {
  const rows = visualRows(LINES, blockInfo(LINES));

  it("insère une ligne vide puis le label avant la cible", () => {
    expect(rows.map((row) => row.type)).toEqual([
      "insn", // 0x1001846
      "insn", // 0x1001922
      "blank", // avant le label de 0x100196f
      "label",
      "insn", // 0x100196f
      "insn", // 0x1001980 (ret)
      "sep", // après le ret
    ]);
    const label = rows.find((row) => row.type === "label");
    expect(label && "label" in label ? label.label : null).toBe("loc_100196f");
  });

  it("pointe sur la ligne d'instruction, pas sur le label", () => {
    const index = rowIndex(rows);
    // le label occupe la ligne 3, l'instruction la 4
    expect(index.get("0x100196f")).toBe(4);
    expect(rows[4]).toMatchObject({ type: "insn", address: "0x100196f" });
    // les flèches arrivent donc sur l'instruction
    expect(rows[index.get("0x100196f")!]).toMatchObject({ type: "insn" });
  });

  it("garde une hauteur de 20 px par ligne visuelle", () => {
    expect(visualHeight(rows, 20)).toBe(rows.length * 20);
  });

  it("préfère le label du moteur au label calculé", () => {
    const withEngineLabel = visualRows(LINES, blockInfo(LINES), (address) =>
      address === "0x100196f" ? "error_path" : null,
    );
    expect(withEngineLabel.some((row) => row.type === "label")).toBe(false);
    // l'instruction reste à sa place
    expect(rowIndex(withEngineLabel).get("0x100196f")).toBe(2);
  });

  it("sans cible interne, aucune ligne n'est ajoutée", () => {
    const plain = [line("0x10"), line("0x11")];
    expect(visualRows(plain, blockInfo(plain)).map((row) => row.type)).toEqual(["insn", "insn"]);
  });

  it("sépare aussi après un jmp inconditionnel", () => {
    const lines = [line("0x10", "jump", "0x20"), line("0x20")];
    const rows = visualRows(lines, blockInfo(lines));
    expect(rows.filter((row) => row.type === "sep")).toHaveLength(1);
  });
});
