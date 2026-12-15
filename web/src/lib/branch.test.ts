import { describe, expect, it } from "vitest";
import { branchKindOf, fromDisasmRow, fromCodeInstruction } from "./branch";

describe("branchKindOf", () => {
  it("classe les mnémoniques x86", () => {
    expect(branchKindOf("jmp")).toBe("jump");
    expect(branchKindOf("jnz")).toBe("cjump");
    expect(branchKindOf("JZ")).toBe("cjump");
    expect(branchKindOf("jrcxz")).toBe("cjump");
    expect(branchKindOf("call")).toBe("call");
    expect(branchKindOf("ret")).toBe("ret");
    expect(branchKindOf("retn")).toBe("ret");
    expect(branchKindOf("mov")).toBe("other");
  });
});

describe("adaptateurs", () => {
  it("garde kind/target de l'instruction du service", () => {
    expect(
      fromCodeInstruction({
        address: "0x1001846",
        bytes: "0f8523010000",
        mnemonic: "jnz",
        operands: "0x100196f",
        kind: "cjump",
        target: "0x100196f",
      }),
    ).toEqual({ address: "0x1001846", mnemonic: "jnz", kind: "cjump", target: "0x100196f", targetFunction: null });
  });

  it("dérive kind de l'ancien moteur depuis le texte, cible depuis reference", () => {
    expect(
      fromDisasmRow({
        address: "0x1001922",
        text: "jnz 0x100196f",
        reference: "/instruction/0x10017c0:Code_x86_64/0x100196f:Code_x86_64/0x100196f:Code_x86_64",
      }),
    ).toEqual({ address: "0x1001922", mnemonic: "jnz", kind: "cjump", target: "0x100196f", targetFunction: null });
  });

  it("l'ancien moteur : une référence /function/ est une fonction cible", () => {
    expect(
      fromDisasmRow({ address: "0x10017e0", text: "call strlen", reference: "/function/0x1001030:Code_x86_64" }),
    ).toEqual({
      address: "0x10017e0",
      mnemonic: "call",
      kind: "call",
      target: "0x1001030",
      targetFunction: "/function/0x1001030:Code_x86_64",
    });
  });

  it("l'ancien moteur : une instruction sans cible n'a pas de target", () => {
    expect(fromDisasmRow({ address: "0x10017c0", text: "mov eax, 0", reference: null })).toEqual({
      address: "0x10017c0",
      mnemonic: "mov",
      kind: "other",
      target: null,
      targetFunction: null,
    });
  });
});
