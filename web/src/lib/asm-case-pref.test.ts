import { afterEach, describe, expect, it } from "vitest";
import { ASM_CASE_KEY, displayAsmText, readAsmCase, resetAsmCase, setAsmCase } from "./asm-case-pref";

afterEach(() => {
  window.localStorage.clear();
  resetAsmCase();
});

describe("asm-case-pref", () => {
  it("minuscules par défaut, mémorisé sous uv.asm.case", () => {
    expect(readAsmCase()).toBe("lower");
    setAsmCase("upper");
    expect(window.localStorage.getItem(ASM_CASE_KEY)).toBe("upper");
    window.localStorage.setItem(ASM_CASE_KEY, "n'importe quoi");
    resetAsmCase();
    expect(readAsmCase()).toBe("lower");
  });

  it("en minuscules le texte est rendu tel quel", () => {
    expect(displayAsmText("mov", "asm.mnemonic", "lower")).toBe("mov");
    expect(displayAsmText("EDI", "asm.register", "lower")).toBe("EDI");
  });

  it("en majuscules : mnémonique et registres seulement", () => {
    expect(displayAsmText("mov", "asm.mnemonic", "upper")).toBe("MOV");
    expect(displayAsmText("edi", "asm.register", "upper")).toBe("EDI");
    expect(displayAsmText("0x4010b0", "asm.immediate-value", "upper")).toBe("0x4010b0");
    expect(displayAsmText("dword", "asm.helper", "upper")).toBe("dword");
    expect(displayAsmText("puts", "asm.label", "upper")).toBe("puts");
    expect(displayAsmText("; call to puts", "", "upper")).toBe("; call to puts");
  });

  it("opérande mémoire : registres en majuscules, littéraux et symboles intacts", () => {
    expect(displayAsmText("[esp + 0x20]", "asm.memory-operand", "upper")).toBe("[ESP + 0x20]");
    expect(displayAsmText("[ebx + 0xffffe014]", "asm.memory-operand", "upper")).toBe("[EBX + 0xffffe014]");
    expect(displayAsmText("[rax + rcx*4 + 0x10]", "asm.memory-operand", "upper")).toBe("[RAX + RCX*4 + 0x10]");
    expect(displayAsmText("[fs:0x28]", "asm.memory-operand", "upper")).toBe("[FS:0x28]");
    expect(displayAsmText("[rip + counter_dat]", "asm.memory-operand", "upper")).toBe("[RIP + counter_dat]");
  });
});
