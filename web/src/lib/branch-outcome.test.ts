import { describe, expect, it } from "vitest";
import { branchOutcome } from "./branch-outcome";

const f = (set: string[]) => Object.fromEntries(["CF","PF","AF","ZF","SF","TF","IF","DF","OF"].map((k) => [k, set.includes(k) ? 1 : 0]));

describe("branchOutcome", () => {
  it.each([
    ["je", ["ZF"], "taken"], ["jz", [], "not-taken"], ["jne", ["ZF"], "not-taken"], ["jnz", [], "taken"],
    ["jb", ["CF"], "taken"], ["jc", [], "not-taken"], ["jae", [], "taken"], ["jnb", ["CF"], "not-taken"],
    ["jbe", ["ZF"], "taken"], ["ja", ["CF"], "not-taken"], ["ja", [], "taken"],
    ["js", ["SF"], "taken"], ["jns", ["SF"], "not-taken"], ["jo", ["OF"], "taken"], ["jno", [], "taken"],
    ["jp", ["PF"], "taken"], ["jnp", ["PF"], "not-taken"],
    ["jl", ["SF"], "taken"], ["jl", ["SF","OF"], "not-taken"], ["jge", ["SF","OF"], "taken"],
    ["jle", ["ZF"], "taken"], ["jg", [], "taken"], ["jg", ["SF"], "not-taken"],
  ])("%s avec %j → %s", (mnemonic, set, expected) => {
    expect(branchOutcome(mnemonic, f(set), {})).toBe(expected);
  });
  it("jrcxz / loop lisent rcx", () => {
    expect(branchOutcome("jrcxz", f([]), { rcx: "0x0" })).toBe("taken");
    expect(branchOutcome("jecxz", f([]), { rcx: "0xffffffff00000000" })).toBe("taken");
    expect(branchOutcome("loop", f([]), { rcx: "0x1" })).toBe("not-taken");
    expect(branchOutcome("loop", f([]), { rcx: "0x2" })).toBe("taken");
    expect(branchOutcome("loopne", f(["ZF"]), { rcx: "0x5" })).toBe("not-taken");
  });
  it("jmp, call, mov et flags inconnus → null", () => {
    expect(branchOutcome("jmp", f([]), {})).toBeNull();
    expect(branchOutcome("mov", f([]), {})).toBeNull();
    expect(branchOutcome("je", {}, {})).toBeNull();
  });
  it("tolère la casse, les préfixes et les suffixes de taille (l'ancien moteur, Ghidra)", () => {
    expect(branchOutcome("JNE", f([]), {})).toBe("taken");
    expect(branchOutcome("bnd jne", f([]), {})).toBe("taken");
    expect(branchOutcome("jne.d", f([]), {})).toBe("taken");
  });
});
