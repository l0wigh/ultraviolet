import { describe, expect, it } from "vitest";
import { MNEMONIC_COUNT, explainMnemonic } from "./mnemonic-help";

describe("explainMnemonic", () => {
  it("explique les mnémoniques de base", () => {
    expect(explainMnemonic("mov")?.short).toBe("Move");
    expect(explainMnemonic("lea")?.short).toBe("Load effective address");
    expect(explainMnemonic("xor")?.short).toBe("Logical exclusive OR");
    expect(explainMnemonic("cmp")?.short).toBe("Compare two operands (sets flags)");
    expect(explainMnemonic("test")?.short).toBe("Logical compare (AND, sets flags)");
  });

  it("normalise la casse (Ghidra écrit en majuscules)", () => {
    expect(explainMnemonic("MOV")?.short).toBe("Move");
    expect(explainMnemonic("JNZ")!.short).toBe("Jump if not zero/not equal (ZF=0)");
    expect(explainMnemonic("mov")!.mnemonic).toBe("mov");
  });

  it("couvre tous les sauts conditionnels et leurs alias", () => {
    const conditions: [string[], string][] = [
      [["jo"], "Jump if overflow (OF=1)"],
      [["jno"], "Jump if no overflow (OF=0)"],
      [["jb", "jc", "jnae"], "Jump if below (CF=1)"],
      [["jae", "jnb", "jnc"], "Jump if above or equal (CF=0)"],
      [["je", "jz"], "Jump if equal/zero (ZF=1)"],
      [["jne", "jnz"], "Jump if not zero/not equal (ZF=0)"],
      [["jbe", "jna"], "Jump if below or equal (CF=1 or ZF=1)"],
      [["ja", "jnbe"], "Jump if above (CF=0 and ZF=0)"],
      [["js"], "Jump if sign (SF=1)"],
      [["jns"], "Jump if not sign (SF=0)"],
      [["jp", "jpe"], "Jump if parity even (PF=1)"],
      [["jnp", "jpo"], "Jump if parity odd (PF=0)"],
      [["jl", "jnge"], "Jump if less (SF<>OF)"],
      [["jge", "jnl"], "Jump if greater or equal (SF=OF)"],
      [["jle", "jng"], "Jump if less or equal (ZF=1 or SF<>OF)"],
      [["jg", "jnle"], "Jump if greater (ZF=0 and SF=OF)"],
      [["jcxz"], "Jump if CX=0"],
      [["jecxz"], "Jump if ECX=0"],
      [["jrcxz"], "Jump if RCX=0"],
    ];
    for (const [aliases, expected] of conditions) {
      for (const alias of aliases) {
        expect(explainMnemonic(alias)?.short, alias).toBe(expected);
      }
    }
  });

  it("couvre setcc et cmovcc avec la même condition", () => {
    expect(explainMnemonic("setne")?.short).toBe("Set byte if not equal (ZF=0)");
    expect(explainMnemonic("setg")?.short).toBe("Set byte if greater (ZF=0 and SF=OF)");
    expect(explainMnemonic("cmovz")?.short).toBe("Conditional move if zero (ZF=1)");
    expect(explainMnemonic("cmovl")?.short).toBe("Conditional move if less (SF<>OF)");
  });

  it("mentionne les préfixes", () => {
    expect(explainMnemonic("rep movsb")?.short).toBe("Repeat: Move string byte");
    expect(explainMnemonic("repe cmpsb")?.short).toBe("Repeat while equal: Compare string byte");
    expect(explainMnemonic("repne scasb")?.short).toBe("Repeat while not equal: Scan string byte");
    expect(explainMnemonic("lock xadd")?.short).toBe("Lock: Exchange and add");
  });

  it("ignore le helper de l'ancien moteur en tête de ligne", () => {
    expect(explainMnemonic("fn_0x10017c0:Code_x86_64  jne 0x100196f")?.short).toBe(
      "Jump if not zero/not equal (ZF=0)",
    );
    expect(explainMnemonic("sub_4010a0:Code_x86_64  call rax")?.short).toBe("Call procedure");
  });

  it("trouve le mnémonique après les opérandes de la ligne", () => {
    expect(explainMnemonic("mov rax, qword [rbp-0x8]")?.short).toBe("Move");
    expect(explainMnemonic("lea rdi, [0x1002004]")?.short).toBe("Load effective address");
  });

  it("dérive les variantes VEX/AVX", () => {
    expect(explainMnemonic("vpxor")?.short).toBe("Logical exclusive OR on packed integers");
    expect(explainMnemonic("vmovaps")?.short).toBe("Move aligned packed single-precision");
    expect(explainMnemonic("vpcmpeqb")?.short).toBe("Compare packed bytes for equality");
  });

  it("renvoie null pour un mnémonique inconnu (on ne devine pas)", () => {
    expect(explainMnemonic("")).toBeNull();
    expect(explainMnemonic("frobnicate r0, r1")).toBeNull();
    expect(explainMnemonic("0x1001846")).toBeNull();
  });

  it("donne une forme longue pour la bulle, quand elle existe", () => {
    const jnz = explainMnemonic("jnz");
    expect(jnz?.long).toContain("zero flag");
    expect(explainMnemonic("lea")?.long).toContain("effective address");
    // pas de forme longue inventée quand il n'y en a pas
    expect(explainMnemonic("hlt")?.long).toBeUndefined();
  });

  it("garde toutes les descriptions courtes (60 caractères au plus)", () => {
    const tooLong: string[] = [];
    for (const mnemonic of ["mov", "lea", "xor", "cmp", "test", "jg", "jbe", "cmovnle", "setnle", "movsd", "rep stosq", "jp"]) {
      const short = explainMnemonic(mnemonic)?.short ?? "";
      if (short.length > 60) tooLong.push(`${mnemonic} (${short.length})`);
    }
    expect(tooLong).toEqual([]);
  });

  it("expose la taille de la table (couverture)", () => {
    expect(MNEMONIC_COUNT).toBeGreaterThan(150);
  });
});
