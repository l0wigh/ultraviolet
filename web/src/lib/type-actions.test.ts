import { describe, expect, it } from "vitest";
import { declaredVariable, friendlyTargetName } from "./type-actions";

/** Spans d'une ligne `text` : `[sous-chaîne, token, cible]`, positions calculées sur le texte. */
function spansOf(text: string, items: [string, string, string?][]) {
  let from = 0;
  return items.map(([shown, token, target]) => {
    const start = text.indexOf(shown, from);
    from = start + shown.length;
    return { start, end: from, token, ...(target ? { target } : {}) };
  });
}

describe("declaredVariable : la variable qu'un jeton de type déclare", () => {
  const V = "/function/0x1000/local/iVar1";

  it("`int iVar1;` → la variable, avec son nom", () => {
    const text = "  int iVar1;";
    const spans = spansOf(text, [["int", "c.type"], ["iVar1", "c.variable", V], [";", "c.punctuation"]]);
    expect(declaredVariable(spans, 0, text)).toEqual({ target: V, name: "iVar1" });
  });

  it("`char *pcVar2;` et `const char *` : le `*` et `const` n'interrompent pas la chaîne", () => {
    const text = "  const char *pcVar2;";
    const spans = spansOf(text, [["const", "c.keyword"], ["char", "c.type"], ["*", "c.operator"], ["pcVar2", "c.variable", "/function/0x1000/local/pcVar2"]]);
    expect(declaredVariable(spans, 1, text)?.name).toBe("pcVar2");
  });

  it("deux mots de type (`unsigned int x`) : chacun retype la variable", () => {
    const text = "  unsigned int uVar3;";
    const spans = spansOf(text, [["unsigned", "c.type"], ["int", "c.type"], ["uVar3", "c.variable", "/function/0x1000/local/uVar3"]]);
    expect(declaredVariable(spans, 0, text)?.name).toBe("uVar3");
    expect(declaredVariable(spans, 1, text)?.name).toBe("uVar3");
  });

  it("paramètre de signature `(char *param_3, int n)` : chaque type retype son paramètre", () => {
    const text = "void f(char *param_3, int n)";
    const spans = spansOf(text, [
      ["void", "c.type"],
      ["f", "c.function", "/function/0x1000:ram"],
      ["char", "c.type"],
      ["*", "c.operator"],
      ["param_3", "c.function_parameter", "/function/0x1000/local/param_3"],
      ["int", "c.type"],
      ["n", "c.function_parameter", "/function/0x1000/param/1"],
    ]);
    expect(declaredVariable(spans, 2, text)?.target).toBe("/function/0x1000/local/param_3");
    expect(declaredVariable(spans, 5, text)?.target).toBe("/function/0x1000/param/1");
  });

  it("un cast `(int)iVar1` n'est pas une déclaration, même sans span de ponctuation", () => {
    const text = "  x = (int)iVar1;";
    const spans = spansOf(text, [["x", "c.variable", "/function/0x1000/local/x"], ["int", "c.type"], ["iVar1", "c.variable", V]]);
    expect(declaredVariable(spans, 1, text)).toBeNull();
  });

  it("le type de retour devant un nom de fonction, ou une variable sans cible : rien", () => {
    const text = "void main(void)";
    const spans = spansOf(text, [["void", "c.type"], ["main", "c.function", "/function/0x1000:ram"]]);
    expect(declaredVariable(spans, 0, text)).toBeNull();
    const plain = "  int v;";
    expect(declaredVariable(spansOf(plain, [["int", "c.type"], ["v", "c.variable"]]), 0, plain)).toBeNull();
  });
});

describe("friendlyTargetName : le nom lisible d'une cible sans jeton cliqué (opérande d'asm)", () => {
  it("locale, paramètre (numéroté comme Ghidra), donnée", () => {
    expect(friendlyTargetName("/function/0x4011b6/local/local_30")).toBe("local_30");
    expect(friendlyTargetName("/function/0x4011b6/param/0")).toBe("param_1");
    expect(friendlyTargetName("/function/0x4011b6/param/2")).toBe("param_3");
    expect(friendlyTargetName("/global/0x402013")).toBe("0x402013");
  });
});
