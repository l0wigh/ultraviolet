/**
 * G5 : l'espace d'adresses d'un identifiant de fonction est celui du langage
 * (`Code_x86_64` pour Rizin, `ram` pour Ghidra, `mem`, `Code`… selon l'architecture) :
 * rien ne doit attendre `Code_x86_64`.
 */
import { describe, expect, it } from "vitest";
import { isFunctionId } from "../api/functions";
import { editableActions } from "../components/RizinWorkspace";
import { fromDisasmRow } from "./branch";
import { normalizeAddress, lastAddressIn } from "./disasm";
import { explainMnemonic } from "./mnemonic-help";
import { functionAddress } from "./ref-details";
import { sanitizePtml } from "./sanitize";
import { PERMISSIVE_GATE } from "./capabilities";

const SPACES = ["Code_x86_64", "ram", "mem", "Code", "register_space"];

describe.each(SPACES)("espace %s", (space) => {
  it("reconnaît une fonction définie", () => {
    expect(isFunctionId(`/function/0x401136:${space}`)).toBe(true);
  });

  it("le sanitiseur garde la location de fonction", () => {
    const html = `<span data-token="c.function" data-action-context-location="/function/0x404870:${space}" data-allowed-actions="rename">main</span>`;
    const report = sanitizePtml(html);
    expect(report.locations).toBe(1);
    expect(report.dropped).toBe(0);
    expect(report.html).toContain(`/function/0x404870:${space}`);
  });

  it("la cible d'un saut vient de l'adresse, pas de l'espace", () => {
    expect(
      fromDisasmRow({
        address: "0x1001922",
        text: "jnz 0x100196f",
        reference: `/function/0x100196f:${space}`,
      }).target,
    ).toBe("0x100196f");
  });

  it("l'adresse d'une instruction est la dernière de la location", () => {
    const location = `/instruction/0x10017c0:${space}/0x100196f:${space}/0x1001972:${space}`;
    expect(normalizeAddress(location)).toBe("0x1001972");
    expect(lastAddressIn(location)).toBe("0x1001972");
  });

  it("l'adresse d'une fonction se lit dans l'identifiant", () => {
    expect(functionAddress(`/function/0x4047BC:${space}`)).toBe("0x4047bc");
  });

  it("le helper de fonction qui précède un mnémonique n'empêche pas de l'expliquer", () => {
    expect(explainMnemonic(`fn_0x10017c0:${space}  call rax`)?.short).toBe("Call procedure");
  });

  it("la fonction elle-même est éditable (nom, commentaire, signature)", () => {
    expect(editableActions(`/function/0x401136:${space}`, PERMISSIVE_GATE)).toEqual({
      rename: true,
      retype: false,
      comment: true,
      signature: true,
    });
  });
});

describe("isFunctionId", () => {
  it("n'est vrai que pour `/function/0x<adresse>:<espace>`", () => {
    expect(isFunctionId("/dynamic-function/getenv")).toBe(false);
    expect(isFunctionId("/function/0x401136")).toBe(false);
    expect(isFunctionId("/function/0x401136:")).toBe(false);
    expect(isFunctionId("/function/0x401136:ram/param/1")).toBe(false);
    expect(isFunctionId("/address/0x401136:ram")).toBe(false);
  });
});
