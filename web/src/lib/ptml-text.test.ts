/**
 * Le texte rendu doit être EXACTEMENT le texte de l'ancien moteur, indentation comprise.
 *
 * Le PTML encadre le corps des fonctions dans des `<div data-scope="…">` ; un
 * `div` étant un bloc, il cassait la ligne après les deux espaces d'indentation
 * (« {\\n  <div>… ») et le corps perdait son retrait. Le remède est en CSS
 * (`display: contents`), mais ce qui doit rester vrai — et qui est testable —
 * c'est que les caractères du texte, espaces et sauts de ligne inclus, soient
 * ceux du PTML d'origine.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { sanitizePtml } from "./sanitize";
import rawC404000 from "../test/fixtures/ptml/c-0x404000.html?raw";
import rawC404870 from "../test/fixtures/ptml/c-0x404870.html?raw";
import rawAsm404000 from "../test/fixtures/ptml/asm-0x404000.html?raw";

/** Texte tel que l'ancien moteur le produit (sortie brute, sans balisage). */
const EXPECTED_C_404000 = `_ABI(SystemV_x86_64)
void function_0x404000_Code_x86_64(void) {
  if (segment_3.got.offset_872)
    ((cabifunction_1586 *) segment_3.got.offset_872)();
}
`;

const EXPECTED_C_404870 = `_ALWAYS_INLINE _ABI(SystemV_x86_64)
size_t spike_renamed_strlen(const int8_t *argument_0) {
  return strlen(argument_0);
}
`;

const EXPECTED_ASM_404000 = `function_0x404000_Code_x86_64:
  404000:    endbr64
  404004:    sub rsp, 0x8
  404008:    mov rax, qword ptr [rip + offset_to(0x421fc0)]
  40400f:    test rax, rax
  404012:    je bb_0x404016
  404014:    call rax

bb_0x404016:
  404016:    add rsp, 0x8
  40401a:    ret

`;

/** Rend le PTML nettoyé et renvoie le texte tel que le navigateur le verrait. */
function renderedText(raw: string): string {
  const host = document.createElement("div");
  host.className = "ptml";
  host.innerHTML = sanitizePtml(raw).html;
  document.body.append(host);
  const text = host.textContent ?? "";
  host.remove();
  return text;
}

describe("rendered PTML text", () => {
  it("C of 0x404000: body indentation preserved", () => {
    const text = renderedText(rawC404000);
    expect(text).toBe(EXPECTED_C_404000);
    // le corps est bien retiré de deux espaces, pas collé à la colonne 0
    expect(text.split("\n")[2]).toBe("  if (segment_3.got.offset_872)");
    expect(text.split("\n")[3]).toBe("    ((cabifunction_1586 *) segment_3.got.offset_872)();");
  });

  it("C of 0x404870: renamed symbol and indentation", () => {
    const text = renderedText(rawC404870);
    expect(text).toBe(EXPECTED_C_404870);
    expect(text).toContain("size_t spike_renamed_strlen(const int8_t *argument_0) {");
  });

  it("assembly of 0x404000: columns and blank lines preserved", () => {
    const text = renderedText(rawAsm404000);
    expect(text).toBe(EXPECTED_ASM_404000);
    expect(text.split("\n")[1]).toBe("  404000:    endbr64");
    expect(text).toContain("\n\nbb_0x404016:");
  });

  it("rendered text equals the PTML with its tags stripped", () => {
    // invariant indépendant de la forme : aucune espace ajoutée ni perdue
    for (const raw of [rawC404000, rawC404870, rawAsm404000]) {
      const stripped = raw.replace(/<[^>]+>/g, "");
      expect(renderedText(raw)).toBe(stripped);
    }
  });
});

describe("PTML stylesheet", () => {
  const css = readFileSync(resolve(__dirname, "../index.css"), "utf8");
  it("does not turn PTML divs into blocks (which would break indentation)", () => {
    // la règle exclut les lignes du désassembleur (`[data-row]`), celles du C
    // rizin (`[data-c-line]`) et les conteneurs de la vue ASM (`[data-asm-layout]`)
    const rule = css.match(/\.ptml div:not\(\[data-row\]\)[^{]*\{[^}]*\}/);
    expect(rule, "expected a .ptml div rule").toBeTruthy();
    expect(rule![0]).toContain("display: contents");
    expect(rule![0]).toContain(":not([data-c-line])");
    expect(rule![0]).toContain(":not([data-asm-layout])");
  });

  it("preserves line breaks and spaces of the text", () => {
    expect(css).toMatch(/\.ptml \{[^}]*white-space: pre;/);
  });

  it("does not render the mnemonic suffix as a superscript", () => {
    const rule = css.match(/\[data-token="asm\.mnemonic-suffix"\] \{[^}]*\}/);
    expect(rule).toBeTruthy();
    expect(rule![0]).toContain("font-size: inherit");
    expect(rule![0]).toContain("vertical-align: baseline");
    expect(rule![0]).not.toContain("super");
  });

  it("keeps the default cursor on non-clickable references", () => {
    expect(css).not.toContain("cursor: help");
    expect(css).toContain('cursor: pointer');
  });
});
