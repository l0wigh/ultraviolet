/**
 * Menu de format d'un nombre : clic droit sur un littéral du C (fixture réelle
 * `ls` `0x404d10`), conversion, infobulle des suffixes et persistance via
 * `/api/uv/display`.
 */
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { NumberFormatMenu } from "./NumberFormatMenu";
import { parseLiteral } from "../lib/number";
import { parseDisasmRows } from "../lib/disasm";


/** Faux magasin `/api/uv/display` : garde la carte en mémoire et les appels. */

describe("menu de format", () => {
  const literal = parseLiteral("33UL")!;

  it("propose les formats disponibles, l'info et Default", () => {
    render(
      <NumberFormatMenu literal={literal} current={null} x={10} y={20} onPick={() => {}} onClose={() => {}} />,
    );
    expect(screen.getByRole("menu", { name: "Number format" })).toBeTruthy();
    for (const label of ["Hexadecimal", "Decimal", "Binary", "Character", "Default"]) {
      expect(screen.getByText(label)).toBeTruthy();
    }
    // la ligne d'information donne les autres bases
    expect(screen.getByText("0x21 · 33 · 0b100001 · '!'")).toBeTruthy();
  });

  it("n'offre ni Character ni Signed decimal quand ils n'ont pas de sens", () => {
    render(
      <NumberFormatMenu
        literal={parseLiteral("7")!}
        current={null}
        x={0}
        y={0}
        onPick={() => {}}
        onClose={() => {}}
      />,
    );
    expect(screen.queryByText("Character")).toBeNull();
    expect(screen.queryByText("Signed decimal")).toBeNull();
  });

  it("rend le format choisi et se ferme", () => {
    const picked: Array<string | null> = [];
    let closed = 0;
    render(
      <NumberFormatMenu
        literal={literal}
        current={null}
        x={0}
        y={0}
        onPick={(format) => picked.push(format)}
        onClose={() => (closed += 1)}
      />,
    );
    fireEvent.click(screen.getByText("Binary"));
    expect(picked).toEqual(["binary"]);
    expect(closed).toBe(1);
  });

  it("navigue au clavier", () => {
    const picked: Array<string | null> = [];
    render(
      <NumberFormatMenu
        literal={literal}
        current={null}
        x={0}
        y={0}
        onPick={(format) => picked.push(format)}
        onClose={() => {}}
      />,
    );
    fireEvent.keyDown(document, { key: "ArrowDown" });
    fireEvent.keyDown(document, { key: "Enter" });
    expect(picked).toEqual(["dec"]);
  });

  it("ferme par Échap", () => {
    let closed = 0;
    render(
      <NumberFormatMenu literal={literal} current={null} x={0} y={0} onPick={() => {}} onClose={() => (closed += 1)} />,
    );
    fireEvent.keyDown(document, { key: "Escape" });
    expect(closed).toBe(1);
  });
});



describe("désassemblage : immédiats", () => {
  // Structure exacte produite par l'ancien moteur pour une instruction (PTML nettoyé) :
  // l'immédiat porte `data-token="asm.immediate-value"`, comme dans l'artefact
  // `disassemble` réel de `ls`.
  const ASM = [
    '<div data-scope="asm.instruction" data-action-context-location="/instruction/-0x404d10:Code_x86_64/0x404d10:Code_x86_64/0x404d1e:Code_x86_64">',
    '<span data-token="asm.mnemonic">cmp</span> <span data-token="asm.register">rdi</span>',
    '<span data-token="asm.immediate-value">0x21</span>',
    "</div>",
  ].join("");

  it("applique le format stocké à un immédiat et garde le texte d'origine", () => {
    const base = parseDisasmRows(ASM, [], {}, null, "-0x404d10:Code_x86_64");
    expect(base).toHaveLength(1);
    const operand = base[0]!.operands[0]!;
    expect(operand.text).toBe("0x21");
    const formatted = parseDisasmRows(ASM, [], { [`${operand.key}~binary`]: "dec" }, null, "-0x404d10:Code_x86_64");
    expect(formatted[0]!.html).toContain("0b100001");
    // le texte d'origine reste disponible pour le menu et le retour au défaut
    expect(formatted[0]!.html).toContain('data-operand-text="0x21"');
  });
});
