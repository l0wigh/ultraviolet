/**
 * Vue désassembleur sur le **PTML réel** de rev.ng (capturé sur `ls`) et la
 * réponse réelle de `disasm/lines`.
 *
 * Deux régressions vues dans un vrai navigateur sont couvertes ici :
 * - une ligne sélectionnée visible dès l'ouverture, et déplacée par ↓ ;
 * - le commentaire natif (`data-token="comment"`) ne doit pas s'afficher
 *   au-dessus de l'instruction : il est retiré et remplacé par le commentaire
 *   aligné de fin de ligne.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { DisasmView } from "../components/DisasmView";
import type { DisasmSource } from "../api/disasm";
import type { DisasmLine } from "../api/types";
import { commentColumn, parseDisasmRows } from "../lib/disasm";

const SMALL = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404870.disassemble.html"), "utf8");
const SMALL_LINES = JSON.parse(
  readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404870.lines.json"), "utf8"),
) as { lines: DisasmLine[] };
const BIG = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.disassemble.html"), "utf8");
const BIG_LINES = JSON.parse(
  readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.lines.json"), "utf8"),
) as { lines: DisasmLine[] };

function source(lines: DisasmLine[]): DisasmSource {
  return {
    lines: async (functionId) => ({ epoch: 12, function: functionId, lines }),
    resolve: async (q) => ({ q, kind: "none" }),
    xrefs: async (address) => ({ epoch: 12, address, refs: [] }),
    display: async () => ({ operands: {} }),
    setDisplay: async () => ({ operands: {} }),
  };
}

function renderView(html: string, lines: DisasmLine[], functionId: string) {
  return render(
    <DisasmView
      projectId="p1"
      html={html}
      functionId={functionId}
      functionName="sv_strlen"
      disasm={source(lines)}
      functions={[]}
      onNavigate={() => {}}
    />,
  );
}

describe("PTML réel — sélection", () => {
  it("affiche une ligne sélectionnée dès l'ouverture et la déplace avec ↓", async () => {
    const { container } = renderView(SMALL, SMALL_LINES.lines, "/function/0x404870:Code_x86_64");

    await waitFor(() => expect(container.querySelector('[data-row="0x404870"]')).toBeTruthy());

    // une ligne est sélectionnée tout de suite
    await waitFor(() => {
      const selected = container.querySelectorAll("[data-row][data-selected='true']");
      expect(selected).toHaveLength(1);
      expect(selected[0].getAttribute("data-row")).toBe("0x404870");
    });

    // la barre de sélection est présente et pleine largeur (3 px de lilas)
    const bar = container.querySelector('[data-selection-bar="true"]');
    expect(bar?.className).toContain("bg-lilac-beam");
    expect(bar?.className).toContain("w-[3px]");

    // ↓ déplace la sélection sur l'instruction suivante
    const scroller = screen.getByLabelText("Disassembly");
    expect(document.activeElement).toBe(scroller);

    fireEvent.keyDown(window, { key: "ArrowDown" });
    await waitFor(() => {
      const selected = container.querySelector("[data-row][data-selected='true']");
      expect(selected?.getAttribute("data-row")).toBe("0x404874");
    });
  });

  it("garde une seule ligne sélectionnée sur la grosse fonction et suit le clavier", async () => {
    const { container } = renderView(BIG, BIG_LINES.lines, "/function/0x404d10:Code_x86_64");

    await waitFor(() => expect(container.querySelectorAll("[data-row]").length).toBeGreaterThan(10));
    expect(container.querySelectorAll("[data-row][data-selected='true']")).toHaveLength(1);

    const first = container.querySelector("[data-row][data-selected='true']")?.getAttribute("data-row");
    fireEvent.keyDown(window, { key: "End" });
    await waitFor(() => {
      const selected = container.querySelector("[data-row][data-selected='true']")?.getAttribute("data-row");
      expect(selected).not.toBe(first);
    });
    expect(container.querySelectorAll("[data-row][data-selected='true']")).toHaveLength(1);
  }, 30_000);
});

describe("PTML réel — commentaire natif et commentaire aligné", () => {
  it("retire le commentaire natif et l'affiche en bout de ligne, aligné", async () => {
    const { container } = renderView(BIG, BIG_LINES.lines, "/function/0x404d10:Code_x86_64");

    const row = await waitFor(() => {
      const element = container.querySelector('[data-row="0x404d1e"]') as HTMLElement | null;
      expect(element).toBeTruthy();
      return element!;
    });

    // une instruction = une seule ligne : plus aucun saut de ligne dans le texte
    expect(row.textContent).not.toContain("\n");
    // plus de commentaire natif au-dessus
    expect(container.textContent).not.toContain("# fixture comment");
    // le commentaire de fin de ligne est là
    expect(row.textContent).toContain("; fixture comment");

    // il est dans la colonne calculée (plus longue instruction + 4, min 48)
    const rows = parseDisasmRows(SMALL === "" ? "" : BIG, BIG_LINES.lines);
    const expectedColumn = commentColumn(rows);
    const instruction = row.querySelector("[style]") as HTMLElement;
    expect(instruction.style.minWidth).toBe(`${expectedColumn}ch`);
    expect(expectedColumn).toBeGreaterThanOrEqual(48);

    // le commentaire suit l'instruction dans la même ligne (frère, pas parent)
    const comment = [...row.querySelectorAll("span")].find((span) => span.textContent === "; fixture comment");
    expect(comment).toBeTruthy();
    expect(instruction.nextElementSibling?.textContent ?? "").toContain("fixture comment");
  }, 30_000);

  it("n'affiche aucun commentaire natif sur la petite fonction", async () => {
    const { container } = renderView(SMALL, SMALL_LINES.lines, "/function/0x404870:Code_x86_64");
    await waitFor(() => expect(container.querySelectorAll("[data-row]").length).toBeGreaterThan(0));
    expect(container.textContent).not.toContain("#");
  });
});
