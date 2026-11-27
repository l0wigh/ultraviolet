/**
 * Rendu CSS réel de la vue désassemblage.
 *
 * `index.css` contient `.ptml div { display: contents }` pour les porteurs de
 * portée du PTML. Les lignes de la vue sont elles aussi des `<div>` dans ce
 * conteneur : sans garde, elles perdaient leur `display: flex` et toutes les
 * instructions se retrouvaient sur une seule ligne horizontale.
 *
 * jsdom applique bien `display` depuis une feuille injectée : ce test attrape
 * donc la régression sans navigateur.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { DisasmView } from "../components/DisasmView";
import { PtmlView } from "../components/PtmlView";
import type { DisasmSource } from "../api/disasm";
import type { DisasmLine } from "../api/types";
import { parseDisasmRows } from "../lib/disasm";

const CSS = readFileSync(resolve(__dirname, "../index.css"), "utf8");
const BIG = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.disassemble.html"), "utf8");
const BIG_LINES = JSON.parse(
  readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.lines.json"), "utf8"),
) as { lines: DisasmLine[] };

const FUNCTION_ID = "/function/0x404d10:Code_x86_64";

function source(lines: DisasmLine[]): DisasmSource {
  return {
    lines: async (functionId) => ({ epoch: 12, function: functionId, lines }),
    resolve: async (q) => ({ q, kind: "none" }),
    xrefs: async (address) => ({ epoch: 12, address, refs: [] }),
    display: async () => ({ operands: {} }),
    setDisplay: async () => ({ operands: {} }),
  };
}

beforeEach(() => {
  // Feuille de style réelle : jsdom la parse et `getComputedStyle` l'applique.
  document.head.innerHTML = "";
  const style = document.createElement("style");
  style.textContent = CSS;
  document.head.appendChild(style);
});

describe("index.css et la vue désassemblage", () => {
  it("garde une boîte flex par instruction sur la fixture réelle", async () => {
    const { container } = render(
      <DisasmView
        projectId="p1"
        html={BIG}
        functionId={FUNCTION_ID}
        functionName="mainish"
        disasm={source(BIG_LINES.lines)}
        functions={[]}
        onNavigate={() => {}}
      />,
    );

    await waitFor(() => expect(container.querySelectorAll("[data-row]").length).toBeGreaterThan(100));

    // autant de lignes que d'instructions dans le PTML
    const expected = parseDisasmRows(BIG, BIG_LINES.lines).length;
    const rows = [...container.querySelectorAll<HTMLElement>("[data-row]")];
    expect(rows.length).toBe(expected);

    // chacune est une vraie boîte flex : elles ne se collent pas sur une ligne
    const displays = new Set(rows.map((row) => getComputedStyle(row).display));
    expect([...displays]).toEqual(["flex"]);

    // et le contenu PTML reste « transparent » (les jetons s'enchaînent)
    const inner = rows[0].querySelector("div");
    if (inner) expect(getComputedStyle(inner).display).toBe("contents");
  }, 30_000);

  it("ne change pas le rendu du C : un porteur de portée reste en contents", () => {
    const { container } = render(
      <PtmlView html={'<div data-scope="c.function"><span data-token="c.type">int</span> main(void) {}</div>'} onNavigate={() => {}} />,
    );

    const scope = container.querySelector<HTMLElement>('[data-scope="c.function"]');
    expect(scope).toBeTruthy();
    expect(getComputedStyle(scope as HTMLElement).display).toBe("contents");
    expect(container.querySelector(".ptml")?.textContent).toContain("int main(void) {}");
  });
});
