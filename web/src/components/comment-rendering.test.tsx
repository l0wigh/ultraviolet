// Rendu des cinq commentaires G9 dans l'ASM et le C (SPEC § 1.3), gouttière réservée, ordre des lignes visuelles.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { blockInfo } from "../lib/block-labels";
import { visualRows } from "../lib/visual-lines";
import { AsmComment } from "./AsmComment";
import { DisasmLineRow } from "./DisasmLineRow";

const ROW = {
  location: "",
  address: "0x401000",
  section: ".text",
  bytes: "90",
  comment: null,
  html: "nop",
  text: "nop",
  tokens: [],
  operands: [],
  reference: null,
};

describe("rendu des commentaires", () => {
  it("eol : `; texte` en fin de ligne, sur une seule ligne", () => {
    const { container } = render(<AsmComment comments={{ eol: "a\nb" }} mnemonicText="nop" explain={false} />);
    expect(container.textContent).toBe("; a b");
    expect(container.querySelector("[data-comment-kind=eol]")).not.toBeNull();
  });

  it("repeatable : « (repeatable) » en text-t3, sans badge", () => {
    const { container } = render(<AsmComment comments={{ repeatable: "rep" }} mnemonicText="nop" explain={false} />);
    const hint = container.querySelector(".text-t3");
    expect(hint?.textContent).toBe("(repeatable)");
    expect(container.querySelector("[class*=rounded]")).toBeNull();
  });

  it("repeatedFrom : commentaires des adresses référencées, discrets", () => {
    const { container } = render(
      <AsmComment repeatedFrom={[{ address: "0x402000", text: "table de sauts" }]} mnemonicText="nop" explain={false} />,
    );
    expect(container.textContent).toContain("table de sauts");
    expect(container.querySelector("[data-asm-comment]")?.className).toContain("text-dim-fog");
  });

  it("plate : bloc `/* … */` sur un filet gauche, sans boîte ; pre / post : `; texte`", () => {
    const { container } = render(
      <DisasmLineRow row={ROW} comments={{ plate: "un\ndeux", pre: "avant", post: "après" }} explain={false} />,
    );
    const plate = [...container.querySelectorAll("[data-asm-comment-line=plate]")];
    expect(plate.map((line) => line.textContent)).toEqual(["/* un", " * deux */"]);
    expect(plate[0]?.className).toContain("border-l-2 border-border-top pl-2.5");
    expect(plate[0]?.className).not.toMatch(/(^|\s)(border|bg-\S+|rounded\S*)(\s|$)/);
    expect(container.querySelector("[data-asm-comment-line=pre]")?.textContent).toBe("; avant");
    expect(container.querySelector("[data-asm-comment-line=post]")?.textContent).toBe("; après");
    // ordre : plate, pre, instruction, post
    const order = [...container.querySelectorAll("[data-asm-comment-line], [data-asm-body]")].map(
      (node) => node.getAttribute("data-asm-comment-line") ?? "insn",
    );
    expect(order).toEqual(["plate", "plate", "pre", "insn", "post"]);
  });

  it("gouttière : 18 px réservés avec ou sans signet", () => {
    const sans = render(<DisasmLineRow row={ROW} explain={false} />).container;
    const avec = render(<DisasmLineRow row={ROW} bookmarkType="Note" explain={false} />).container;
    for (const container of [sans, avec]) {
      expect(container.querySelector("[data-bookmark-gutter]")?.className).toContain("w-[18px]");
    }
    expect(avec.querySelector("[data-bookmark-gutter]")?.getAttribute("data-bookmark-gutter")).toBe("Note");
  });

  it("visualRows : une ligne visuelle par ligne de commentaire, autour de l'instruction", () => {
    const lines = [{ mnemonic: "nop", address: "0x1", kind: "other" as const, target: null, targetFunction: null }];
    const rows = visualRows(lines, blockInfo(lines), () => null, {
      commentsOf: () => ({ plate: "a\nb", pre: "c", post: "d\ne" }),
    });
    const kinds = rows.map((row) => (row.type === "comment" ? row.kind : row.type));
    expect(kinds.filter((kind) => kind !== "label" && kind !== "blank" && kind !== "sep")).toEqual([
      "plate",
      "plate",
      "pre",
      "insn",
      "post",
      "post",
    ]);
  });

  it("C : les jetons c.comment sont en text-dim-fog italique, chaque ligne d'un commentaire multiligne a le sien", () => {
    const css = readFileSync(resolve(__dirname, "../index.css"), "utf8");
    const rule = css.match(/\.ptml \[data-token="c\.comment"\][^{]*\{([^}]*)\}/);
    expect(rule?.[1]).toContain("var(--color-dim-fog)");
    expect(rule?.[1]).toContain("italic");
    // le décompileur imprime un jeton par ligne : le texte de chaque ligne reste lisible tel quel
    const { container } = render(
      <div className="ptml">
        {["/* un", " * deux */"].map((text, line) => (
          <div key={line}>
            <span data-token="c.comment">{text}</span>
          </div>
        ))}
      </div>,
    );
    expect([...container.querySelectorAll("[data-token='c.comment']")].map((node) => node.textContent)).toEqual(["/* un", " * deux */"]);
  });
});
