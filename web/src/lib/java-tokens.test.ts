import { describe, expect, it } from "vitest";
import { tokenizeJava } from "./java-tokens";

const join = (source: string) =>
  tokenizeJava(source)
    .map((span) => span.text)
    .join("");

const tokens = (source: string) =>
  tokenizeJava(source)
    .filter((span) => span.token)
    .map((span) => [span.text, span.token]);

describe("tokenizeJava", () => {
  it("garde la source intacte (le calque reste aligné sur le textarea)", () => {
    const source = [
      "//@category User",
      "import ghidra.app.script.GhidraScript;",
      "/* a",
      "   b */",
      "public class RenameMain extends GhidraScript {",
      "  @Override",
      '  protected void run() throws Exception { println("x\\"y" + 0x1F + 3.5f); char c = \'\\n\'; }',
      "}",
      "  \t tail  ",
    ].join("\n");
    expect(join(source)).toBe(source);
  });

  it("reconnaît mots-clés, types, chaînes, nombres, annotations et commentaires", () => {
    expect(tokens('public int x = 42; // note')).toEqual([
      ["public", "c.keyword"],
      ["int", "c.type"],
      ["=", "c.operator"],
      ["42", "c.constant"],
      ["// note", "c.comment"],
    ]);
    expect(tokens("@Override")).toEqual([["@Override", "c.macro"]]);
    expect(tokens('String s = "a\\"b";')).toEqual([
      ["String", "c.type"],
      ["=", "c.operator"],
      ['"a\\"b"', "c.string_literal"],
    ]);
  });

  it("un commentaire de bloc couvre plusieurs lignes ; non fermé, il va jusqu'à la fin", () => {
    expect(tokens("a /* one\ntwo */ b")).toEqual([["/* one\ntwo */", "c.comment"]]);
    expect(tokens("x /* open\nstill")).toEqual([["/* open\nstill", "c.comment"]]);
  });

  it("un mot-clé dans une chaîne ou un commentaire n'est pas un mot-clé", () => {
    expect(tokens('"class" // class')).toEqual([
      ['"class"', "c.string_literal"],
      ["// class", "c.comment"],
    ]);
  });

  it("une chaîne non fermée s'arrête à la fin de la ligne", () => {
    const spans = tokenizeJava('"abc\nint');
    expect(spans[0]).toEqual({ text: '"abc', token: "c.string_literal" });
    expect(spans.some((span) => span.text === "int" && span.token === "c.type")).toBe(true);
  });

  it("appel de méthode, true/false/null et constantes MAJUSCULES", () => {
    expect(tokens("println(null); MAX_SIZE")).toEqual([
      ["println", "c.function"],
      ["null", "c.constant"],
      ["MAX_SIZE", "c.constant"],
    ]);
  });

  it("une source vide donne zéro morceau", () => {
    expect(tokenizeJava("")).toEqual([]);
  });
});
