/**
 * Surlignage du slice (G8-D) : `Range` construits sur les éléments `data-token-id`, posés dans le
 * registre `CSS.highlights` sous le nom `ultraviolet-slice`. jsdom n'a pas l'API : `test-setup.ts`
 * installe un registre minimal (`CSS.highlights` + `Highlight`) pour que le code réel s'exécute.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { SLICE_HIGHLIGHT, clearSliceHighlight, rangesForTokens, setSliceHighlight } from "./slice-highlight";

const highlights = () => (CSS as unknown as { highlights: Map<string, { ranges: Range[] }> }).highlights;

function mount(html: string): HTMLDivElement {
  const host = document.createElement("div");
  host.innerHTML = html;
  document.body.appendChild(host);
  return host;
}

const C = `<div data-c-line="1"><span data-token-id="t0">int</span> <button data-span-target="/function/0x1000/local/x"><span data-token-id="t1">count</span></button> = <span data-token-id="t2">0</span>;</div>
<div data-c-line="2"><span data-token-id="t1">count</span> += <span data-token-id="t3">1</span>;</div>`;

beforeEach(() => clearSliceHighlight());
afterEach(() => {
  clearSliceHighlight();
  document.body.innerHTML = "";
});

describe("rangesForTokens", () => {
  it("un Range par élément portant un des identifiants, dans l'ordre du document", () => {
    const host = mount(C);
    const ranges = rangesForTokens(host, ["t1", "t3"]);
    expect(ranges.map((range) => range.toString())).toEqual(["count", "count", "1"]);
  });

  it("ignore les identifiants inconnus et une liste vide", () => {
    const host = mount(C);
    expect(rangesForTokens(host, ["t99"])).toEqual([]);
    expect(rangesForTokens(host, [])).toEqual([]);
  });

  it("ne modifie pas le DOM", () => {
    const host = mount(C);
    const before = host.innerHTML;
    rangesForTokens(host, ["t0", "t1", "t2", "t3"]);
    expect(host.innerHTML).toBe(before);
  });

  it("identifiant en double : l'élément n'est compté qu'une fois, un jeton imbriqué reste un Range à part", () => {
    const host = mount(`<span data-token-id="t5">a<span data-token-id="t6">b</span></span>`);
    expect(rangesForTokens(host, ["t5", "t6"]).map((range) => range.toString())).toEqual(["ab", "b"]);
  });
});

describe("setSliceHighlight / clearSliceHighlight", () => {
  it("pose les ranges sous ultraviolet-slice et rend true", () => {
    const host = mount(C);
    expect(SLICE_HIGHLIGHT).toBe("ultraviolet-slice");
    expect(setSliceHighlight(rangesForTokens(host, ["t1"]))).toBe(true);
    const entry = highlights().get("ultraviolet-slice");
    expect(entry?.ranges.map((range) => range.toString())).toEqual(["count", "count"]);
  });

  it("clear retire l'entrée ; une liste vide aussi", () => {
    const host = mount(C);
    setSliceHighlight(rangesForTokens(host, ["t1"]));
    clearSliceHighlight();
    expect(highlights().has("ultraviolet-slice")).toBe(false);
    setSliceHighlight(rangesForTokens(host, ["t1"]));
    expect(setSliceHighlight([])).toBe(true);
    expect(highlights().has("ultraviolet-slice")).toBe(false);
  });

  it("ne touche pas au surlignage de la ligne suivie", () => {
    const host = mount(C);
    highlights().set("ultraviolet-sync-line", { ranges: [] });
    setSliceHighlight(rangesForTokens(host, ["t1"]));
    clearSliceHighlight();
    expect(highlights().has("ultraviolet-sync-line")).toBe(true);
    highlights().delete("ultraviolet-sync-line");
  });
});
