import { describe, expect, it } from "vitest";
import { overlayPatched, patchSpans } from "./patch-overlay";

const patch = (address: string, original: string, patched: string) => ({ address, offset: 0, original, patched }) as never;

describe("patch-overlay", () => {
  it("patchSpans : [début, fin) en octets", () => {
    expect(patchSpans([patch("0x1001846", "0f8523010000", "0f8423010000")])).toEqual([{ start: 0x1001846, end: 0x100184c }]);
  });
  it("remplace les lignes couvertes par les lignes patchées, garde l'ordre", () => {
    const rows = ["0x1001840", "0x1001846", "0x100184c"].map((address) => ({ address, text: `old ${address}` }));
    const patched = ["0x1001846", "0x1001847", "0x1001848", "0x1001849", "0x100184a", "0x100184b"].map((address) => ({ address, text: "nop" }));
    const out = overlayPatched(rows, [{ start: 0x1001846, end: 0x100184c }], patched);
    expect(out.map((r) => r.address)).toEqual(["0x1001840", ...patched.map((p) => p.address), "0x100184c"]);
    expect(out.filter((r) => r.text === "nop")).toHaveLength(6);
  });
  it("ignore une ligne patchée hors de toute plage, et ne touche à rien sans plage", () => {
    const rows = [{ address: "0x10", text: "a" }];
    expect(overlayPatched(rows, [], [{ address: "0x10", text: "b" }])).toBe(rows);
  });
  it("sans ligne patchée reçue pour une plage, garde l'ancien code (pas de trou)", () => {
    const rows = [{ address: "0x20", text: "old" }];
    expect(overlayPatched(rows, [{ start: 0x20, end: 0x22 }], [])).toEqual(rows);
  });
});
