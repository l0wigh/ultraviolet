import { describe, expect, it } from "vitest";
import { ChunkDecoder, decodeBase64Utf8 } from "./script-output";

const b64 = (bytes: number[]) => btoa(String.fromCharCode(...bytes));

describe("script-output", () => {
  it("décode l'UTF-8 (accents, symboles)", () => {
    const bytes = Array.from(new TextEncoder().encode("Renamed é → ok\n"));
    expect(decodeBase64Utf8(b64(bytes))).toBe("Renamed é → ok\n");
  });

  it("un base64 invalide ne jette pas", () => {
    expect(decodeBase64Utf8("%%%")).toBe("");
  });

  it("un caractère coupé entre deux chunks du même flux est recollé, pas deux fois remplacé", () => {
    const euro = Array.from(new TextEncoder().encode("€")); // 3 octets
    const decoder = new ChunkDecoder();
    const first = decoder.decode({ seq: 0, fd: 1, b64: b64(euro.slice(0, 2)) });
    const second = decoder.decode({ seq: 1, fd: 1, b64: b64(euro.slice(2)) });
    expect(first.text + second.text).toBe("€");
  });

  it("les flux fd 1 et fd 2 ont chacun leur décodeur", () => {
    const euro = Array.from(new TextEncoder().encode("€"));
    const decoder = new ChunkDecoder();
    const out = decoder.decode({ seq: 0, fd: 1, b64: b64(euro.slice(0, 2)) });
    const err = decoder.decode({ seq: 1, fd: 2, b64: b64(Array.from(new TextEncoder().encode("bad\n"))) });
    const rest = decoder.decode({ seq: 2, fd: 1, b64: b64(euro.slice(2)) });
    expect(err.text).toBe("bad\n");
    expect(out.text + rest.text).toBe("€");
  });
});
