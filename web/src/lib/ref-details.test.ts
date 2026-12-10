import { describe, expect, it, vi } from "vitest";
import type { NameEntry, SegmentEntry } from "../api/types";
import {
  classifyRef,
  createRefDetailsLoader,
  fileOffsetAt,
  functionAddress,
  normalizeAddress,
  segmentAt,
} from "./ref-details";

const name = (over: Partial<NameEntry>): NameEntry => ({
  name: "x",
  address: "0x1000",
  kind: "label",
  target: "/address/0x1000",
  renamed: false,
  ...over,
});

const SEGMENTS: SegmentEntry[] = [
  { name: ".rodata", start: "0x1000", end: "0x2000", fileOffset: 0x800, fileSize: 0x1000, virtualSize: 0x1000, perms: "r--", functions: 0 },
  { name: ".bss", start: "0x3000", end: "0x3100", fileSize: 0, virtualSize: 0x100, perms: "rw-", functions: 0 },
];

describe("classifyRef", () => {
  it("string reste string", () => {
    expect(classifyRef({ kind: "string", address: "0x1", text: "a" }, name({ kind: "global" }))).toBe("string");
  });
  it("l'index des noms précise global et import", () => {
    expect(classifyRef({ kind: "data", address: "0x1", text: "g" }, name({ kind: "global" }))).toBe("global");
    expect(classifyRef({ kind: "data", address: "0x1", text: "p" }, name({ kind: "import" }))).toBe("import");
    expect(classifyRef({ kind: "function", address: "0x1", text: "p" }, name({ kind: "function", relayOf: "puts" }))).toBe("import");
  });
  it("un nom reloc.* / imp.* est un import même sans index", () => {
    expect(classifyRef({ kind: "data", address: "0x1", text: "reloc.getenv" }, undefined)).toBe("import");
    expect(classifyRef({ kind: "data", address: "0x1", text: "sym.imp.puts" }, undefined)).toBe("import");
  });
  it("sans information : data, ou function pour une entrée de fonction", () => {
    expect(classifyRef({ kind: "data", address: "0x1", text: "__bss_start" }, undefined)).toBe("data");
    expect(classifyRef({ kind: "function", address: "0x1", text: "main" }, undefined)).toBe("function");
  });
});

describe("section et décalage", () => {
  it("segmentAt : borne haute exclue", () => {
    expect(segmentAt(SEGMENTS, "0x1000")?.name).toBe(".rodata");
    expect(segmentAt(SEGMENTS, "0x1fff")?.name).toBe(".rodata");
    expect(segmentAt(SEGMENTS, "0x2000")).toBeNull();
    expect(segmentAt(SEGMENTS, "0x00003010")?.name).toBe(".bss");
  });
  it("fileOffsetAt : décalage du segment + écart ; null pour .bss", () => {
    expect(fileOffsetAt(SEGMENTS[0]!, "0x1004")).toBe(0x804);
    expect(fileOffsetAt(SEGMENTS[1]!, "0x3010")).toBeNull();
    expect(fileOffsetAt(null, "0x1004")).toBeNull();
  });
  it("normalise les adresses et extrait l'adresse d'une fonction", () => {
    expect(normalizeAddress("0x00401000")).toBe("0x401000");
    expect(functionAddress("/function/0x4047BC:Code_x86_64")).toBe("0x4047bc");
    expect(functionAddress("nope")).toBeNull();
  });
});

describe("createRefDetailsLoader", () => {
  const xrefs = vi.fn(() =>
    Promise.resolve({ epoch: 0, address: "0x1004", refs: [{ kind: "data" as const, function: "/function/0x10:Code_x86_64", address: "0x12", text: "lea" }] }),
  );

  it("assemble genre, section, type, décalage et xrefs", async () => {
    const load = createRefDetailsLoader({
      names: () => Promise.resolve({ epoch: 0, names: [name({ address: "0x00001004", name: "g_limit", kind: "global" })] }),
      segments: () => Promise.resolve({ epoch: 0, segments: SEGMENTS }),
      xrefs,
      currentValue: () => Promise.resolve({ target: "/global/0x1004", type: "int32_t" } as never),
    });
    const details = await load({ kind: "data", address: "0x1004", text: "g_limit" });
    expect(details).toEqual({
      kind: "global",
      name: "g_limit",
      section: ".rodata",
      type: "int32_t",
      value: null,
      fileOffset: 0x804,
      xrefs: [{ function: "/function/0x10:Code_x86_64", address: "0x12", kind: "data", text: "lea" }],
    });
  });

  it("une source qui échoue masque son champ sans casser le reste", async () => {
    const load = createRefDetailsLoader({
      names: () => Promise.reject(new Error("202")),
      segments: () => Promise.reject(new Error("500")),
      xrefs: () => Promise.reject(new Error("500")),
      currentValue: () => Promise.reject(new Error("422")),
    });
    const details = await load({ kind: "data", address: "0x1004", text: "__bss_start" });
    expect(details).toEqual({ kind: "data", name: null, section: null, type: null, value: null, fileOffset: null, xrefs: null });
  });

  it("sans `currentValue` (Rizin), aucune requête de type n'est faite", async () => {
    const currentValue = vi.fn();
    const load = createRefDetailsLoader({ xrefs });
    const details = await load({ kind: "data", address: "0x1004", text: "g" });
    expect(details.type).toBeNull();
    expect(currentValue).not.toHaveBeenCalled();
  });

  it("names et segments ne sont lus qu'une fois ; une lecture échouée est retentée", async () => {
    const names = vi.fn().mockRejectedValueOnce(new Error("202")).mockResolvedValue({ epoch: 0, names: [] });
    const segments = vi.fn(() => Promise.resolve({ epoch: 0, segments: SEGMENTS }));
    const load = createRefDetailsLoader({ names, segments, xrefs });
    await load({ kind: "data", address: "0x1004", text: "a" });
    await load({ kind: "data", address: "0x1004", text: "a" });
    await load({ kind: "data", address: "0x1004", text: "a" });
    expect(names).toHaveBeenCalledTimes(2); // un échec, puis un succès mis en cache
    expect(segments).toHaveBeenCalledTimes(1);
  });

  it("Ghidra : une donnée dont il donne le type est une globale, même sans entrée `global` dans l'index", async () => {
    const load = createRefDetailsLoader({
      names: () => Promise.resolve({ epoch: 0, names: [] }),
      xrefs,
      currentValue: () => Promise.resolve({ target: "/global/0x4272c0", type: "undefined8" } as never),
    });
    const details = await load({ kind: "data", address: "0x4272c0", text: "stderr" });
    expect(details.kind).toBe("global");
    expect(details.type).toBe("undefined8");
  });

  it("un import ne reçoit pas de type, une string n'a pas de nom de symbole", async () => {
    const currentValue = vi.fn(() => Promise.resolve({ target: "", type: "x" } as never));
    const load = createRefDetailsLoader({ xrefs, currentValue });
    expect((await load({ kind: "data", address: "0x1", text: "reloc.puts" })).type).toBeNull();
    expect(currentValue).not.toHaveBeenCalled();
    expect((await load({ kind: "string", address: "0x1", text: "hi" })).name).toBeNull();
  });
});
