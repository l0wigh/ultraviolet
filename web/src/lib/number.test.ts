/**
 * Littéraux numériques : conversions, suffixes C et clés d'affichage.
 *
 * Les cas viennent du C réel de `ls` (`33UL`, `0x8000000000000000UL`) et des
 * immédiats du désassemblage.
 */
import { describe, expect, it } from "vitest";
import {
  availableFormats,
  cNumberKey,
  describeSuffix,
  formatFor,
  literalTooltip,
  otherBases,
  parseLiteral,
  printableChar,
  renderLiteral,
  signedValue,
  storeNumberFormat,
} from "./number";

describe("lecture d'un littéral", () => {
  it("reconnaît décimal, hexadécimal et binaire, avec suffixe", () => {
    expect(parseLiteral("33UL")).toMatchObject({ value: 33n, suffix: "UL", bits: 64, unsigned: true });
    expect(parseLiteral("0x21")).toMatchObject({ value: 33n, suffix: "", bits: 32 });
    expect(parseLiteral("0b100001")).toMatchObject({ value: 33n });
    expect(parseLiteral("0x8000000000000000UL")?.value).toBe(0x8000000000000000n);
    expect(parseLiteral("42")).toMatchObject({ value: 42n, suffix: "" });
  });

  it("refuse ce qui n'est pas un entier", () => {
    expect(parseLiteral("iVar7")).toBeNull();
    expect(parseLiteral("1.5")).toBeNull();
    expect(parseLiteral("0x")).toBeNull();
    expect(parseLiteral("33ZZ")).toBeNull();
    expect(parseLiteral("")).toBeNull();
  });
});

describe("conversions", () => {
  const ul = parseLiteral("33UL")!;

  it("garde le suffixe C dans chaque base", () => {
    expect(renderLiteral(ul, "hex")).toBe("0x21UL");
    expect(renderLiteral(ul, "dec")).toBe("33UL");
    expect(renderLiteral(ul, "binary")).toBe("0b100001UL");
    // un caractère est un littéral C à part entière : pas de suffixe numérique
    expect(renderLiteral(ul, "char")).toBe("'!'");
  });

  it("rend le défaut tel quel", () => {
    expect(renderLiteral(ul, null)).toBe("33UL");
  });

  it("interprète le complément à deux sur la taille du littéral", () => {
    const wide = parseLiteral("0xffffffffffffffffUL")!;
    const narrow = parseLiteral("0xffffffff")!;
    expect(signedValue(wide)).toBe(-1n);
    expect(signedValue(narrow)).toBe(-1n);
    expect(renderLiteral(wide, "signed")).toBe("-1UL");
    // non signé : pas de vue signée proposée
    expect(availableFormats(wide)).not.toContain("signed");
    const plain = parseLiteral("0xffffffff")!;
    expect(availableFormats(plain)).toContain("signed");
  });

  it("n'offre Character que pour un imprimable", () => {
    expect(printableChar(33n)).toBe("!");
    expect(printableChar(7n)).toBeNull();
    expect(printableChar(39n)).toBeNull(); // guillemet simple : échappement refusé
    expect(availableFormats(parseLiteral("7")!)).not.toContain("char");
    expect(availableFormats(parseLiteral("33")!)).toContain("char");
    // un non imprimable garde le texte d'origine
    expect(renderLiteral(parseLiteral("7")!, "char")).toBe("7");
  });
});

describe("suffixes et infobulle", () => {
  it("explique le suffixe", () => {
    expect(describeSuffix("UL")).toBe("unsigned long (64-bit)");
    expect(describeSuffix("ULL")).toBe("unsigned long long (64-bit)");
    expect(describeSuffix("L")).toBe("long (64-bit)");
    expect(describeSuffix("U")).toBe("unsigned int (32-bit)");
    expect(describeSuffix("")).toBeNull();
  });

  it("affiche « 33UL = 33, unsigned long (64-bit) »", () => {
    expect(literalTooltip(parseLiteral("33UL")!)).toBe("33UL = 33, unsigned long (64-bit)");
    expect(literalTooltip(parseLiteral("33")!)).toBeNull();
  });

  it("liste les autres bases pour la ligne d'information", () => {
    expect(otherBases(parseLiteral("33UL")!)).toBe("0x21 · 33 · 0b100001 · '!'");
    const negative = otherBases(parseLiteral("0xffffffff")!);
    expect(negative).toContain("-1 signed");
  });
});

describe("clés d'affichage", () => {
  it("utilise l'adresse d'instruction quand elle existe", () => {
    expect(
      cNumberKey({ functionId: "-0x404d10:Code_x86_64", value: "33UL", instruction: "0x404d1e" }),
    ).toBe("c:-0x404d10:Code_x86_64:0x404d1e:33UL");
  });

  it("retombe sur le n-ième littéral identique", () => {
    expect(cNumberKey({ functionId: "f", value: "33", occurrence: 2 })).toBe("c:f:33:2");
  });
});

describe("persistance dans /api/uv/display", () => {
  it("écrit hex|dec|char dans le champ format, binary|signed dans la clé", () => {
    expect(storeNumberFormat("c:f:0x1:33", "hex")).toEqual({ key: "c:f:0x1:33", format: "hex" });
    expect(storeNumberFormat("c:f:0x1:33", "big" as never)).toEqual({ key: "c:f:0x1:33", format: null });
    expect(storeNumberFormat("c:f:0x1:33", null)).toEqual({ key: "c:f:0x1:33", format: null });
    expect(storeNumberFormat("c:f:0x1:33", "binary")).toEqual({ key: "c:f:0x1:33~binary", format: "dec" });
    expect(storeNumberFormat("c:f:0x1:33", "signed")).toEqual({ key: "c:f:0x1:33~signed", format: "dec" });
  });

  it("relit un format stocké, y compris les formes marquées", () => {
    expect(formatFor({ "c:f:0x1:33": "hex" }, "c:f:0x1:33")).toBe("hex");
    expect(formatFor({ "c:f:0x1:33~binary": "dec" }, "c:f:0x1:33")).toBe("binary");
    expect(formatFor({ "c:f:0x1:33~signed": "dec" }, "c:f:0x1:33")).toBe("signed");
    expect(formatFor({}, "c:f:0x1:33")).toBeNull();
    expect(formatFor(null, "c:f:0x1:33")).toBeNull();
  });
});
