/**
 * Vérification sur le PTML RÉEL du binaire `ls` (importé par
 * web/scripts/import-samples.mjs). Ce ne sont pas des charges inventées : ce sont
 * les octets que l'ancien moteur a produits pour `/function/0x404870:Code_x86_64`.
 */
import { describe, expect, it } from "vitest";
import { sanitizePtml, tokenInventory } from "./sanitize";
import rawC from "../test/fixtures/ptml/c-0x404870.html?raw";
import rawAsm from "../test/fixtures/ptml/asm-0x404870.html?raw";

describe("real PTML (emit-c, ls binary)", () => {
  it("keeps the code, its tokens and its path references", () => {
    const report = sanitizePtml(rawC);
    expect(report.html).toContain("spike_renamed_strlen");
    expect(report.html).toContain('data-scope="c.function"');
    expect(report.html).toContain('data-token="c.type"');
    // les cibles l'ancien moteur sont des chemins : elles doivent survivre
    expect(report.html).toContain('data-action-context-location="/function/0x404870:Code_x86_64"');
    expect(report.locations).toBeGreaterThan(0);
    expect(report.dropped).toBe(0);
    expect(report.actionNames.length).toBeGreaterThan(0);
    // rien d'exécutable
    expect(report.html).not.toContain("<script");
    expect(report.html).not.toMatch(/\son[a-z]+=/i);
  });

  it("inventories the tokens actually present", () => {
    const tokens = tokenInventory(rawC);
    expect(tokens["c.punctuation"]).toBeGreaterThan(0);
    expect(tokens["c.type"]).toBeGreaterThan(0);
    expect(Object.keys(tokens).every((name) => name.startsWith("c.") || name === "indentation")).toBe(true);
  });
});

describe("real PTML (disassemble)", () => {
  it("keeps assembly tokens and addresses", () => {
    const report = sanitizePtml(rawAsm);
    const tokens = tokenInventory(rawAsm);
    expect(tokens["asm.mnemonic"]).toBeGreaterThan(0);
    expect(tokens["asm.instruction-address"]).toBeGreaterThan(0);
    expect(report.html).not.toMatch(/\son[a-z]+=/i);
  });
});
