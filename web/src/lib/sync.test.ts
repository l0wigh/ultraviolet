/**
 * Correspondance C ↔ instructions sur les fixtures **réelles** de `ls`
 * (`0x404d10`, capture en lecture seule du conteneur d'intégration).
 *
 * Le test mesure la couverture réelle : combien d'instructions ont au moins une
 * ligne C, et combien de lignes C portent au moins une instruction.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { buildSyncMap, instructionAddress } from "../lib/sync";
import { sanitizePtml } from "../lib/sanitize";

const C = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.c.html"), "utf8");
const ASM = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.disassemble.html"), "utf8");

const cHtml = sanitizePtml(C).html;
const asmHtml = sanitizePtml(ASM).html;
const map = buildSyncMap(cHtml, asmHtml);

describe("correspondance C ↔ instructions", () => {
  it("mesure la couverture réelle sur ls 0x404d10", () => {
    // eslint-disable-next-line no-console
    console.log(
      `[sync] instructions avec ligne C : ${map.stats.instructionsWithLines}/${map.stats.instructionsTotal} · ` +
        `lignes C avec instruction : ${map.stats.linesWithInstructions}/${map.cLines} · ` +
        `adresses reliées : ${map.linesByAddress.size}`,
    );

    expect(map.stats.instructionsTotal).toBeGreaterThan(1000);
    expect(map.stats.instructionsWithLines).toBeGreaterThan(0);
    expect(map.stats.linesWithInstructions).toBeGreaterThan(0);
    // une ligne C ne peut pas être reliée à plus d'instructions que le total
    for (const addresses of map.addressesByLine.values()) {
      expect(addresses.length).toBeLessThanOrEqual(map.stats.instructionsTotal);
    }
  });

  it("relie une instruction à la ligne C qui la contient, et réciproquement", () => {
    const [address] = [...map.linesByAddress.keys()];
    expect(address).toBeTruthy();
    const [line] = map.linesByAddress.get(address) ?? [];
    expect(line).toBeGreaterThan(0);
    expect(map.addressesByLine.get(line)).toContain(address);
  });

  it("lit l'adresse d'une location d'instruction", () => {
    expect(instructionAddress("/instruction/0x404d10:Code_x86_64/0x404d10:Code_x86_64/0x404d1e:Code_x86_64")).toBe(
      "0x404d1e",
    );
    expect(instructionAddress("/function/0x404d10:Code_x86_64")).toBeNull();
  });
});
