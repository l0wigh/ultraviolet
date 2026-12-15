/**
 * Autocomplétion (C1) — partie pure : découpage de la ligne et table `uv`.
 * Aucune I/O.
 */
import { describe, expect, test } from "bun:test";
import { MAX_ITEMS, completeUv, currentUv, splitLine } from "../src/command/complete";

describe("découpage de la ligne", () => {
	test("premier mot, puis arguments", () => {
		expect(splitLine("nop")).toEqual({ segment: "nop", word: "nop", inArguments: false });
		expect(splitLine("nop 0x10")).toEqual({ segment: "nop 0x10", word: "nop", inArguments: true });
	});

	test("la commande en cours est le dernier segment", () => {
		expect(splitLine("nop main;patch")).toEqual({ segment: "patch", word: "patch", inArguments: false });
		expect(splitLine("nop main;patch 0x10 90")).toEqual({ segment: "patch 0x10 90", word: "patch", inArguments: true });
	});
});

describe("complétion dans le segment en cours", () => {
	test("le segment `;` donne la même complétion que la ligne seule", () => {
		const { segment, word } = splitLine("nop 0x1001922;inv");
		expect(segment).toBe("inv");
		expect(completeUv(word).map((item) => item.usage)).toContain("invert <address|name>");
		expect(currentUv(splitLine("nop 0x1001922;invert 0x1001846").segment)?.usage).toBe("invert <address|name>");
	});
});

describe("table uv", () => {
	test("p propose func (alias) et sa description", () => {
		const items = completeUv("p");
		expect(items[0]!.insert).toBe("p ");
		expect(items[0]!.usage).toBe("p <address> [name]");
	});

	test("x propose l'hexdump avant les xrefs", () => {
		const items = completeUv("x");
		expect(items.map((item) => item.usage)).toEqual(["x <address> [length]", "xrefs <address|name>"]);
	});

	test("reload existe", () => {
		expect(completeUv("rel").map((item) => item.insert)).toContain("reload ");
	});

	test("au plus MAX_ITEMS entrées", () => {
		expect(completeUv("").length).toBeLessThanOrEqual(MAX_ITEMS);
	});

	test("les 7 commandes de patching sont proposées avec usage, description et exemple", () => {
		for (const [word, usage] of [
			["inv", "invert <address|name>"],
			["unp", "unpatch <address|name|all>"],
			["pat", "patch <address|name> <hex bytes>"],
			["patches", "patches"],
			["asm", "asm <address|name> <instruction>"],
			["nop", "nop <address|name> [count]"],
			["exp", "export [dif]"],
		] as const) {
			const found = completeUv(word).find((item) => item.usage === usage);
			expect(found).toBeDefined();
			expect(found!.description.length).toBeGreaterThan(0);
		}
		expect(currentUv("invert 0x1001846")).toEqual({
			usage: "invert <address|name>",
			description: "Invert a conditional jump at an address",
			example: "invert 0x1001846",
		});
	});

	test("current décrit la commande déjà tapée", () => {
		expect(currentUv("p 0x10017c0 main")).toEqual({
			usage: "p <address> [name]",
			description: "Create a function at an address",
			example: "p 0x10017c0 main",
		});
		expect(currentUv("frobnicate x")).toBeNull();
	});
});
