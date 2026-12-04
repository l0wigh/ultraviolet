/**
 * Garde de la barre de commandes : l'émulation ne doit pas passer par rizin.
 *
 * `ae*` (analyse ESIL), `aes*` (émulation ESIL) et `de*` (débogage) sont hors de
 * la liste blanche : Rizin ne doit jamais servir de contournement à l'émulateur
 * du bloc E — et `de*` lancerait un vrai processus, pas une émulation.
 */
import { describe, expect, test } from "bun:test";
import { guardRizin } from "../src/command/rizin-guard";

const refused = (line: string): boolean => {
	const result = guardRizin(line);
	return !result.ok && result.code === "forbidden-command";
};

describe("ESIL et débogage rizin refusés", () => {
	for (const line of [
		"aeim",
		"aeip",
		"ae 200",
		"aei",
		"aes",
		"aes 200",
		"aesu 0x1001846",
		"aesu 0x1001846 @ 0x10017c0",
		"aets",
		"de",
		"dc",
		"db 0x1001846",
		"dr rip=0x1001780",
		"ds",
		"dso",
	]) {
		test(`"${line}" est refusé`, () => {
			expect(refused(line)).toBe(true);
		});
	}

	test("les commandes d'analyse autorisées restent autorisées", () => {
		expect(guardRizin("af @ 0x10017c0").ok).toBe(true);
		expect(guardRizin("afn main @ 0x10017c0").ok).toBe(true);
		expect(guardRizin("afl").ok).toBe(true);
		expect(guardRizin("pdf @ 0x10017c0").ok).toBe(true);
	});

	test("une commande autorisée suivie d'une commande ESIL est refusée en bloc", () => {
		expect(refused("af @ 0x10017c0; aesu 0x1001846")).toBe(true);
	});
});
