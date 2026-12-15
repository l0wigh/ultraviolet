/**
 * Noms des adresses émulées (E2.4).
 *
 * Chaque test part de la **forme réelle** de l'index du moteur : `model.json` pour ghidra
 * (dont les adresses sont rebasées comme partout ailleurs).
 */
import { describe, expect, test } from "bun:test";
import {
	pcSymbolFor,
	pointerSymbol,
	symbolAt,
	symbolsFromGhidra,
} from "../src/emu/names";

describe("ghidra : model.json rebasé", () => {
	// Ghidra écrit `entry` en hexadécimal sans préfixe, dans son espace
	// (imageBase 0x100000) ; `toCanonical` rebase vers l'espace du service (+0x300000),
	// comme sur /bin/ls.
	const map = { toCanonical: (address: number) => address + 0x300000 };
	const symbols = symbolsFromGhidra(
		[
			{ entry: "00104d10", name: "main", size: 0x400 },
			{ entry: "00104260", name: "helper", size: 0x100 },
		],
		map.toCanonical,
	);

	test("les adresses sont celles du service", () => {
		expect(symbols.map((entry) => entry.start)).toEqual([0x404260, 0x404d10]);
	});

	test("pcSymbol sur ghidra", () => {
		expect(pcSymbolFor(symbols, 0x404d56)).toBe("main+0x46");
	});

	test("le point d'entrée de la seconde fonction", () => {
		expect(pcSymbolFor(symbols, 0x404260)).toBe("helper");
	});

	test("symbol de pointeur", () => {
		expect(pointerSymbol(symbols, 0x404d10)).toBe("main");
		expect(pointerSymbol(symbols, 0x7ffff7ddb480)).toBeNull();
	});
});
