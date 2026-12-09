/**
 * Noms des adresses émulées (E2.4) — un adaptateur par moteur.
 *
 * Chaque test part de la **forme réelle** de l'index du moteur : `functions.json`
 * pour rev.ng, `aflj` parsé pour rizin, `model.json` pour ghidra (dont les
 * adresses sont rebasées comme partout ailleurs).
 */
import { describe, expect, test } from "bun:test";
import {
	pcSymbolFor,
	pointerSymbol,
	symbolAt,
	symbolsFromGhidra,
	symbolsFromRevng,
	symbolsFromRizin,
} from "../src/emu/names";

describe("rev.ng : functions.json", () => {
	const symbols = symbolsFromRevng([
		{ address: "0x10017c0", name: "main", size: 0x1d2 },
		{ address: "0x1001780", name: "_start" },
		{ address: "0x1001a50", name: "strlen" },
	]);

	test("pcSymbol donne nom + décalage", () => {
		expect(pcSymbolFor(symbols, 0x1001806)).toBe("main+0x46");
	});

	test("pcSymbol sur le point d'entrée ne met pas de décalage", () => {
		expect(pcSymbolFor(symbols, 0x10017c0)).toBe("main");
	});

	test("une adresse hors fonction n'a pas de nom", () => {
		expect(pcSymbolFor(symbols, 0x1000636)).toBeNull();
	});

	test("`size` borne la fonction ; sans taille, la suivante la borne", () => {
		// `_start` n'a pas de taille : bornée par `main`.
		expect(symbolAt(symbols, 0x10017b0)?.name).toBe("_start");
		// `main` a une taille : 0x10017c0 + 0x1d2 = 0x1001992.
		expect(symbolAt(symbols, 0x1001992)?.name).toBeUndefined();
	});
});

describe("rizin : aflj parsé", () => {
	const symbols = symbolsFromRizin([
		{ address: 0x1001780, name: "entry0", size: 0x40 },
		{ address: 0x10017c0, name: "main", size: 0x1d2 },
	]);

	test("pcSymbol sur rizin", () => {
		expect(pcSymbolFor(symbols, 0x1001922)).toBe("main+0x162");
	});

	test("symbol de pointeur", () => {
		expect(pointerSymbol(symbols, 0x10017c0)).toBe("main");
		expect(pointerSymbol(symbols, 0x7ffff7ddb480)).toBeNull();
	});
});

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
});
