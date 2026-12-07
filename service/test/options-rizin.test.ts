/**
 * T6 — options du décompilateur : allowlist, bornes, commande `e`, et commandes
 * à réappliquer après un redémarrage depuis les réglages persistés du projet.
 */
import { describe, expect, test } from "bun:test";
import { optionCommands, validateRzOption } from "../src/engines/rizin-options";

describe("allowlist des options", () => {
	test("clé inconnue refusée", () => {
		const denied = validateRzOption("ghidra.foo", true);
		expect(denied.ok).toBe(false);
		if (!denied.ok) expect(denied.code).toBe("invalid-option");
	});

	test("booléens : valeur non booléenne refusée, commande générée", () => {
		const bad = validateRzOption("ghidra.cmt.cpp", "false");
		expect(bad.ok).toBe(false);
		if (!bad.ok) expect(bad.code).toBe("invalid-value");
		const ok = validateRzOption("ghidra.cmt.cpp", false);
		expect(ok.ok).toBe(true);
		if (ok.ok) expect(ok.command).toBe("e ghidra.cmt.cpp=false");
	});

	test("entiers : bornes respectées, commande générée", () => {
		const high = validateRzOption("ghidra.indent", 999);
		expect(high.ok).toBe(false);
		if (!high.ok) expect(high.code).toBe("invalid-value");
		const low = validateRzOption("ghidra.indent", 0);
		expect(low.ok).toBe(false);
		const ok = validateRzOption("ghidra.indent", 2);
		expect(ok.ok && ok.command).toBe("e ghidra.indent=2");
	});

	test("réapplication au redémarrage : seules les clés valides stockées", () => {
		const stored = {
			"ghidra.cmt.cpp": false,
			"ghidra.rawptr": false,
			"ghidra.indent": 2,
			"ghidra.foo": true,
			"ghidra.indent.bad": 3,
		};
		expect(optionCommands(stored)).toEqual([
			"e ghidra.cmt.cpp=false",
			"e ghidra.rawptr=false",
			"e ghidra.indent=2",
		]);
	});
});
