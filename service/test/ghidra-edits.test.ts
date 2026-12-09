/**
 * Éditions Ghidra — logique pure (sous-bloc 3.4). Aucun conteneur, aucune
 * horloge, aucun fichier : on teste la conversion service↔Ghidra (l'erreur qui
 * a fait échouer la première sonde de 3.2), l'inversion undo/redo et la
 * cohérence du journal.
 */
import { describe, expect, test } from "bun:test";
import {
	historyMatches,
	invertEdit,
	journalEntry,
	popRedo,
	popUndo,
	pushEdit,
	replayEdit,
	toGhidraTarget,
} from "../src/engines/ghidra-edits";
import type { AddressMap } from "../src/engines/address-map";
import type { Edit, EditHistory } from "../src/edits";

/** Même AddressMap que les autres tests : base canonique 0x400000, PIE. */
const map: AddressMap = {
	delta: 0x300000,
	base: 0x400000,
	format: "elf",
	toCanonical: (address) => address + 0x300000,
	toEngine: (address) => address - 0x300000,
	toFileOffset: () => null,
	toCanonicalFromOffset: () => null,
};

describe("conversion des cibles vers l'espace Ghidra", () => {
	test("adresse service → adresse Ghidra (ELF, imageBase 0x100000)", () => {
		const converted = toGhidraTarget("/function/0x406920:Code_x86_64", 0x100000, map)!;
		expect(converted.target).toBe("/function/0x106920:Code_x86_64");
		expect(converted.serviceAddress).toBe("0x406920");
	});

	test("les suffixes /param et /local sont conservés", () => {
		expect(toGhidraTarget("/function/0x404d10/param/1", 0x100000, map)!.target).toBe("/function/0x104d10/param/1");
		expect(toGhidraTarget("/function/0x404d10/local/local_10", 0x100000, map)!.target).toBe(
			"/function/0x104d10/local/local_10",
		);
	});

	test("PE : imageBase 0x140000000 et base 0x140000000 → conversion identité", () => {
		const peMap: AddressMap = { ...map, base: 0x140000000, delta: 0 };
		expect(toGhidraTarget("/function/0x140509000", 0x140000000, peMap)!.target).toBe("/function/0x140509000");
	});

	test("cible sans adresse → null (jamais d'invention)", () => {
		expect(toGhidraTarget("/dynamic-function/getenv", 0x100000, map)).toBeNull();
	});
});

describe("journal et inversion", () => {
	const edit: Edit = journalEntry({
		action: "retype",
		target: "/function/0x404d10/param/0",
		label: "__how",
		before: "int",
		after: "char **",
		at: "2026-11-29T10:00:00.000Z",
	});

	test("une entrée porte id, before et after", () => {
		expect(edit.id).toBe("retype:/function/0x404d10/param/0:2026-11-29T10:00:00.000Z");
		expect(edit.before).toBe("int");
		expect(edit.after).toBe("char **");
	});

	test("undo rejoue la valeur before, redo la valeur after", () => {
		expect(invertEdit(edit)).toEqual({ action: "retype", target: edit.target, value: "int" });
		expect(replayEdit(edit)).toEqual({ action: "retype", target: edit.target, value: "char **" });
	});

	test("une entrée sans before n'est pas inversible", () => {
		expect(invertEdit({ ...edit, before: null })).toBeNull();
		expect(replayEdit({ ...edit, after: null })).toBeNull();
	});

	test("historyMatches compare à after, en ignorant les espaces", () => {
		expect(historyMatches(edit, "char **")).toBe(true);
		expect(historyMatches(edit, "char* *")).toBe(true);
		expect(historyMatches(edit, "int")).toBe(false);
		expect(historyMatches(edit, null)).toBe(false);
	});

	test("pushEdit vide la branche redo", () => {
		const start: EditHistory = { undo: [], redo: [edit] };
		const next = pushEdit(start, edit);
		expect(next.undo.length).toBe(1);
		expect(next.redo.length).toBe(0);
	});

	test("popUndo déplace l'entrée vers redo ; popRedo l'inverse", () => {
		const history: EditHistory = { undo: [edit], redo: [] };
		const undone = popUndo(history)!;
		expect(undone.edit).toBe(edit);
		expect(undone.history.undo.length).toBe(0);
		expect(undone.history.redo.length).toBe(1);
		const redone = popRedo(undone.history)!;
		expect(redone.history.undo.length).toBe(1);
		expect(redone.history.redo.length).toBe(0);
		expect(popUndo({ undo: [], redo: [] })).toBeNull();
		expect(popRedo({ undo: [], redo: [] })).toBeNull();
	});
});

// ---------------------------------------------------------------------------
// `uv-ghidra-signature` : une signature complète est une valeur comme une autre
// — l'undo réapplique `before`, le redo `after`, sur la même cible.
// ---------------------------------------------------------------------------
describe("journal d'une signature complète", () => {
	const entry = journalEntry({
		action: "signature",
		target: "/function/0x406e80:Code_x86_64",
		label: "/function/0x406e80:Code_x86_64",
		before: "void FUN_00106e80(void)",
		after: "int parse_opts(char *arg, size_t len)",
		at: "2026-01-01T00:00:00.000Z",
	});

	test("l'annulation réapplique la signature d'origine", () => {
		expect(invertEdit(entry)).toEqual({
			action: "signature",
			target: "/function/0x406e80:Code_x86_64",
			value: "void FUN_00106e80(void)",
		});
	});

	test("le rétablissement réapplique la signature appliquée", () => {
		expect(replayEdit(entry)).toEqual({
			action: "signature",
			target: "/function/0x406e80:Code_x86_64",
			value: "int parse_opts(char *arg, size_t len)",
		});
	});

	test("l'état courant est comparé aux espaces près (`char*` = `char *`)", () => {
		expect(historyMatches(entry, "int parse_opts(char* arg, size_t len)")).toBe(true);
		expect(historyMatches(entry, "void FUN_00106e80(void)")).toBe(false);
	});
});
