import { describe, expect, test } from "bun:test";
import { parseCommand } from "../src/command/parse";

describe("parseCommand", () => {
	test("alias p avec nom", () => {
		expect(parseCommand("p 10017C0 main")).toEqual({
			ok: true,
			command: { kind: "create-function", target: "0x10017c0", name: "main" },
		});
	});
	test("commentaire collé au point-virgule", () => {
		expect(parseCommand(";0x1001780 entry point here")).toEqual({
			ok: true,
			command: { kind: "comment", target: "0x1001780", value: "entry point here" },
		});
	});
	test("type avec espaces", () => {
		expect(parseCommand("d 0x1000620 unsigned char[12]")).toEqual({
			ok: true,
			command: { kind: "define-data", target: "0x1000620", type: "unsigned char[12]" },
		});
	});
	test("signature : prototype entier", () => {
		expect(parseCommand("sig main int main(int argc, char **argv)")).toEqual({
			ok: true,
			command: { kind: "signature", target: "main", value: "int main(int argc, char **argv)" },
		});
	});
	test("nom non hexadécimal conservé", () => {
		expect(parseCommand("g deadbeef_fn")).toEqual({
			ok: true,
			command: { kind: "goto", target: "deadbeef_fn" },
		});
	});
	test("usage si argument manquant", () => {
		expect(parseCommand("n main")).toEqual({ ok: false, message: "Usage: n <address|name> <new name>" });
	});
	test("commande inconnue", () => {
		expect(parseCommand("frobnicate")).toEqual({
			ok: false,
			message: 'Unknown command "frobnicate". Type `help`.',
		});
	});
	// --- cas ajoutés par le service (undo/redo/help/xrefs, ligne vide)
	test("undo, redo, help et xrefs", () => {
		expect(parseCommand("undo")).toEqual({ ok: true, command: { kind: "undo" } });
		expect(parseCommand("redo")).toEqual({ ok: true, command: { kind: "redo" } });
		expect(parseCommand("help")).toEqual({ ok: true, command: { kind: "help", topic: null } });
		expect(parseCommand("? p")).toEqual({ ok: true, command: { kind: "help", topic: "p" } });
		// `xrefs` a perdu son alias `x` (C1 : `x` est l'hexdump).
		expect(parseCommand("xrefs main")).toEqual({ ok: true, command: { kind: "xrefs", target: "main" } });
	});

	test("x est un hexdump, avec ou sans longueur", () => {
		expect(parseCommand("x 0x1000620")).toEqual({
			ok: true,
			command: { kind: "hexdump", target: "0x1000620", length: null },
		});
		expect(parseCommand("x 0x1000620 32")).toEqual({
			ok: true,
			command: { kind: "hexdump", target: "0x1000620", length: 32 },
		});
	});

	test("reload ne prend aucun argument", () => {
		expect(parseCommand("reload")).toEqual({ ok: true, command: { kind: "reload" } });
	});

	test("ligne vide", () => {
		expect(parseCommand("   ")).toEqual({ ok: false, message: "Empty command. Type `help`." });
	});

	test("hexadécimal sans chiffre = nom ; avec un chiffre = adresse", () => {
		// Le plan annonçait que `cafe` serait pris pour une adresse : la regex
		// exige un chiffre, donc `cafe` reste un **nom** — comportement retenu et
		// documenté, plus sûr (un nom purement hexadécimal reste résoluble).
		expect(parseCommand("g cafe")).toEqual({ ok: true, command: { kind: "goto", target: "cafe" } });
		expect(parseCommand("g cafe1")).toEqual({ ok: true, command: { kind: "goto", target: "0xcafe1" } });
		expect(parseCommand("g cafe_latte")).toEqual({ ok: true, command: { kind: "goto", target: "cafe_latte" } });
	});
});
