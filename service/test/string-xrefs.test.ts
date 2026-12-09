/**
 * Utilisations de chaînes par adresse (docs/READ-NOTES.md §4) : lecture des
 * cibles du désassemblage, couverture des chaînes, tables de pointeurs et
 * fusion des sources. Tout est vérifié sur des PTML et des relocations
 * **fabriqués**, avec des adresses connues.
 */
import { describe, expect, test } from "bun:test";
import {
	extractAddressTargets,
	findStringsCovering,
	lineByInstruction,
	parseRelativeRelocations,
	recordStringUse,
	type StringEntry,
	type XrefEntry,
} from "../src/read-index";
import { rebaseDelta } from "../src/binary";

/** Marque un operande RIP-relatif au format du modèle. */
const operand = (target: string): string =>
	`<span data-token="asm.memory-operand">[</span><span data-token="asm.register">rip</span> <span data-token="asm.memory-operand">+</span> <span data-token="asm.helper">offset_to(</span><span data-token="asm.immediate-value">${target}</span><span data-token="asm.helper">)</span><span data-token="asm.memory-operand">]</span>`;

/** Une instruction PTML complète, avec son opérande éventuel. */
const instruction = (fn: string, address: string, operands = ""): string =>
	`<span data-action-context-location="/instruction/${fn}/${address}:Code_x86_64/${address}:Code_x86_64">` +
	`<span data-token="asm.mnemonic">lea</span> ${operands || "<span data-token=\"asm.register\">rax</span>"}</span>`;

const entry = (address: string, value: string, encoding: "ascii" | "utf-16le" = "ascii"): StringEntry => ({
	address,
	fileOffset: Number.parseInt(address, 16) - 0x400000,
	encoding,
	value,
	length: value.length,
});

describe("cibles d'adresse du désassemblage", () => {
	test("offset_to vers le début d'une chaîne", () => {
		const html = instruction("0x404d10:Code_x86_64", "0x404d10", operand("0x419c8b"));
		const targets = extractAddressTargets(html, "0x404d10:Code_x86_64");
		expect([...targets.keys()]).toEqual([0x419c8b]);
		expect(targets.get(0x419c8b)).toEqual(["0x404d10"]);
	});

	test("offset_to vers le milieu d'une chaîne : la chaîne de base est couverte", () => {
		const strings = [entry("0x4199a2", "GNU coreutils")];
		const html = instruction("0x404d10:Code_x86_64", "0x404d10", operand("0x4199a6"));
		const targets = extractAddressTargets(html, "0x404d10:Code_x86_64");
		const address = [...targets.keys()][0]!;
		expect(address).toBe(0x4199a6);
		expect(findStringsCovering(strings, address)).toEqual(["0x4199a2"]);
		// Le début de la chaîne est couvert aussi, la fin ne l'est plus.
		expect(findStringsCovering(strings, 0x4199a2)).toEqual(["0x4199a2"]);
		expect(findStringsCovering(strings, 0x4199a2 + 13)).toEqual([]);
	});

	test("deux chaînes identiques à deux adresses, rattachées chacune à sa fonction", () => {
		const strings = [entry("0x419a00", "DUP"), entry("0x419b00", "DUP")];
		const first = instruction("0x10:Code_x86_64", "0x10", operand("0x419a00"));
		const second = instruction("0x20:Code_x86_64", "0x20", operand("0x419b00"));
		const html = first + second;
		const all = extractAddressTargets(html);
		expect([...all.keys()].sort((left, right) => left - right)).toEqual([0x419a00, 0x419b00]);
		// Filtrage par fonction : chaque opérande n'appartient qu'à une fonction.
		expect([...extractAddressTargets(html, "0x10:Code_x86_64").keys()]).toEqual([0x419a00]);
		expect([...extractAddressTargets(html, "0x20:Code_x86_64").keys()]).toEqual([0x419b00]);
		// Par adresse, chacune retrouve exactement son entrée (pas de confusion).
		expect(findStringsCovering(strings, 0x419a00)).toEqual(["0x419a00"]);
		expect(findStringsCovering(strings, 0x419b00)).toEqual(["0x419b00"]);
	});

	test("chaîne inutilisée : aucune cible ne la couvre", () => {
		const strings = [entry("0x419a00", "USED"), entry("0x419c00", "NEVER")];
		const html = instruction("0x10:Code_x86_64", "0x10", operand("0x419a00"));
		const targets = extractAddressTargets(html, "0x10:Code_x86_64");
		const covered = [...targets.keys()].flatMap((address) => findStringsCovering(strings, address));
		expect(covered).toEqual(["0x419a00"]);
		expect(findStringsCovering(strings, 0x419c00)).toEqual(["0x419c00"]);
		expect(findStringsCovering(strings, 0x419c50)).toEqual([]);
	});

	test("lines retrouvée par l'adresse d'instruction du PTML C", () => {
		const page = [
			"<div>size_t f(void) {",
			`<span data-action-context-location="/instruction/0x10:Code_x86_64/0x10:Code_x86_64/0x10:Code_x86_64">x = 1;</span>`,
			`<span data-action-context-location="/instruction/0x10:Code_x86_64/0x12:Code_x86_64/0x12:Code_x86_64">y = getenv("A");</span>`,
			"</div>",
		].join("\n");
		const mapping = lineByInstruction(page);
		expect(mapping.get("0x10")).toBe(2);
		expect(mapping.get("0x12")).toBe(3);
		expect(mapping.get("0x14")).toBeUndefined();
	});

	test("utilisation vue seulement dans l'asm : comptée, sans ligne", () => {
		const perUse = new Map<string, XrefEntry>();
		const recorded = recordStringUse(perUse, "/function/0x10:Code_x86_64", "f", 0, "address");
		expect(recorded.count).toBe(1);
		expect(recorded.lines).toEqual([]);
		expect(recorded.via).toEqual(["address"]);
		// Une même utilisation vue ensuite dans le C renseigne la ligne et fusionne la source.
		const merged = recordStringUse(perUse, "/function/0x10:Code_x86_64", "f", 7, "literal");
		expect(merged.count).toBe(2);
		expect(merged.lines).toEqual([7]);
		expect(merged.via).toEqual(["address", "literal"]);
	});
});

/** ELF64 minimal : en-tête + une section SHT_RELA avec deux R_X86_64_RELATIVE. */
function elfWithRelocations(): Uint8Array {
	const bytes = new Uint8Array(1024);
	const view = new DataView(bytes.buffer);
	bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
	view.setBigUint64(0x28, 0x100n, true); // e_shoff
	view.setUint16(0x3a, 64, true); // e_shentsize
	view.setUint16(0x3c, 2, true); // e_shnum
	// section 0 : nulle ; section 1 : SHT_RELA à 0x200, 2 entrées
	const header = 0x100 + 64;
	view.setUint32(header + 4, 4, true); // SHT_RELA
	view.setBigUint64(header + 0x18, 0x200n, true);
	view.setBigUint64(header + 0x20, 48n, true);
	const write = (index: number, place: number, type: number, addend: number): void => {
		const base = 0x200 + index * 24;
		view.setBigUint64(base, BigInt(place), true);
		view.setBigUint64(base + 8, BigInt(type), true);
		view.setBigUint64(base + 16, BigInt(addend), true);
	};
	write(0, 0x20fe0, 8, 0x19e42); // R_X86_64_RELATIVE vers une chaîne (.rodata non rebasé)
	write(1, 0x20fe8, 7, 0x19e51); // R_X86_64_JUMP_SLOT : ignorée
	return bytes;
}

describe("tables de pointeurs et rebasage", () => {
	test("parseRelativeRelocations ne garde que R_X86_64_RELATIVE", () => {
		expect(parseRelativeRelocations(elfWithRelocations())).toEqual([{ entry: 0x20fe0, target: 0x19e42 }]);
	});

	test("rebasage PIE : addend + décalage = adresse canonique de la chaîne", () => {
		const delta = 0x400000;
		const [relocation] = parseRelativeRelocations(elfWithRelocations());
		const strings = [entry("0x419e42", "ptr target")];
		expect(findStringsCovering(strings, relocation!.target + delta)).toEqual(["0x419e42"]);
		// Sans rebasage, l'adresse ne tombe dans aucune chaîne : le décalage est bien requis.
		expect(findStringsCovering(strings, relocation!.target)).toEqual([]);
		// L'entrée de table est elle aussi rebasée (0x20fe0 → 0x420fe0).
		expect(relocation!.entry + delta).toBe(0x420fe0);
	});

	test("rebaseDelta mesure le décalage sur une section adossée à un segment", () => {
		const sections = [
			{ name: ".text", fileOffset: 0x200, fileSize: 0x40, address: "0x4ce0", flags: "r-x" },
		];
		const segments = [
			{ address: "0x400000", memorySize: 0x1000, fileOffset: 0, fileSize: 0x1000, flags: "r--" },
		];
		expect(rebaseDelta(sections, segments)).toBe(0x400000 - 0x4ce0 + 0x200);
	});
});
