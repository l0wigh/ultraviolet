/**
 * Listing linéaire : les lignes doivent s'arrêter à la fin de la zone mappée.
 *
 * Constat dans le navigateur : au-delà de la fin de `.text`, `pdj` continue de
 * décoder des octets bruts et rend des lignes `invalid`, étiquetées `.text`,
 * jusqu'à `0x10000000000000000`. Sur revchall, `.text` finit à `0x10019d4` :
 * la ligne suivante (`0x10019d4`) est dans `.init`, donc encore valable ; c'est
 * après `0x1001a70` (fin de `.plt`) qu'il n'y a plus rien de mappé.
 */
import { describe, expect, test } from "bun:test";
import { sectionOf, trimToMapped } from "../src/engines/linear-disasm";

/** Sections réelles de revchall (`iSj`), tronquées aux plus utiles. */
const SECTIONS = [
	{ name: ".text", start: 0x1001780, end: 0x10019d4 },
	{ name: ".init", start: 0x10019d4, end: 0x10019eb },
	{ name: ".fini", start: 0x10019ec, end: 0x10019f5 },
	{ name: ".plt", start: 0x1001a00, end: 0x1001a70 },
];

const line = (address: number, disasm = "nop") => ({ address: `0x${address.toString(16)}`, disasm });

describe("trimToMapped", () => {
	test("saute les trous courts vers la section suivante", () => {
		const lines = [line(0x10019e6), line(0x10019ea), line(0x1001a00, "jmp"), line(0x1001a04, "ret")];
		// `.init` finit à 0x10019eb ; `.fini`/`.plt` sont à moins de 16 octets.
		const kept = trimToMapped(lines, SECTIONS, 0x10019e6);
		expect(kept.map((entry) => entry.address)).toEqual(["0x10019e6", "0x10019ea", "0x1001a00", "0x1001a04"]);
	});

	test("s'arrête au trou long après l'ancre", () => {
		const lines = [
			line(0x10019c0),
			line(0x10019d0),
			line(0x10019d4, "jmp"), // .init, mappé
			line(0x10019ec, "jmp"), // .fini, mappé
			line(0x10019f5, "invalid"), // trou de 11 octets avant .plt
			line(0x1001a00, "jmp"), // .plt, atteint par-dessus le trou court
			line(0x1001a70, "invalid"), // trou long après .plt
			line(0x1002a70, "invalid"),
		];
		const kept = trimToMapped(lines, SECTIONS, 0x10019c0);
		expect(kept.map((entry) => entry.address)).toEqual([
			"0x10019c0",
			"0x10019d0",
			"0x10019d4",
			"0x10019ec",
			"0x1001a00",
		]);
	});

	test("ne coupe pas la fenêtre `before` : un trou avant l'ancre est ignoré", () => {
		const lines = [line(0x1001500, "invalid"), line(0x1001990), line(0x1001994)];
		const kept = trimToMapped(lines, SECTIONS, 0x1001990);
		expect(kept.map((entry) => entry.address)).toEqual(["0x1001990", "0x1001994"]);
	});

	test("sans section connue, on ne filtre rien (on ne devine pas)", () => {
		const lines = [line(0x10019c0), line(0x10019d4)];
		expect(trimToMapped(lines, [], 0x10019c0)).toEqual(lines);
	});
});

describe("sectionOf", () => {
	test("nomme la section réelle, et rien hors zone mappée", () => {
		expect(sectionOf(SECTIONS, 0x1001800)).toBe(".text");
		expect(sectionOf(SECTIONS, 0x10019ec)).toBe(".fini");
		// Plus jamais `.text` par défaut : c'est ce qui trompait le navigateur.
		expect(sectionOf(SECTIONS, 0x10019f5)).toBe("");
		expect(sectionOf(SECTIONS, 0x1001a70)).toBe("");
	});
});
