/**
 * Régression de la cohérence sortants/entrants (bloc Navigation, renvoi 1) :
 * les appelants viennent du désassemblage, comme les callees. Un appel visible
 * seulement dans le désassemblage (PLT) et un appel absent du C doivent produire
 * un appelant réciproque. Et `parsePeExports` sur un en-tête PE fabriqué.
 */
import { describe, expect, test } from "bun:test";
import { parsePeExports, parsePeSections } from "../src/binary";
import { buildNames, canonicalTarget, mergeCallersFromDisassembly, xrefsFrom, type NavFunction } from "../src/nav";
import type { AddressRef, StringEntry } from "../src/read-index";

const functions: NavFunction[] = [
	{ id: "0x1000:Code_x86_64", address: "0x1000", name: "main" },
	{ id: "0x2000:Code_x86_64", address: "0x2000", name: "helper" },
	{ id: "0x2900:Code_x86_64", address: "0x2900", name: "plt_getenv" },
];

const call = (target: string, from: string, site: string): AddressRef => ({
	kind: "call",
	target,
	function: `/function/${from}`,
	address: site,
	text: `call ${target}`,
});

/** Désassemblage : main appelle helper (aussi vu dans le C) et la PLT (absent du C). */
const disassembly: Record<string, AddressRef[]> = {
	"0x2000": [call("0x2000", "0x1000:Code_x86_64", "0x1004")],
	"0x2900": [call("0x2900", "0x1000:Code_x86_64", "0x1008")],
};

import type { CallerMap } from "../src/nav";
type Entry = { function: string; name: string; count: number; lines?: number[] };

describe("cohérence des appels de fonction", () => {
	test("les appelants viennent du désassemblage, le C n'ajoute que ses lignes", () => {
		// Le C ne voit que l'appel à helper, avec ses numéros de ligne.
		const xrefs: CallerMap = new Map([
			["/function/0x2000:Code_x86_64", new Map([["/function/0x1000:Code_x86_64", { function: "/function/0x1000:Code_x86_64", name: "0x1000", count: 1, lines: [42] }]])],
		]);
		mergeCallersFromDisassembly(xrefs, disassembly, functions);
		// L'appel vu dans le C garde ses lignes…
		const helper = xrefs.get("/function/0x2000:Code_x86_64")?.get("/function/0x1000:Code_x86_64");
		expect(helper?.lines).toEqual([42]);
		expect(helper?.count).toBe(1);
		// …et l'appel vu seulement dans le désassemblage crée son appelant.
		const plt = xrefs.get("/function/0x2900:Code_x86_64")?.get("/function/0x1000:Code_x86_64");
		expect(plt?.count).toBe(1);
		expect(plt?.lines).toEqual([]);
	});

	test("les deux sens concordent : saut terminal et appel vu seulement du C", () => {
		// 0x2900 est joint par un saut terminal, 0x2a00 n'apparaît que dans le C.
		const refs: Record<string, AddressRef[]> = {
			"0x2900": [{ kind: "jump", target: "0x2900", function: "/function/0x1000:Code_x86_64", address: "0x1010", text: "jmp 0x2900" }],
			"0x2a00": [],
		};
		const tail: NavFunction[] = [
			...functions,
			{ id: "0x2a00:Code_x86_64", address: "0x2a00", name: "c_only" },
		];
		const callers: CallerMap = new Map([
			["/function/0x2a00:Code_x86_64", new Map([["/function/0x1000:Code_x86_64", { function: "/function/0x1000:Code_x86_64", name: "0x1000", count: 2, lines: [10, 20] }]])],
		]);
		const { callees } = xrefsFrom(refs, "0x1000", tail, [] as StringEntry[], callers);
		const targets = callees.map((entry) => entry.target).sort();
		expect(targets).toEqual(["/function/0x2900:Code_x86_64", "/function/0x2a00:Code_x86_64"]);
		// Sens inverse : les deux cibles doivent lister 0x1000 comme appelant.
		const xrefs: CallerMap = new Map();
		mergeCallersFromDisassembly(xrefs, refs, tail);
		for (const [key, value] of callers) xrefs.set(key, value);
		for (const target of targets) {
			expect([...(xrefs.get(target)?.values() ?? [])].map((entry) => entry.function)).toContain(
				"/function/0x1000:Code_x86_64",
			);
		}
	});

	test("chaque callee a son appelant réciproque, sous la même clé", () => {
		const xrefs: CallerMap = new Map();
		mergeCallersFromDisassembly(xrefs, disassembly, functions);
		const { callees } = xrefsFrom(disassembly, "0x1000", functions, [] as StringEntry[]);
		expect(callees.map((entry) => entry.target).sort()).toEqual([
			"/function/0x2000:Code_x86_64",
			"/function/0x2900:Code_x86_64",
		]);
		for (const callee of callees) {
			const callers = [...(xrefs.get(callee.target)?.values() ?? [])].map((entry) => entry.function);
			expect(callers).toContain("/function/0x1000:Code_x86_64");
		}
	});

	test("un import appelé directement est une cible /dynamic-function des deux côtés", () => {
		const direct: Record<string, AddressRef[]> = { getenv: [call("getenv", "0x1000:Code_x86_64", "0x100c")] };
		const xrefs: CallerMap = new Map();
		mergeCallersFromDisassembly(xrefs, direct, functions);
		const { callees } = xrefsFrom(direct, "0x1000", functions, [] as StringEntry[]);
		expect(callees[0]!.target).toBe("/dynamic-function/getenv");
		expect(callees[0]!.kind).toBe("import");
		expect([...(xrefs.get("/dynamic-function/getenv")?.values() ?? [])].map((entry) => entry.function)).toEqual([
			"/function/0x1000:Code_x86_64",
		]);
	});

	test("une entrée d'index déjà préfixée ne produit pas de double préfixe", () => {
		// `functions.json` porte des id `/function/0x…` : la clé doit rester simple.
		const prefixed: NavFunction[] = [{ id: "/function/0x409fa0:Code_x86_64", address: "0x409fa0", name: "x" }];
		expect(canonicalTarget("0x409fa0", prefixed)).toBe("/function/0x409fa0:Code_x86_64");
		const names = buildNames(prefixed, [], [], new Set());
		expect(names[0]!.target).toBe("/function/0x409fa0:Code_x86_64");
	});

	test("canonicalTarget accepte une adresse ou une clé déjà canonique", () => {
		expect(canonicalTarget("0x2000", functions)).toBe("/function/0x2000:Code_x86_64");
		expect(canonicalTarget("getenv", functions)).toBe("/dynamic-function/getenv");
	});
});

/** PE32+ minimal : 2 sections et un répertoire d'export avec une entrée. */
function peWithExport(): Uint8Array {
	const bytes = new Uint8Array(0x800);
	const view = new DataView(bytes.buffer);
	view.setUint16(0, 0x5a4d, true); // MZ
	view.setUint32(0x3c, 0x80, true); // e_lfanew
	view.setUint32(0x80, 0x00004550, true); // PE\0\0
	view.setUint16(0x80 + 6, 2, true); // NumberOfSections
	view.setUint16(0x80 + 20, 240, true); // SizeOfOptionalHeader
	const optional = 0x80 + 24;
	view.setUint16(optional, 0x20b, true); // PE32+
	view.setBigUint64(optional + 24, 0x140000000n, true); // ImageBase
	const directories = optional + 112;
	view.setUint32(directories, 16, true); // NumberOfRvaAndSizes
	view.setUint32(directories + 8, 0x2000, true); // export RVA
	// table des sections
	const table = optional + 240;
	const section = (index: number, name: string, virtualSize: number, virtualAddress: number, rawSize: number, rawOffset: number, characteristics: number): void => {
		const base = table + index * 40;
		for (let i = 0; i < name.length; i += 1) view.setUint8(base + i, name.charCodeAt(i));
		view.setUint32(base + 8, virtualSize, true);
		view.setUint32(base + 12, virtualAddress, true);
		view.setUint32(base + 16, rawSize, true);
		view.setUint32(base + 20, rawOffset, true);
		view.setUint32(base + 36, characteristics, true);
	};
	section(0, ".text", 0x200, 0x1000, 0x200, 0x400, 0x60000020);
	section(1, ".edata", 0x200, 0x2000, 0x200, 0x600, 0x40000040);
	// répertoire d'export à RVA 0x2000 → offset 0x600
	view.setUint32(0x600 + 0x18, 1, true); // NumberOfNames
	view.setUint32(0x600 + 0x1c, 0x2040, true); // AddressOfFunctions
	view.setUint32(0x600 + 0x20, 0x2050, true); // AddressOfNames
	view.setUint32(0x600 + 0x24, 0x2060, true); // AddressOfNameOrdinals
	view.setUint32(0x640, 0x1010, true); // fonctions[0] = RVA 0x1010
	view.setUint32(0x650, 0x2070, true); // noms[0] → RVA 0x2070
	view.setUint16(0x660, 0, true); // ordinal 0
	bytes.set([0x6d, 0x79, 0x5f, 0x66, 0x6e, 0x00], 0x670); // "my_fn"
	return bytes;
}

describe("PE hors analyse", () => {
	test("sections lues dans les en-têtes", () => {
		const sections = parsePeSections(peWithExport());
		expect(sections.map((entry) => entry.name)).toEqual([".text", ".edata"]);
		expect(sections[1]!.flags).toBe("r--");
	});

	test("export lu dans le répertoire d'export", () => {
		const exports = parsePeExports(peWithExport());
		expect(exports).toHaveLength(1);
		expect(exports[0]!.name).toBe("my_fn");
		expect(exports[0]!.address).toBe(0x140001010);
	});

	test("un fichier qui n'est pas un PE ne renvoie rien", () => {
		expect(parsePeExports(new Uint8Array(64))).toEqual([]);
		expect(parsePeSections(new Uint8Array(64))).toEqual([]);
	});
});
