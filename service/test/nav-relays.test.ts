/**
 * Relais PLT et cohérence des appels (bloc Navigation).
 *
 * Un relais PLT (`endbr64` + `jmp [rip + GOT]`) et l'import qu'il saute sont la
 * **même cible** : une seule entrée par appel réel, côté Callees comme côté
 * Callers. La correspondance relais → import ne vient pas des noms : elle vient
 * de la cellule GOT lue dans la relocation d'import de l'ELF.
 */
import { describe, expect, test } from "bun:test";
import {
	annotateRelays,
	buildNames,
	canonicalTarget,
	callersOf,
	mergeCallersFromDisassembly,
	relayMapFrom,
	xrefsFrom,
	type CallerMap,
	type NavFunction,
	type RelayMap,
} from "../src/nav";
import type { AddressRef, StringEntry } from "../src/read-index";
import { detectImportRelay, foldIntoInstruction, parseDisassembly, parseElfImportSlots } from "../src/read-index";

const functions: NavFunction[] = [
	{ id: "0x1000:Code_x86_64", address: "0x1000", name: "main" },
	{ id: "0x2900:Code_x86_64", address: "0x2900", name: "getenv_2" },
	{ id: "0x2a00:Code_x86_64", address: "0x2a00", name: "c_only" },
];

const call = (target: string, from: string, site: string): AddressRef => ({
	kind: "call",
	target,
	function: `/function/${from}`,
	address: site,
	text: `call ${target}`,
});

/** Relais 0x2900 → import `getenv`, prouvé par la cellule GOT 0x21f90. */
const relays: RelayMap = relayMapFrom({
	"0x2900": { address: "0x2900", importTarget: "/dynamic-function/getenv" },
});

/** `main` appelle le relais ; le C attribue le même appel à l'import. */
const reports: Record<string, AddressRef[]> = {
	"0x2900": [call("0x2900", "0x1000:Code_x86_64", "0x1004")],
};

/** PTML d'une page de désassemblage, une instruction par entrée. */
const asmPage = (functionId: string, instructions: Array<{ address: string; body: string }>): string =>
	instructions
		.map(
			(instruction) =>
				`<div data-action-context-location="/instruction/${functionId}/${instruction.address}:Code_x86_64/${instruction.address}:Code_x86_64">${instruction.body}</div>`,
		)
		.join("");

describe("relais PLT : correspondance prouvée par la cellule GOT", () => {
	test("le relais endbr64 + jmp [rip + GOT] est reconnu, avec son import", () => {
		const functionId = "0x2900:Code_x86_64";
		const page = asmPage(functionId, [
			{ address: "0x2900", body: '<span data-token="asm.mnemonic">endbr64</span>' },
			{
				address: "0x2904",
				body:
					'<span data-token="asm.mnemonic">jmp</span> qword ptr [rip + ' +
					'<span data-token="asm.helper">offset_to(</span>' +
					'<span data-token="asm.immediate-value">0x421f90</span>' +
					'<span data-token="asm.helper">)</span>]',
			},
		]);
		const parsed = parseDisassembly(page, functionId);
		// La cellule GOT est une référence `data` de l'instruction de saut.
		const got = parsed.refs.find((reference) => reference.kind === "data");
		expect(got?.target).toBe("0x421f90");
		expect(got?.address).toBe("0x2904");

		const gotImports = new Map([["0x421f90", "getenv"]]);
		const relay = detectImportRelay(functionId, parsed.instructions, parsed.refs, gotImports, parsed.dynamicRefs);
		expect(relay).toEqual({
			address: "0x2900",
			importTarget: "/dynamic-function/getenv",
			text: "jmp qword ptr [rip + offset_to(0x421f90)]",
			site: "0x2904",
		});
	});

	test("le préfixe `repne` de rev.ng ne cache pas le saut du relais", () => {
		// Cas réel de `ls` : « repne jmp qword ptr [rip + offset_to(0x421f90)] ».
		const functionId = "0x2900:Code_x86_64";
		const page = asmPage(functionId, [
			{ address: "0x2900", body: '<span data-token="asm.mnemonic">endbr64</span>' },
			{
				address: "0x2904",
				body:
					'repne <span data-token="asm.mnemonic">jmp</span> qword ptr [rip + ' +
					'<span data-token="asm.helper">offset_to(</span>' +
					'<span data-token="asm.immediate-value">0x421f90</span>' +
					'<span data-token="asm.helper">)</span>]',
			},
		]);
		const parsed = parseDisassembly(page, functionId);
		const relay = detectImportRelay(
			functionId,
			parsed.instructions,
			parsed.refs,
			new Map([["0x421f90", "getenv"]]),
			parsed.dynamicRefs,
		);
		expect(relay).toEqual({
			address: "0x2900",
			importTarget: "/dynamic-function/getenv",
			text: expect.any(String),
			site: "0x2904",
		});
	});

	test("un appel suivi d'un saut n'est pas un relais", () => {
		const functionId = "0x2900:Code_x86_64";
		const page = asmPage(functionId, [
			{ address: "0x2900", body: '<span data-token="asm.mnemonic">call</span> sub_1000' },
			{
				address: "0x2904",
				body:
					'<span data-token="asm.mnemonic">jmp</span> qword ptr [rip + <span data-token="asm.helper">offset_to(</span><span data-token="asm.immediate-value">0x421f90</span><span data-token="asm.helper">)</span>]',
			},
		]);
		const parsed = parseDisassembly(page, functionId);
		expect(
			detectImportRelay(functionId, parsed.instructions, parsed.refs, new Map([["0x421f90", "getenv"]]), parsed.dynamicRefs),
		).toBeNull();
	});

	test("un saut vers une adresse qui n'est pas une cellule GOT n'est pas un relais", () => {
		const functionId = "0x2900:Code_x86_64";
		const page = asmPage(functionId, [
			{
				address: "0x2900",
				body:
					'<span data-token="asm.mnemonic">jmp</span> qword ptr [rip + <span data-token="asm.helper">offset_to(</span><span data-token="asm.immediate-value">0x402000</span><span data-token="asm.helper">)</span>]',
			},
		]);
		const parsed = parseDisassembly(page, functionId);
		expect(
			detectImportRelay(functionId, parsed.instructions, parsed.refs, new Map([["0x421f90", "getenv"]]), parsed.dynamicRefs),
		).toBeNull();
	});

	test("une référence directe /dynamic-function de rev.ng fait aussi foi", () => {
		const functionId = "0x2900:Code_x86_64";
		const page = asmPage(functionId, [
			{
				address: "0x2900",
				body:
					'<span data-token="asm.mnemonic">jmp</span> <span data-token="asm.label" data-location-references="/dynamic-function/getenv">getenv</span>',
			},
		]);
		const parsed = parseDisassembly(page, functionId);
		expect(parsed.dynamicRefs.map((reference) => reference.name)).toEqual(["getenv"]);
		const relay = detectImportRelay(functionId, parsed.instructions, parsed.refs, undefined, parsed.dynamicRefs);
		expect(relay?.importTarget).toBe("/dynamic-function/getenv");
	});
});

describe("relais PLT : une seule cible des deux côtés", () => {

	test("les callees fusionnent le relais et l'import, et gardent les sites réels", () => {
		const callers: CallerMap = new Map([
			["/dynamic-function/getenv", new Map([["/function/0x1000:Code_x86_64", { function: "/function/0x1000:Code_x86_64", name: "0x1000", count: 3, lines: [7] }]])],
		]);
		const { callees } = xrefsFrom(reports, "0x1000", functions, [] as StringEntry[], callers, relays);
		const imports = callees.filter((entry) => entry.kind === "import");
		// Une seule entrée pour l'appel réel : pas de `getenv_2` en double.
		expect(callees.filter((entry) => entry.target === "/dynamic-function/getenv")).toHaveLength(1);
		expect(callees.some((entry) => entry.target.includes("0x2900"))).toBe(false);
		expect(imports[0]).toMatchObject({ name: "getenv", target: "/dynamic-function/getenv", sites: ["0x1004"], via: "call" });
		// Le C compte 3 appels, le désassemblage en montre 1 : `max`, jamais une somme.
		expect(imports[0]!.count).toBe(3);
	});

	test("les appelants utilisent la même clé canonique que les callees", () => {
		const xrefs: CallerMap = new Map();
		mergeCallersFromDisassembly(xrefs, reports, functions, relays);
		expect([...(xrefs.get("/dynamic-function/getenv")?.keys() ?? [])]).toEqual(["/function/0x1000:Code_x86_64"]);
		expect(xrefs.has("/function/0x2900:Code_x86_64")).toBe(false);
	});

	test("canonicalTarget ramène le relais à son import", () => {
		expect(canonicalTarget("0x2900", functions, relays)).toBe("/dynamic-function/getenv");
		// Sans la table des relais, la cible reste la fonction (comportement d'avant).
		expect(canonicalTarget("0x2900", functions)).toBe("/function/0x2900:Code_x86_64");
	});
});

describe("appels vus seulement dans le C", () => {
	test("l'entrée reste, sans site, marquée via: \"c\"", () => {
		// Le C appelle 0x2a00, le désassemblage de 0x1000 ne le montre pas.
		const callers: CallerMap = new Map([
			["/function/0x2a00:Code_x86_64", new Map([["/function/0x1000:Code_x86_64", { function: "/function/0x1000:Code_x86_64", name: "0x1000", count: 2, lines: [9] }]])],
		]);
		const { callees } = xrefsFrom({}, "0x1000", functions, [] as StringEntry[], callers);
		const entry = callees.find((callee) => callee.target === "/function/0x2a00:Code_x86_64");
		expect(entry).toMatchObject({ sites: [], count: 2, via: "c" });
	});

	test("le C voit l'appel de l'import DANS le relais : le site est le jmp du relais", () => {
		// Cas réel : le C de 0x404670 (stub `free_2`) appelle `free` ; le
		// désassemblage n'a qu'un `jmp [rip + GOT]` à 0x404674, qui EST le site.
		const callers: CallerMap = new Map([
			[
				"/dynamic-function/getenv",
				new Map([
					["/function/0x2900:Code_x86_64", { function: "/function/0x2900:Code_x86_64", name: "getenv_2", count: 1 }],
				]),
			],
		]);
		const withSite: RelayMap = relayMapFrom({
			"0x2900": { address: "0x2900", importTarget: "/dynamic-function/getenv", site: "0x2904" },
		});
		const { callees } = xrefsFrom({}, "0x2900", functions, [] as StringEntry[], callers, withSite);
		expect(callees[0]).toMatchObject({
			target: "/dynamic-function/getenv",
			sites: ["0x2904"],
			via: "jump",
			kind: "import",
		});
	});

	test("un appel indirect `call [rip + GOT]` retrouve son site et son drapeau indirect", () => {
		// Cas réel de `_start` (0x406aa0) : `call qword ptr [rip + offset_to(0x421f98)]`,
		// où 0x421f98 est la cellule GOT de `__libc_start_main`.
		const references: Record<string, AddressRef[]> = {
			"0x421f98": [
				{
					kind: "data",
					target: "0x421f98",
					function: "/function/0x406aa0:Code_x86_64",
					address: "0x406abf",
					text: "call qword ptr [rip + offset_to(0x421f98)]",
				},
			],
		};
		const callers: CallerMap = new Map([
			[
				"/dynamic-function/__libc_start_main",
				new Map([
					["/function/0x406aa0:Code_x86_64", { function: "/function/0x406aa0:Code_x86_64", name: "0x406aa0", count: 1 }],
				]),
			],
		]);
		const entry = (address: string): NavFunction => ({ id: `${address}:Code_x86_64`, address, name: address });
		const { callees } = xrefsFrom(
			references,
			"0x406aa0",
			[...functions, entry("0x406aa0")],
			[] as StringEntry[],
			callers,
			undefined,
			new Map([["0x421f98", "__libc_start_main"]]),
		);
		expect(callees[0]).toMatchObject({
			target: "/dynamic-function/__libc_start_main",
			sites: ["0x406abf"],
			indirect: true,
			via: "call",
		});
	});

	test("un appel du C déjà présent dans le désassemblage n'est pas marqué", () => {
		const callers: CallerMap = new Map([
			["/dynamic-function/getenv", new Map([["/function/0x1000:Code_x86_64", { function: "/function/0x1000:Code_x86_64", name: "0x1000", count: 1 }]])],
		]);
		const { callees } = xrefsFrom(reports, "0x1000", functions, [] as StringEntry[], callers, relays);
		const entry = callees.find((callee) => callee.kind === "import");
		expect(entry?.via).toBe("call");
		expect(entry?.sites).toEqual(["0x1004"]);
	});
});

describe("cohérence des deux sens et doublons", () => {
	test("B apparaît dans from(A) si et seulement si A apparaît dans les appelants de B", () => {
		const reports: Record<string, AddressRef[]> = {
			"0x2900": [call("0x2900", "0x1000:Code_x86_64", "0x1004")],
			"0x2a00": [call("0x2a00", "0x2900:Code_x86_64", "0x2908")],
			"0x1000": [call("0x1000", "0x2a00:Code_x86_64", "0x2a04")],
		};
		const xrefs: CallerMap = new Map();
		mergeCallersFromDisassembly(xrefs, reports, functions, relays);

		const forward = new Set<string>();
		for (const entry of functions) {
			const { callees } = xrefsFrom(reports, entry.address, functions, [] as StringEntry[], xrefs, relays);
			for (const callee of callees) forward.add(`/function/${entry.id}→${callee.target}`);
		}
		const backward = new Set<string>();
		for (const target of new Set([...xrefs.keys()])) {
			for (const caller of xrefs.get(target)?.values() ?? []) backward.add(`${caller.function}→${target}`);
		}
		expect([...forward].sort()).toEqual([...backward].sort());
		// Aucun doublon de cible par appelant.
		expect([...forward].length).toBe(new Set([...forward]).size);
	});

	test("callersOf continue de retrouver les appelants d'une adresse", () => {
		expect(callersOf({ "0x2a00": [call("0x2a00", "0x1000:Code_x86_64", "0x1008")] }, "0x2a00")).toEqual([
			{ function: "/function/0x1000:Code_x86_64", site: "0x1008" },
		]);
	});
});

/** ELF64 minimal : `.dynstr`, `.dynsym` et `.rela.plt` avec un JUMP_SLOT. */
function elfWithImportSlot(): Uint8Array {
	const bytes = new Uint8Array(0x1000);
	const view = new DataView(bytes.buffer);
	const dynstr = 0x200;
	const dynsym = 0x300;
	const rela = 0x400;
	// `.dynstr` : "\0free\0"
	bytes[dynstr] = 0;
	bytes.set(new TextEncoder().encode("free"), dynstr + 1);
	// `.dynsym` : entrée 0 nulle, entrée 1 = symbole `free` (st_name = 1).
	view.setUint32(dynsym + 24, 1, true);
	// `.rela.plt` : r_offset 0x21f90, r_info = (sym 1 << 32) | 7.
	view.setBigUint64(rela, 0x21f90n, true);
	view.setBigUint64(rela + 8, (1n << 32n) | 7n, true);
	view.setBigUint64(rela + 16, 0n, true);
	// En-tête ELF64.
	bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
	const shoff = 0x500;
	view.setBigUint64(0x28, BigInt(shoff), true); // e_shoff
	view.setUint16(0x3a, 64, true); // e_shentsize
	view.setUint16(0x3c, 4, true); // e_shnum
	const section = (index: number, type: number, offset: number, size: number, link: number): void => {
		const base = shoff + index * 64;
		view.setUint32(base + 4, type, true);
		view.setBigUint64(base + 0x18, BigInt(offset), true);
		view.setBigUint64(base + 0x20, BigInt(size), true);
		view.setUint32(base + 0x28, link, true);
	};
	section(0, 0, 0, 0, 0);
	section(1, 3, dynstr, 8, 0); // SHT_STRTAB
	section(2, 11, dynsym, 48, 1); // SHT_DYNSYM, lié à .dynstr
	section(3, 4, rela, 24, 2); // SHT_RELA, lié à .dynsym
	return bytes;
}

describe("cellules GOT des imports", () => {
	test("une relocation JUMP_SLOT donne (cellule, nom de l'import)", () => {
		expect(parseElfImportSlots(elfWithImportSlot())).toEqual([{ slot: 0x21f90, name: "free" }]);
	});

	test("un binaire sans table de symboles dynamiques ne produit rien", () => {
		const bytes = new Uint8Array(64);
		bytes[4] = 2;
		expect(parseElfImportSlots(bytes)).toEqual([]);
		expect(parseElfImportSlots(new Uint8Array(8))).toEqual([]);
	});

	test("le relais est détecté de bout en bout depuis l'ELF et le désassemblage", () => {
		const functionId = "0x404670:Code_x86_64";
		const page = asmPage(functionId, [
			{ address: "0x404670", body: '<span data-token="asm.mnemonic">endbr64</span>' },
			{
				address: "0x404674",
				body:
					'<span data-token="asm.mnemonic">jmp</span> qword ptr [rip + <span data-token="asm.helper">offset_to(</span><span data-token="asm.immediate-value">0x421f90</span><span data-token="asm.helper">)</span>]',
			},
		]);
		const parsed = parseDisassembly(page, functionId);
		// La relocation donne l'adresse dans le fichier ; l'indexeur y ajoute le
		// décalage de rebasage (0x400000 pour ce binaire, comme pour `ls`).
		const gotImports = new Map(
			parseElfImportSlots(elfWithImportSlot()).map((slot) => [`0x${(slot.slot + 0x400000).toString(16)}`, slot.name]),
		);
		const relay = detectImportRelay(functionId, parsed.instructions, parsed.refs, gotImports, parsed.dynamicRefs);
		expect(relay).toEqual({
			address: "0x404670",
			importTarget: "/dynamic-function/free",
			text: expect.any(String),
			site: "0x404674",
		});
	});
});

describe("relais exposés à l'interface", () => {
	const relayFunctions: NavFunction[] = [
		{ id: "0x2900:Code_x86_64", address: "0x2900", name: "sv_strlen" },
		{ id: "0x1000:Code_x86_64", address: "0x1000", name: "main" },
	];

	test("index/functions : relayOf est renseigné, sans toucher au nom", () => {
		const entry = (address: string): NavFunction => ({ id: `${address}:Code_x86_64`, address, name: address });
		const annotated = annotateRelays([...relayFunctions, entry("0x2000")], relays);
		expect(annotated[0]).toMatchObject({ address: "0x2900", name: "sv_strlen", relayOf: "/dynamic-function/getenv" });
		// Une fonction ordinaire garde exactement sa forme.
		expect(annotated[1]).toEqual({ id: "0x1000:Code_x86_64", address: "0x1000", name: "main" });
		expect(annotated[2]).toEqual({ id: "0x2000:Code_x86_64", address: "0x2000", name: "0x2000" });
		// Sans table de relais, rien n'est inventé.
		expect(annotateRelays(relayFunctions)).toEqual(relayFunctions);
	});

	test("index/names : le relais renommé garde son nom et porte relayOf", () => {
		const names = buildNames(relayFunctions, [{ id: "/dynamic-function/getenv", name: "getenv" }], [], new Set(["0x2900"]));
		const withRelays = buildNames(
			relayFunctions,
			[{ id: "/dynamic-function/getenv", name: "getenv" }],
			[],
			new Set(["0x2900"]),
			relays,
		);
		const relayEntry = withRelays.find((entry) => entry.address === "0x2900");
		// Le renommage de Thomas reste visible : c'est `name`, pas `relayOf`.
		expect(relayEntry).toMatchObject({ name: "sv_strlen", renamed: true, relayOf: "/dynamic-function/getenv" });
		// L'import reste une entrée distincte, de kind import.
		expect(withRelays.find((entry) => entry.kind === "import")).toMatchObject({ name: "getenv", target: "/dynamic-function/getenv" });
		// Sans la table, aucune marque ajoutée (rétrocompatible).
		expect(names.find((entry) => entry.address === "0x2900")?.relayOf).toBeUndefined();
	});
});

describe("repli d'une cible au milieu d'une instruction", () => {
	test("une cible dans une instruction est ramenée à son adresse", () => {
		// 0x1004 (4 octets) couvre 0x1004..0x1007 : une cible 0x1006 est interne.
		expect(foldIntoInstruction(0x1006, [0x1000, 0x1004, 0x1008])).toBe(0x1004);
	});

	test("une cible valide dans un trou de la page n'est pas repliée", () => {
		// Cas réel : la page de 0x407840 contient un bloc à 0x404674, puis ses
		// propres blocs bien plus loin. 0x404680 est une entrée de fonction
		// légitime et ne doit pas être repliée sur 0x404674.
		expect(foldIntoInstruction(0x404680, [0x404674, 0x407b20])).toBe(0x404680);
	});
});

describe("persistance des relais dans l'index", () => {
	test("relays.json fait partie des fichiers d'index et le format est incrémenté", async () => {
		const { INDEX_FILES, INDEX_FORMAT_VERSION } = await import("../src/read-index");
		expect([...(INDEX_FILES as readonly string[])]).toContain("relays.json");
		// Un index d'avant les relais n'a pas ce fichier : il doit être reconstruit.
		expect(INDEX_FORMAT_VERSION).toBeGreaterThanOrEqual(9);
		expect(
			relayMapFrom({ "0x2900": { address: "0x2900", importTarget: "/dynamic-function/getenv", site: "0x2904" } }).get("0x2900")
				?.importTarget,
		).toBe("/dynamic-function/getenv");
	});
});
