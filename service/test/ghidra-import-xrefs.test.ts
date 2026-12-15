/**
 * Xrefs d'un import (`/dynamic-function/<nom>`) — modèle v13.
 *
 * Un import n'a pas d'adresse dans le binaire : un appel vise son relais (`puts@plt`), sa case
 * IAT/GOT (`call [rip+…]`) ou la position externe. Le script exporte ces trois points avec l'import
 * (`address`, `thunks`, `slots`) ; `ghidraImportRefs` réunit les références qui les visent.
 * Les formes reprennent des modèles réels (hello-x86-g pour le PLT, hello.exe pour l'IAT).
 */
import { describe, expect, test } from "bun:test";
import type { AddressMap } from "../src/engines/address-map";
import {
	ghidraCallNode,
	ghidraDecompile,
	ghidraImportRefs,
	parseGhidraModel,
	type GhidraModel,
} from "../src/engines/ghidra-model";

const map: AddressMap = {
	delta: 0x300000,
	base: 0x400000,
	format: "elf",
	toCanonical: (address) => address + 0x300000,
	toEngine: (address) => address - 0x300000,
	toFileOffset: () => null,
	toCanonicalFromOffset: () => null,
};

const fn = (entry: string, name: string, size: number, c = `void ${name}(void){}`) => ({
	entry,
	name,
	size,
	signature: `void ${name}(void)`,
	c,
	tokens: [],
	params: [],
	locals: [],
	highvars: [],
});

/**
 * - `main` (0x104d10) : appelle `puts` par le relais PLT, puis `getenv` par sa case GOT (`call [slot]`).
 * - `other` (0x104e00) : appelle `puts` par le relais.
 * - `puts@plt` (0x104060) : le relais, `jmp [GOT]`. Sa propre plomberie ne compte pas.
 * - un appel à `puts` posé hors de toute fonction (0x105c80) : un site, mais pas d'appelant.
 * - `other` a un bloc détaché (0x104f00, hors de `size`) listé dans son désassemblage : il lui appartient.
 */
const FIXTURE = {
	program: "demo",
	modelVersion: 13,
	imageBase: "0x100000",
	functions: [
		fn("00104d10", "main", 0x80, "void main(void){\n  puts(\"a\");\n  getenv(\"b\");\n}"),
		fn("00104e00", "other", 0x40),
		fn("00104060", "puts", 6),
	],
	imports: [
		{ name: "puts", library: "<EXTERNAL>", address: "EXTERNAL:00000001", thunks: ["00104060"], slots: ["00128000"] },
		{ name: "getenv", library: "<EXTERNAL>", address: "EXTERNAL:00000002", thunks: [], slots: ["00128008"] },
		{ name: "never", library: "<EXTERNAL>", address: "EXTERNAL:00000003", thunks: [], slots: [] },
		{ name: "legacy" },
	],
	exports: [],
	segments: [],
	strings: [],
	names: [],
	literals: [],
	calls: [],
	xrefs: [
		{ from: "00104d20", to: "00104060", type: "UNCONDITIONAL_CALL", isCall: true },
		{ from: "00104e10", to: "00104060", type: "UNCONDITIONAL_CALL", isCall: true },
		{ from: "00104060", to: "00128000", type: "INDIRECTION", isCall: false },
		{ from: "00104060", to: "EXTERNAL:00000001", type: "COMPUTED_JUMP", isCall: false },
		{ from: "00104d30", to: "00128008", type: "READ", isCall: false, operandIndex: 0 },
		{ from: "00104d30", to: "EXTERNAL:00000002", type: "COMPUTED_CALL", isCall: true, targetFunction: "EXTERNAL:00000002" },
		{ from: "00105c80", to: "00104060", type: "UNCONDITIONAL_CALL", isCall: true },
		{ from: "00104f00", to: "EXTERNAL:00000002", type: "COMPUTED_CALL", isCall: true },
	],
	disasm: [
		{
			entry: "00104d10",
			lines: [
				{ address: "00104d20", bytes: "e8", text: "CALL 0x00104060" },
				{ address: "00104d30", bytes: "ff15", text: "CALL qword ptr [0x00128008]" },
			],
		},
		{ entry: "00104e00", lines: [{ address: "00104f00", bytes: "ff15", text: "CALL qword ptr [0x00128008]" }] },
	],
};

const model = (patch: Partial<typeof FIXTURE> = {}): GhidraModel => {
	const parsed = parseGhidraModel(JSON.stringify({ ...FIXTURE, ...patch }));
	if (!parsed) throw new Error("fixture illisible");
	return parsed;
};

describe("ghidraImportRefs", () => {
	test("appel par le relais : les fonctions appelantes, pas le relais lui-même", () => {
		const { found, callers, refs } = ghidraImportRefs(model(), map, "puts");
		expect(found).toBe(true);
		expect(callers.map((entry) => [entry.name, entry.count])).toEqual([
			["main", 1],
			["other", 1],
		]);
		expect(callers[0]?.function).toBe("/function/0x404d10:ram");
		// le `jmp [GOT]` du relais n'est pas un site d'appel de puts
		expect(refs.map((ref) => ref.address)).toEqual(["0x404d20", "0x404e10", "0x405c80"]);
		expect(refs.every((ref) => ref.kind === "call")).toBe(true);
		expect(refs.every((ref) => ref.target === "/dynamic-function/puts")).toBe(true);
	});

	test("appel par la case IAT/GOT : un seul site, en `call`, avec le vrai texte de l'instruction", () => {
		const { callers, refs } = ghidraImportRefs(model(), map, "getenv");
		expect(callers).toMatchObject([
			{ function: "/function/0x404d10:ram", name: "main", count: 1 },
			{ function: "/function/0x404e00:ram", name: "other", count: 1 },
		]);
		// le site porte une lecture de la case ET un appel vers l'externe : il sort une fois
		expect(refs.map((ref) => ref.address)).toEqual(["0x404d30", "0x404f00"]);
		expect(refs[0]).toMatchObject({ kind: "call", address: "0x404d30" });
		expect(refs[0]?.text.startsWith("call qword ptr [")).toBe(true);
	});

	test("un bloc détaché d'une fonction (hors `size`) lui est rattaché par son désassemblage", () => {
		const { refs } = ghidraImportRefs(model(), map, "getenv");
		expect(refs.find((ref) => ref.address === "0x404f00")?.function).toBe("/function/0x404e00:ram");
	});

	test("un site hors de toute fonction reste un site, sans appelant", () => {
		const { refs, callers } = ghidraImportRefs(model(), map, "puts");
		const orphan = refs.find((ref) => ref.address === "0x405c80");
		expect(orphan?.function).toBe("");
		expect(callers.some((entry) => entry.function === "")).toBe(false);
	});

	test("un import jamais appelé : trouvé, aucune référence", () => {
		expect(ghidraImportRefs(model(), map, "never")).toEqual({ found: true, library: "<EXTERNAL>", refs: [], callers: [] });
	});

	test("un nom inconnu n'est pas trouvé ; un modèle v12 (sans adresse) ne ment pas", () => {
		expect(ghidraImportRefs(model(), map, "absent")).toEqual({ found: false, refs: [], callers: [] });
		expect(ghidraImportRefs(model(), map, "legacy")).toMatchObject({ found: true, refs: [], callers: [] });
	});
});

describe("ghidraCallNode sur un import", () => {
	test("la racine est l'import, ses enfants les appelants", () => {
		const node = ghidraCallNode(model(), map, "/dynamic-function/puts", "callers", 1);
		expect(node).toMatchObject({ target: "/dynamic-function/puts", name: "puts", kind: "import" });
		expect(node.children?.map((child) => child.name)).toEqual(["main", "other"]);
	});

	test("profondeur 0 ou direction `callees` : pas d'enfants ; import inconnu : racine seule", () => {
		expect(ghidraCallNode(model(), map, "/dynamic-function/puts", "callers", 0).children).toBeUndefined();
		expect(ghidraCallNode(model(), map, "/dynamic-function/puts", "callees", 1).children).toBeUndefined();
		expect(ghidraCallNode(model(), map, "/dynamic-function/absent", "callers", 2).children).toBeUndefined();
	});
});

describe("ghidraDecompile : jeton d'un import appelé par sa case IAT/GOT", () => {
	test("le nom devient un `c.function` vers /dynamic-function/<nom>", () => {
		const withTokens = model({
			functions: [
				{
					...fn("00104d10", "main", 0x80, "void main(void){\n  getenv(\"b\");\n}"),
					tokens: [{ line: 2, col: 2, text: "getenv", type: "funcname", address: "00104d30" }],
				} as ReturnType<typeof fn>,
			],
		});
		const out = ghidraDecompile(withTokens, map, "/function/0x404d10:ram");
		const span = out?.spans.find((candidate) => candidate.target === "/dynamic-function/getenv");
		expect(span?.token).toBe("c.function");
	});
});
