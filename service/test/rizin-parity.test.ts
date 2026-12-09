/**
 * Modèle Rizin de parité (`rizin-p1`) : chaque route servie depuis les
 * commandes Rizin, avec des entrées **réelles** de `ls`.
 *
 * Les fixtures de ce fichier sont des extraits capturés dans le conteneur
 * (`aflj`, `iij`, `iEj`, `iSSj`, `iSj`, `pdfj` de `main`, `axtj`).
 */
import { describe, expect, test } from "bun:test";
import {
	addressRefs,
	buildRizinNames,
	calleesFromDisassembly,
	containingFunction,
	namedCallers,
	parseRizinExports,
	parseRizinFunctions,
	parseRizinImports,
	parseRizinSections,
	parseRizinSegments,
	loadedSegments,
	resolveRizinModel,
	searchRizinModel,
	segmentsFromSections,
	type RzModel,
} from "../src/engines/rizin-model";
import { formatDecompile, formatDisassembly } from "../src/engines/rizin-format";

const MAIN = "/function/0x404d10:Code_x86_64";
const context = { nameAt: () => null, functionAt: () => null };

// ---- extraits réels de `ls`
const aflj = [
	{ offset: 0x404670, name: "fcn.00404670", size: 16 },
	{ offset: 0x404d10, name: "main", size: 7568 },
	{ offset: 0x404d7a, name: "sym.imp.strncmp", size: 16 },
];
const iij = [
	{ ordinal: 1, bind: "GLOBAL", type: "FUNC", name: "__ctype_toupper_loc", plt: 0x404670 },
	{ ordinal: 2, bind: "GLOBAL", type: "FUNC", name: "getenv", plt: 0x404680 },
];
const iEj = [
	{ name: "_obstack_begin", vaddr: 0x40fc20, paddr: 0xf2d0, size: 296, type: "FUNC" },
	{ name: "obstack_alloc_failed_handler", vaddr: 0x4210e0, paddr: 0x21080, size: 8, type: "OBJ" },
];
const iSSj = [
	{ name: "PHDR", size: 728, vsize: 728, perm: "-r--", paddr: 64, vaddr: 0x400040, align: 8 },
	{ name: "LOAD0", size: 0x5000, vsize: 0x5000, perm: "r-x", paddr: 0, vaddr: 0x400000, align: 0x1000 },
];
const iSj = [
	{ name: "", size: 0, vsize: 0, perm: "----", type: "NULL", paddr: 0, vaddr: 0xffffffffffffffff },
	{ name: ".text", size: 0x3000, vsize: 0x3000, perm: "r-x", type: "PROGBITS", paddr: 0x1000, vaddr: 0x401000 },
];
const strings = [
	{ address: "0x400f89", fileOffset: 3977, section: ".dynstr", encoding: "ascii" as const, value: "__cxa_finalize", length: 14 },
];

describe("index/functions et imports", () => {
	test("les noms Rizin sont nettoyés et les fonctions triées", () => {
		const functions = parseRizinFunctions(aflj);
		expect(functions.map((entry) => entry.name)).toEqual(["sub_404670", "main", "strncmp"]);
		expect(functions.map((entry) => entry.address)).toEqual([0x404670, 0x404d10, 0x404d7a]);
		expect(functions[1]!.size).toBe(7568);
	});

	test("les imports sont des cibles /dynamic-function/<nom>", () => {
		const imports = parseRizinImports(iij);
		expect(imports).toHaveLength(2);
		expect(imports[0]).toEqual({ name: "__ctype_toupper_loc", address: 0x404670 });
	});
});

describe("index/exports et segments", () => {
	test("exports : nom nettoyé, adresse dans notre espace", () => {
		const exports = parseRizinExports(iEj as unknown as Array<Record<string, unknown>>);
		expect(exports[0]!.name).toBe("_obstack_begin");
		expect(exports[0]!.address).toBe(0x40fc20);
	});

	test("segments : permissions réelles de `iSSj` et comptage des fonctions", () => {
		const functions = parseRizinFunctions(aflj);
		const segments = parseRizinSegments(iSSj, functions, context);
		const load = segments.find((entry) => entry.name === "LOAD0")!;
		expect(load.perms).toBe("r-x");
		expect(load.functions).toBe(3);
		expect(segments.find((entry) => entry.name === "PHDR")!.perms).toBe("r--");
	});

	test("PE : segments reconstruits depuis les sections quand `iSSj` est vide", () => {
		const sections = parseRizinSections(iSj);
		expect(sections[0]!.address).toBeNull(); // vaddr UT64_MAX
		const functions = parseRizinFunctions(aflj);
		const segments = segmentsFromSections(sections, functions);
		expect(segments).toHaveLength(1);
		expect(segments[0]).toMatchObject({ name: ".text", start: 0x401000, perms: "r-x", fileSize: 0x3000 });
	});

	test("index/names couvre fonctions, imports, chaînes et exports", () => {
		const model: RzModel = {
			functions: parseRizinFunctions(aflj),
			imports: parseRizinImports(iij),
			exports: parseRizinExports(iEj.slice(0, 1) as unknown as Array<Record<string, unknown>>),
			segments: [],
			sections: [],
			strings,
		};
		const names = buildRizinNames(model);
		expect(names.find((entry) => entry.address === "0x404d10")!.target).toBe("/function/0x404d10:Code_x86_64");
		expect(names.find((entry) => entry.kind === "import")!.target).toBe("/dynamic-function/__ctype_toupper_loc");
		expect(names.find((entry) => entry.kind === "string")!.target).toBe("/string/0x400f89");
		expect(names.some((entry) => entry.kind === "global" || entry.kind === "function")).toBe(true);
		// Aucune fuite de nom Rizin.
		for (const entry of names) expect(entry.name).not.toMatch(/(?<![\w.])(?:_)?(?:sym|imp|fcn|data|obj|str|entry)\./);
	});
});

describe("index/segments : uniquement les PT_LOAD", () => {
	// En-têtes de programme bruts d'un ELF (13 sur `ls`), dont 4 `LOAD`.
	const raw = [
		{ name: "ehdr", size: 728, vsize: 728, perm: "rw-", paddr: 0, vaddr: 0x400000 },
		{ name: "PHDR", size: 728, vsize: 728, perm: "-r--", paddr: 64, vaddr: 0x400040 },
		{ name: "INTERP", size: 28, vsize: 28, perm: "-r--", paddr: 792, vaddr: 0x400318 },
		{ name: "NOTE", size: 48, vsize: 48, perm: "-r--", paddr: 824, vaddr: 0x400338 },
		{ name: "LOAD0", size: 0x3458, vsize: 0x3458, perm: "r--", paddr: 0, vaddr: 0x400000 },
		{ name: "GNU_RELRO", size: 0x1000, vsize: 0x1000, perm: "rw-", paddr: 0x2fd0, vaddr: 0x420fd0 },
		{ name: "LOAD1", size: 0x13091, vsize: 0x13091, perm: "r-x", paddr: 0x4000, vaddr: 0x404000 },
		{ name: "LOAD2", size: 0x7458, vsize: 0x7458, perm: "r--", paddr: 0x18000, vaddr: 0x418000 },
		{ name: "DYNAMIC", size: 0x1e0, vsize: 0x1e0, perm: "rw-", paddr: 0x2fd0, vaddr: 0x420fd0 },
		{ name: "LOAD3", size: 0x12a8, vsize: 0x2570, perm: "rw-", paddr: 0x1f000, vaddr: 0x420fd0 },
	];
	// Sections réelles : `ls` en a 31, on garde celles qui nomment les segments.
	const sections = [
		{ name: ".rela.dyn", address: 0x4003c0, fileOffset: 0x3c0, fileSize: 0x2a0, memorySize: 0x2a0, perms: "r--" },
		{ name: ".text", address: 0x404000, fileOffset: 0x4000, fileSize: 0x13091, memorySize: 0x13091, perms: "r-x" },
		{ name: ".rodata", address: 0x418000, fileOffset: 0x18000, fileSize: 0x7458, memorySize: 0x7458, perms: "r--" },
		{ name: ".init_array", address: 0x420fd0, fileOffset: 0x1f000, fileSize: 8, memorySize: 8, perms: "rw-" },
		{ name: ".data.rel.ro", address: 0x421000, fileOffset: 0x1f030, fileSize: 0x2a8, memorySize: 0x2a8, perms: "rw-" },
		{ name: ".bss", address: 0x422000, fileOffset: 0x1f2d8, fileSize: 0, memorySize: 0x2000, perms: "rw-" },
	];
	const functions = [
		{ address: 0x404670, name: "sub_404670", size: 16 },
		{ address: 0x404d10, name: "main", size: 7568 },
	];

	test("4 entrées, nommées comme les autres moteurs, permissions du PT_LOAD", () => {
		const segments = loadedSegments(raw, sections as never, functions);
		expect(segments).toHaveLength(4);
		expect(segments.map((entry) => entry.name)).toEqual([".rela.dyn", ".text", ".rodata", ".data.rel.ro"]);
		expect(segments.map((entry) => entry.perms)).toEqual(["r--", "r-x", "r--", "rw-"]);
		expect(segments[1]!.functions).toBe(2);
		// Les en-têtes de programme ne sont plus publiés.
		for (const name of ["ehdr", "PHDR", "INTERP", "NOTE", "GNU_RELRO", "DYNAMIC"]) {
			expect(segments.some((entry) => entry.name === name)).toBe(false);
		}
	});

	test("sans sections (sample-stripped) : seg_0… et permissions réelles", () => {
		const segments = loadedSegments(
			[
				{ name: "LOAD0", size: 0x708, vsize: 0x708, perm: "r--", paddr: 0, vaddr: 0x400000 },
				{ name: "LOAD1", size: 0xf79, vsize: 0xf79, perm: "r-x", paddr: 0x1000, vaddr: 0x401000 },
				{ name: "LOAD2", size: 0x430, vsize: 0x430, perm: "r--", paddr: 0x2000, vaddr: 0x402000 },
				{ name: "LOAD3", size: 0x298, vsize: 0x298, perm: "rw-", paddr: 0x3d98, vaddr: 0x403d98 },
			],
			[],
			functions,
		);
		expect(segments.map((entry) => entry.name)).toEqual(["seg_0", "seg_1", "seg_2", "seg_3"]);
		expect(segments.map((entry) => entry.perms)).toEqual(["r--", "r-x", "r--", "rw-"]);
	});
});

describe("xrefs/from : callees depuis pdfj", () => {
	const ops = [
		{ offset: 0x404d4c, type: "call", jump: 0x404900, disasm: "call sym.imp.strrchr" },
		{ offset: 0x404d7a, type: "call", jump: 0x404710, disasm: "call sym.imp.strncmp" },
		{ offset: 0x404d95, type: "call", jump: 0x404710, disasm: "call sym.imp.strncmp" },
		{ offset: 0x404dce, type: "call", jump: 0x406470, disasm: "call fcn.00406470" },
		{ offset: 0x404dd0, type: "icall", disasm: "call qword [rax]" },
		{ offset: 0x405000, type: "mov", ptr: 0x400f89, disasm: "lea rdi, str.__cxa_finalize" },
	];

	test("imports fusionnés par cible, sites réels, appels indirects marqués", () => {
		const functions = parseRizinFunctions(aflj);
		const { callees, data, indirectSites } = calleesFromDisassembly({ ops, functions, strings, context });
		const strncmp = callees.find((entry) => entry.name === "strncmp")!;
		expect(strncmp).toMatchObject({ kind: "import", target: "/dynamic-function/strncmp", count: 2 });
		expect(strncmp.sites).toEqual(["0x404d7a", "0x404d95"]);
		expect(callees.find((entry) => entry.name === "sub_406470")!.kind).toBe("function");
		// Aucune pseudo-cible : le site indirect part dans `indirectSites`.
		expect(indirectSites).toEqual(["0x404dd0"]);
		expect(callees.some((entry) => entry.name === "indirect")).toBe(false);
		for (const entry of callees) expect(entry.target).not.toBe("indirect");
		// Une référence de donnée vers une chaîne connue.
		expect(data[0]).toMatchObject({ address: "0x400f89", kind: "string" });
	});

	test("aucune callee ne porte de nom Rizin", () => {
		const functions = parseRizinFunctions(aflj);
		const { callees } = calleesFromDisassembly({ ops, functions, strings, context });
		for (const entry of callees) expect(entry.name).not.toMatch(/sym\.|fcn\./);
	});
});

describe("appelants nommés (xrefs)", () => {
	test("la fonction contenante est nommée, sinon sub_<adresse>", () => {
		const functions = parseRizinFunctions(aflj);
		const callers = namedCallers(
			[
				{ from: 0x404e00, to: 0x404d10, type: "CALL" },
				{ from: 0x404e10, to: 0x404d10, type: "CALL" },
				{ from: 0x409999, to: 0x404d10, type: "CALL" },
			],
			functions,
		);
		// 0x404e00 et 0x404e10 tombent dans main (0x404d10 + 7568), 0x409999 non.
		expect(callers[0]!.name).toBe("main");
		expect(callers[0]!.count).toBe(2);
		expect(callers[1]!.name).toBe("sub_409999");
		expect(callers[1]!.function).toBe("/function/0x409999:Code_x86_64");
	});

	test("containingFunction prend la plus petite fonction qui contient", () => {
		const functions = [
			{ address: 0x404000, name: "outer", size: 0x1000 },
			{ address: 0x404100, name: "inner", size: 0x10 },
		];
		expect(containingFunction(functions, 0x404104)!.name).toBe("inner");
		expect(containingFunction(functions, 0x404900)!.name).toBe("outer");
		expect(containingFunction(functions, 0x500000)).toBeNull();
	});
});

describe("xrefs/address, resolve et search", () => {
	test("addressRefs donne fonction, type et cible", () => {
		const functions = parseRizinFunctions(aflj);
		const refs = addressRefs(
			[{ from: 0x404e00, to: 0x404d10, type: "CALL" }],
			functions,
			{ instructionText: () => "call main" },
		);
		expect(refs[0]).toMatchObject({ kind: "call", target: "0x404d10", address: "0x404e00", text: "call main" });
		expect(refs[0]!.function).toBe("/function/0x404d10:Code_x86_64");
	});

	test("resolve : adresse, instruction, donnée, nom, inconnu", () => {
		const model = { functions: parseRizinFunctions(aflj), segments: parseRizinSegments(iSSj, [], context), imports: [], exports: [], sections: [], strings };
		expect(resolveRizinModel(model, "0x404d10").kind).toBe("function");
		expect(resolveRizinModel(model, "0x404e00").kind).toBe("instruction");
		expect(resolveRizinModel(model, "0x400040").kind).toBe("data");
		expect(resolveRizinModel(model, "main").kind).toBe("function");
		expect(resolveRizinModel(model, "zzz").kind).toBe("none");
	});

	test("search couvre fonctions, imports et chaînes", () => {
		const model = {
			functions: parseRizinFunctions(aflj),
			imports: parseRizinImports(iij),
			exports: [],
			segments: [],
			sections: [],
			strings,
		};
		const hits = searchRizinModel(model, "str", 50);
		expect(hits.some((hit) => hit.name === "strncmp")).toBe(true);
		expect(searchRizinModel(model, "__cxa", 50)[0]!.function).toBe("/string/0x400f89");
	});
});

describe("rendu : avertissements et cibles bb_", () => {
	test("les warnings sortent du C, lignes et spans restent cohérents", () => {
		const code = "// WARNING: no calling convention set\n// WARNING: bad data\nundefined4 main(void)\n{\n    return 0;\n}\n";
		const start = code.indexOf("undefined4");
		const decompile = formatDecompile(
			{ code, annotations: [{ type: "offset", offset: 0x404d10, start, end: start + 10 }] },
			MAIN,
			context,
		);
		expect(decompile.warnings).toEqual(["// WARNING: no calling convention set", "// WARNING: bad data"]);
		expect(decompile.code.startsWith("undefined4 main(void)")).toBe(true);
		expect(decompile.lines).toHaveLength(decompile.code.split("\n").length);
		expect(decompile.lines[0]!.addresses).toEqual(["0x404d10"]);
		for (const span of decompile.spans ?? []) expect(span.line).toBeLessThan(decompile.lines.length);
	});

	test("une cible de saut intra-fonction est rendue bb_0x…, target inchangé", () => {
		const ops = [
			{ offset: 0x404d10, type: "cjmp", jump: 0x404d20, fail: 0x404d30, opcode: "jle 0x404d20", disasm: "jle 0x404d20" },
			{ offset: 0x404d30, type: "jmp", jump: 0x500000, opcode: "jmp 0x500000", disasm: "jmp 0x500000" },
		];
		const disasm = formatDisassembly({ ops }, MAIN, "main", context, { start: 0x404d10, end: 0x404d60 });
		const inside = disasm.instructions[0]!;
		expect(inside.operands).toBe("bb_0x404d20");
		expect(inside.target).toBe("0x404d20");
		expect(inside.tokens!.map((token) => token.text).join("")).toBe("jle bb_0x404d20");
		// Hors bornes : inchangé.
		expect(disasm.instructions[1]!.operands).toBe("0x500000");
	});
});
