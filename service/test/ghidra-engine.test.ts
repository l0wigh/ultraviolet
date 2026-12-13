/**
 * Moteur ghidra — tests **déterministes** : aucune analyse Ghidra n'est lancée,
 * aucune horloge, aucun réseau. On vérifie la lecture du `model.json`, le
 * rebasage des adresses (Ghidra → espace du service) et le cycle de vie du
 * moteur sur un dossier temporaire.
 */
import { describe, expect, test, beforeAll, afterAll } from "bun:test";
import { appendFileSync, chmodSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
	ghidraDecompile,
	ghidraDisasm,
	ghidraExports,
	ghidraFunctions,
	ghidraImports,
	ghidraNames,
	ghidraSegments,
	ghidraStrings,
	parseGhidraModel,
	parseHex,
	toServiceAddress,
	MODEL_FORMAT_VERSION,
} from "../src/engines/ghidra-model";
import { GhidraEngine } from "../src/engines/ghidra-engine";
import { buildAddressMap, type AddressMap } from "../src/engines/address-map";
import { readWholeFile } from "../src/binary";

/** `model.json` réduit : deux fonctions, dont `main` à l'adresse de Ghidra. */
const FIXTURE = {
	program: "ls",
	modelVersion: 10,
	imageBase: "0x100000",
	functions: [
		{
			entry: "00104d10",
			name: "main",
			size: 7568,
			signature: "int main(int argc, char **argv)",
			c: "int main(int argc,char **argv){return 0;}",
			tokens: [
				{ text: "main", line: 2, col: 4 },
				{ text: "getopt_long", line: 20, col: 4, address: "00104a4b" },
			],
			params: [{ name: "argc", type: "int" }],
			locals: [{ name: "local_18", type: "int", size: 4 }],
		},
		{
			entry: "00104000",
			name: "_DT_INIT",
			size: 6,
			signature: "undefined _DT_INIT()",
			c: "void _DT_INIT(void){}",
			tokens: [],
			params: [],
			locals: [],
			highvars: [],
		},
	],
	imports: [{ name: "getopt_long" }],
	exports: [{ name: "_init", address: "00104000" }],
	segments: [{ name: ".text", start: "00104000", end: "0012bfff", size: 163840, r: true, w: false, x: true }],
	strings: [{ address: "0012c000", value: "--help" }],
	xrefs: [{ from: "00104a4b", to: "00104260", type: "UNCONDITIONAL_CALL" }],
	disasm: [{ entry: "00104d10", lines: [{ address: "00104a4b", text: "CALL getopt_long" }] }],
	stats: { functionsWithTokenAddresses: 1 },
};

/** `AddressMap` de test : base PIE canonique, sans lire de binaire. */
const map: AddressMap = {
	delta: 0x300000,
	base: 0x400000,
	format: "elf",
	toCanonical: (address) => address + 0x300000,
	toEngine: (address) => address - 0x300000,
	toFileOffset: () => null,
	toCanonicalFromOffset: () => null,
};

describe("lecture du model.json ghidra", () => {
	test("parse un modèle valide", () => {
		const model = parseGhidraModel(JSON.stringify(FIXTURE));
		expect(model).not.toBeNull();
		expect(model!.functions.length).toBe(2);
		expect(model!.functions[0]!.name).toBe("main");
		expect(model!.stats?.functionsWithTokenAddresses).toBe(1);
	});

	test("refuse un JSON invalide ou d'une autre forme", () => {
		expect(parseGhidraModel("pas du json")).toBeNull();
		expect(parseGhidraModel("{}")).toBeNull();
		expect(parseGhidraModel(JSON.stringify({ functions: [], imageBase: 12 }))).toBeNull();
	});

	test("parseHex accepte les deux écritures et refuse le reste", () => {
		expect(parseHex("0x404d10")).toBe(0x404d10);
		expect(parseHex("00104d10")).toBe(0x104d10);
		expect(parseHex("")).toBeNull();
		expect(parseHex("nexistepas")).toBeNull();
	});

	test("les tokens et leur adresse d'instruction sont conservés", () => {
		const model = parseGhidraModel(JSON.stringify(FIXTURE))!;
		const token = model.functions[0]!.tokens.find((t) => t.text === "getopt_long");
		expect(token).toBeDefined();
		expect(token!.address).toBe("00104a4b");
	});
});

describe("rebasage des adresses ghidra", () => {
	test("ghidra → service : -imageBase +base", () => {
		const model = parseGhidraModel(JSON.stringify(FIXTURE))!;
		// Ghidra : main à 0x104d10, base d'image 0x100000, base canonique 0x400000.
		expect(toServiceAddress(model, map, 0x104d10)).toBe(0x404d10);
	});

	test("les fonctions sortent triées, avec l'identifiant du service", () => {
		const model = parseGhidraModel(JSON.stringify(FIXTURE))!;
		const functions = ghidraFunctions(model, map);
		expect(functions.map((f) => f.address)).toEqual(["0x404000", "0x404d10"]);
		expect(functions[1]!.id).toBe("/function/0x404d10:Code_x86_64");
		expect(functions[1]!.name).toBe("main");
		expect(functions[1]!.size).toBe(7568);
	});
});

describe("GhidraEngine — cycle de vie sans analyse", () => {
	let dir: string;

	beforeAll(() => {
		dir = mkdtempSync(join(tmpdir(), "uv-ghidra-test-"));
	});

	afterAll(() => {
		rmSync(dir, { recursive: true, force: true });
	});

	test("modelPath est dans le dossier ghidra/ du projet", () => {
		const engine = new GhidraEngine({ analyze: "/ghidra/support/analyzeHeadless", scripts: "/app/ghidra-scripts" });
		expect(engine.modelPath("abc", `${dir}/abc/ls`)).toBe(`${dir}/abc/ghidra/model.json`);
	});

	test("healthSync est faux tant que model.json est absent", () => {
		const engine = new GhidraEngine({ analyze: "x", scripts: "y" });
		mkdirSync(join(dir, "p1"), { recursive: true });
		writeFileSync(join(dir, "p1", "ls"), "binaire", "utf8");
		expect(engine.healthSync("p1", `${dir}/p1/ls`)).toBe(false);
		// fichier présent mais vide : toujours faux (écriture atomique du script)
		mkdirSync(join(dir, "p1", "ghidra"), { recursive: true });
		writeFileSync(join(dir, "p1", "ghidra", "model.json"), "", "utf8");
		expect(engine.healthSync("p1", `${dir}/p1/ls`)).toBe(false);
		// contenu écrit : vrai
		writeFileSync(join(dir, "p1", "ghidra", "model.json"), JSON.stringify(FIXTURE), "utf8");
		expect(engine.healthSync("p1", `${dir}/p1/ls`)).toBe(true);
	});

	test("functions lit le modèle et rebase les adresses", async () => {
		const engine = new GhidraEngine({ analyze: "x", scripts: "y" });
		mkdirSync(join(dir, "p2"), { recursive: true });
		// Binaire réel (ELF) : `functions` construit l'AddressMap du fichier.
		const binary = join(dir, "p2", "ls");
		mkdirSync(join(dir, "p2", "ghidra"), { recursive: true });
		writeFileSync(binary, readWholeFile("/bin/true"));
		writeFileSync(join(dir, "p2", "ghidra", "model.json"), JSON.stringify(FIXTURE), "utf8");
		const expectedMap = buildAddressMap(readWholeFile(binary));
		const functions = await engine.functions("p2", binary);
		expect(functions.length).toBe(2);
		expect(functions[1]!.address).toBe(`0x${(0x104d10 - 0x100000 + expectedMap.base).toString(16)}`);
		expect(functions[1]!.id.startsWith("/function/0x")).toBe(true);
	});

	test("functions échoue proprement sans model.json", async () => {
		const engine = new GhidraEngine({ analyze: "x", scripts: "y" });
		mkdirSync(join(dir, "p3"), { recursive: true });
		writeFileSync(join(dir, "p3", "ls"), "binaire", "utf8");
		await expect(engine.functions("p3", `${dir}/p3/ls`)).rejects.toThrow("model.json is not ready");
	});

	test("completion est faux pour un projet jamais lancé", async () => {
		const engine = new GhidraEngine({ analyze: "x", scripts: "y" });
		expect(await engine.completion("inconnu")).toBe(false);
	});
});

// ---------------------------------------------------------------------------
// Bloc B — routes simples : imports, exports, segments, names, strings.
// Fixture enrichie (sections du Bloc A), adresses déjà rebasées.
// ---------------------------------------------------------------------------
const RICH = {
	program: "ls",
	format: "Executable and Linking Format (ELF)",
	language: "x86:LE:64:default",
	modelVersion: 10,
	imageBase: "0x100000",
	functions: [
		{ entry: "00104d10", name: "main", size: 100, signature: "int main()", c: "", tokens: [], params: [], locals: [] },
		{ entry: "00104260", name: "getopt_long", size: 6, signature: "void getopt_long()", c: "", tokens: [], params: [], locals: [] },
	],
	imports: [
		{ name: "getenv", library: "<EXTERNAL>" },
		{ name: "__ctype_toupper_loc", library: "<EXTERNAL>" },
	],
	exports: [
		{ name: "_DT_INIT", address: "00104000" },
		{ name: "main_export", address: "00104d10" },
	],
	segments: [
		{ name: ".text", start: "00104000", end: "0012bfff", size: 163840, r: true, w: false, x: true, initialized: true, perms: "r-x" },
		{ name: ".bss", start: "0012c000", end: "0012cfff", size: 4096, r: true, w: true, x: false, initialized: false, perms: "rw-" },
	],
	strings: [
		{ address: "0012c100", value: "--help", length: 6, type: "TerminatedCString", block: ".rodata", blockOffset: 0 },
		{ address: "0012c200", value: "ab", length: 2, type: "unicode", block: ".rodata", blockOffset: 16 },
	],
	names: [
		{ address: "00104d10", name: "main", type: "Function" },
		{ address: "0012c100", name: "s_help", type: "Label" },
		{ address: "0012c300", name: "g_optind", type: "Label" },
	],
	literals: [{ address: "001003b0", value: "0x11", type: "dword", size: 4 }],
	calls: [{ entry: "00104d10", callees: [{ site: "00104a4b", to: "00104260", name: "getopt_long" }] }],
	xrefs: [], disasm: [],
	stats: { functionsWithTokenAddresses: 0 },
};

/** Même mapping, mais avec un offset fichier calculable. */
const mapWithOffsets: AddressMap = { ...map, toFileOffset: (address) => address - 0x400000 };

describe("routes simples ghidra — imports / exports", () => {
	test("imports : id `/dynamic-function/<nom>`, triés, bibliothèque conservée", () => {
		const model = parseGhidraModel(JSON.stringify(RICH))!;
		const imports = ghidraImports(model);
		expect(imports.length).toBe(2);
		expect(imports[0]!.name).toBe("__ctype_toupper_loc");
		expect(imports[0]!.id).toBe("/dynamic-function/__ctype_toupper_loc");
		expect(imports[1]!.library).toBe("<EXTERNAL>");
	});

	test("exports : adresses rebasées, `target` seulement si une fonction y commence", () => {
		const model = parseGhidraModel(JSON.stringify(RICH))!;
		const exports = ghidraExports(model, map);
		expect(exports.map((e) => e.address)).toEqual(["0x404000", "0x404d10"]);
		expect(exports[0]!.target).toBeUndefined();
		expect(exports[1]!.target).toBe("/function/0x404d10:Code_x86_64");
	});
});

describe("routes simples ghidra — segments / names / strings", () => {
	test("segments : permissions réelles, virtualSize, fonctions comptées dedans", () => {
		const model = parseGhidraModel(JSON.stringify(RICH))!;
		const segments = ghidraSegments(model, mapWithOffsets);
		expect(segments.length).toBe(2);
		const text = segments.find((s) => s.name === ".text")!;
		expect(text.start).toBe("0x404000");
		expect(text.end).toBe("0x42bfff");
		expect(text.perms).toBe("r-x");
		expect(text.virtualSize).toBe(163840);
		expect(text.fileOffset).toBe(0x4000);
		expect(text.functions).toBe(2);
		const bss = segments.find((s) => s.name === ".bss")!;
		expect(bss.perms).toBe("rw-");
		expect(bss.functions).toBe(0);
	});

	test("names : fonctions, imports, chaînes puis symboles Ghidra", () => {
		const model = parseGhidraModel(JSON.stringify(RICH))!;
		const names = ghidraNames(model, map);
		const kinds = names.map((n) => n.kind);
		expect(kinds.filter((k) => k === "function").length).toBe(2);
		expect(kinds.filter((k) => k === "import").length).toBe(2);
		expect(kinds.filter((k) => k === "string").length).toBe(2);
		expect(kinds.filter((k) => k === "label").length).toBe(2);
		const main = names.find((n) => n.name === "main" && n.kind === "function")!;
		expect(main.address).toBe("0x404d10");
		expect(main.target).toBe("/function/0x404d10:Code_x86_64");
		expect(main.renamed).toBe(false);
		const imp = names.find((n) => n.kind === "import")!;
		expect(imp.target.startsWith("/dynamic-function/")).toBe(true);
		expect(imp.address).toBe("");
	});

	test("strings : rebasées, fileOffset calculé, encodage déduit du type", () => {
		const model = parseGhidraModel(JSON.stringify(RICH))!;
		const strings = ghidraStrings(model, mapWithOffsets);
		expect(strings.length).toBe(2);
		expect(strings[0]!.address).toBe("0x42c100");
		expect(strings[0]!.fileOffset).toBe(0x2c100);
		expect(strings[0]!.encoding).toBe("ascii");
		expect(strings[0]!.section).toBe(".rodata");
		expect(strings[1]!.encoding).toBe("utf-16le");
	});
});

// ---------------------------------------------------------------------------
// Bloc E — C décompilé, désassemblage, liaison C↔asm.
// ---------------------------------------------------------------------------
const WITH_CODE = {
	...RICH,
	functions: [
		{
			entry: "00104d10",
			name: "main",
			size: 100,
			signature: "int main()",
			c: "int main(int argc,char **argv)\n{\n  getopt_long(argc,argv,\"ab\",0,0);\n  return 0;\n}",
			tokens: [
				{ text: "int", line: 1, col: 0 },
				{ text: "main", line: 1, col: 4, address: "00104d10" },
				{ text: "getopt_long", line: 3, col: 2, address: "00104a4b" },
				{ text: "(", line: 3, col: 13 },
				{ text: "argc", line: 3, col: 14, address: "00104a4b" },
				{ text: "0", line: 3, col: 40, address: "00104a4b" },
			],
			warnings: ["/* WARNING: Unknown calling convention */"],
			params: [], locals: [],
		},
		{ entry: "00104260", name: "getopt_long", size: 6, signature: "void getopt_long()", c: "", tokens: [], params: [], locals: [] },
	],
	disasm: [
		{ entry: "00104d10", lines: [
			{ address: "00104d10", text: "PUSH RBP", mnemonic: "PUSH", operands: "RBP", bytes: "55", length: 1, isCall: false },
			{ address: "00104a4b", text: "CALL getopt_long", mnemonic: "CALL", operands: "getopt_long", bytes: "e800000000", length: 5, isCall: true },
			{ address: "00104d50", text: "RET", mnemonic: "RET", operands: "", bytes: "c3", length: 1, isCall: false },
		] },
	],
	xrefs: [{ from: "00104a4b", to: "00104260", type: "UNCONDITIONAL_CALL", isCall: true }],
};

describe("Bloc E — C décompilé et clic C→asm", () => {
	test("un token de code porte l'adresse de son instruction", () => {
		const model = parseGhidraModel(JSON.stringify(WITH_CODE))!;
		const decompile = ghidraDecompile(model, map, "/function/0x404d10:Code_x86_64")!;
		// `spans[].line` est 0-based (fix `ghidra-span-line`) : la 3ᵉ ligne du C
		// est l'index 2, et se découpe avec `code.split("\n")[span.line]`.
		const span = decompile.spans.find((s) => s.start === 2 && s.line === 2)!;
		expect(span).toBeDefined();
		expect(decompile.code.split("\n")[span.line]!.slice(span.start, span.end)).toBe("getopt_long");
	});

	test("lines[].addresses donne l'inverse : instruction → ligne C", () => {
		const model = parseGhidraModel(JSON.stringify(WITH_CODE))!;
		const decompile = ghidraDecompile(model, map, "/function/0x404d10:Code_x86_64")!;
		// ligne 3 (index 2) : les tokens adressés pointent sur 0x404a4b
		expect(decompile.lines[2]!.addresses).toContain("0x404a4b");
		expect(decompile.lines[2]!.addresses).not.toContain("0x404d10");
	});

	test("les séparateurs n'ont pas d'adresse inventée", () => {
		const model = parseGhidraModel(JSON.stringify(WITH_CODE))!;
		const decompile = ghidraDecompile(model, map, "/function/0x404d10:Code_x86_64")!;
		// Les 6 tokens deviennent des spans — y compris `int` et `(`, qui n'ont
		// **pas** d'adresse : ils sont colorés, mais n'alimentent jamais
		// `lines[].addresses` (aucune adresse inventée).
		expect(decompile.spans.length).toBe(6);
		const addresses = decompile.lines.flatMap((line) => line.addresses);
		expect(addresses).not.toContain("0x0");
		expect(new Set(addresses).size).toBe(addresses.length); // pas de doublon
		const openSpan = decompile.spans.find((s) => decompile.code.split("\n")[s.line]!.slice(s.start, s.end) === "(");
		expect(openSpan).toBeDefined();
		expect(openSpan!.target).toBeUndefined();
	});

	test("un token qui désigne une fonction reçoit une cible canonique", () => {
		const model = parseGhidraModel(JSON.stringify(WITH_CODE))!;
		const decompile = ghidraDecompile(model, map, "/function/0x404d10:Code_x86_64")!;
		const span = decompile.spans.find((s) => s.start === 4 && s.line === 0)!;
		expect(span.token).toBe("c.function");
		expect(span.target).toBe("/function/0x404d10:Code_x86_64");
	});
});

describe("Bloc E — désassemblage ghidra", () => {
	test("instructions au format du contrat, octets et mnémonique inclus", () => {
		const model = parseGhidraModel(JSON.stringify(WITH_CODE))!;
		const disasm = ghidraDisasm(model, map, "/function/0x404d10:Code_x86_64")!;
		expect(disasm.name).toBe("main");
		expect(disasm.instructions.length).toBe(3);
		// `tokens` fait partie du contrat depuis la coloration (`uv-ghidra-color-1`) :
		// on vérifie les champs de navigation, puis la tokenisation séparément.
		const call = disasm.instructions[1]!;
		expect({
			address: call.address,
			bytes: call.bytes,
			mnemonic: call.mnemonic,
			operands: call.operands,
			kind: call.kind,
			target: call.target,
			targetFunction: call.targetFunction,
		}).toEqual({
			address: "0x404a4b", bytes: "e800000000", mnemonic: "call", operands: "getopt_long",
			kind: "call", target: "0x404260", targetFunction: "/function/0x404260:Code_x86_64",
		});
		expect(call.tokens!.map((token) => token.text).join("")).toBe("call getopt_long");
	});

	test("RET est classé `ret`, une instruction inconnue `other`", () => {
		const model = parseGhidraModel(JSON.stringify(WITH_CODE))!;
		const disasm = ghidraDisasm(model, map, "/function/0x404d10:Code_x86_64")!;
		expect(disasm.instructions[2]!.kind).toBe("ret");
		expect(disasm.instructions[0]!.kind).toBe("other");
	});

	test("fonction inconnue → null (la route répond 404)", () => {
		const model = parseGhidraModel(JSON.stringify(WITH_CODE))!;
		expect(ghidraDecompile(model, map, "/function/0x999999:Code_x86_64")).toBeNull();
		expect(ghidraDisasm(model, map, null)).toBeNull();
	});
});

// ---------------------------------------------------------------------------
// Bloc 3.1 — persistance `.gpr` : analyse (import) vs réouverture (-process).
// ---------------------------------------------------------------------------
describe("GhidraEngine — projet .gpr persistant", () => {
	const engine = new GhidraEngine({ analyze: "/ghidra/support/analyzeHeadless", scripts: "/app/ghidra-scripts" });
	const binary = "/data/projects/abc/ls";
	const model = "/data/projects/abc/ghidra/model.json";

	test("l'analyse complète importe et NE supprime PAS le projet", () => {
		const args = engine.analysisArgs(binary, model);
		expect(args).toContain("-import");
		expect(args).toContain(binary);
		// le projet .gpr doit survivre : plus de -deleteProject
		expect(args).not.toContain("-deleteProject");
		expect(args[0]).toBe("/data/projects/abc/ghidra/ghidra-gpr");
		expect(args[1]).toBe("uv");
		// export allégé : le C vient à la demande (G2)
		expect(args.slice(-3)).toEqual(["ExportModel.java", model, "skipDecompile"]);
	});

	test("la réouverture traite le projet existant sans ré-analyser", () => {
		const args = engine.reopenArgs(binary, model);
		expect(args).toContain("-process");
		expect(args).toContain("-noanalysis");
		expect(args).not.toContain("-import");
		expect(args).not.toContain("-deleteProject");
		expect(args[0]).toBe("/data/projects/abc/ghidra/ghidra-gpr");
		expect(args.slice(-3)).toEqual(["ExportModel.java", model, "skipDecompile"]);
	});

	test("la réouverture de repli (fullExport) garde l'export complet, comme avant le G2", () => {
		expect(engine.reopenArgs(binary, model, { fullExport: true }).slice(-2)).toEqual(["ExportModel.java", model]);
	});

	test("gprDir est le même pour les deux chemins", () => {
		expect(engine.gprDir("abc", binary)).toBe("/data/projects/abc/ghidra/ghidra-gpr");
	});
});

// ---------------------------------------------------------------------------
// Sous-bloc 3.1b — cache du modèle : pas de relecture ni de reparse.
// ---------------------------------------------------------------------------
describe("GhidraEngine — cache du modèle parsé", () => {
	function engineWithCounters() {
		const counters = { reads: 0, stats: 0 };
		const state = { stamp: "1:100" };
		const engine = new GhidraEngine({
			analyze: "x",
			scripts: "y",
			readModel: () => {
				counters.reads += 1;
				return JSON.stringify(RICH);
			},
			statModel: () => {
				counters.stats += 1;
				return { stamp: state.stamp };
			},
		});
		return { engine, counters, state };
	}

	test("deux lectures consécutives ne lisent le fichier qu'une fois", async () => {
		const { engine, counters } = engineWithCounters();
		const first = await engine.model("p", "/data/p/ls");
		const second = await engine.model("p", "/data/p/ls");
		expect(first).not.toBeNull();
		expect(second).toBe(first); // même objet : aucun reparse
		expect(counters.reads).toBe(1);
		expect(counters.stats).toBe(2); // le stat, lui, est refait (léger)
	});

	test("un fichier réécrit (mtime/taille différents) invalide le cache", async () => {
		const { engine, counters, state } = engineWithCounters();
		await engine.model("p", "/data/p/ls");
		state.stamp = "2:300"; // le modèle a été réexporté
		const after = await engine.model("p", "/data/p/ls");
		expect(after).not.toBeNull();
		expect(counters.reads).toBe(2);
	});

	test("invalidate() force la relecture suivante", async () => {
		const { engine, counters } = engineWithCounters();
		await engine.model("p", "/data/p/ls");
		engine.invalidate("p", "/data/p/ls");
		await engine.model("p", "/data/p/ls");
		expect(counters.reads).toBe(2);
	});

	test("fichier absent : pas de cache, réponse null", async () => {
		const engine = new GhidraEngine({ analyze: "x", scripts: "y", readModel: () => "{}", statModel: () => null });
		expect(await engine.model("p", "/data/p/ls")).toBeNull();
	});

	test("JSON illisible : null et rien en cache", async () => {
		let reads = 0;
		const engine = new GhidraEngine({
			analyze: "x",
			scripts: "y",
			readModel: () => {
				reads += 1;
				return "pas du json";
			},
			statModel: () => ({ stamp: "1:1" }),
		});
		expect(await engine.model("p", "/data/p/ls")).toBeNull();
		expect(await engine.model("p", "/data/p/ls")).toBeNull();
		expect(reads).toBe(2); // pas de mise en cache d'un échec
	});
});

// ---------------------------------------------------------------------------
// Version de format du modèle (`uv-ghidra-decompopts-1`) : un `model.json`
// d'une autre version est refusé, pour déclencher une ré-export par réouverture
// (`-process -noanalysis`) et jamais servir un C calculé avec d'autres options.
// ---------------------------------------------------------------------------
describe("GhidraEngine — version de format du modèle", () => {
	test("un modèle de la version courante est servi", async () => {
		const engine = new GhidraEngine({
			analyze: "x",
			scripts: "y",
			readModel: () => JSON.stringify({ ...RICH, modelVersion: 10 }),
			statModel: () => ({ stamp: "1:1" }),
		});
		expect(await engine.model("p", "/data/p/ls")).not.toBeNull();
	});

	test("un modèle v1 (sans `modelVersion`) est refusé : ré-export à venir", async () => {
		// `RICH` porte la version courante pour les autres tests : on la retire ici.
		const { modelVersion: _omitted, ...v1 } = JSON.parse(JSON.stringify(RICH)) as Record<string, unknown>;
		void _omitted;
		const engine = new GhidraEngine({
			analyze: "x",
			scripts: "y",
			readModel: () => JSON.stringify(v1),
			statModel: () => ({ stamp: "1:1" }),
		});
		expect(await engine.model("p", "/data/p/ls")).toBeNull();
	});

	test("une version future est refusée aussi (jamais devinée)", async () => {
		const engine = new GhidraEngine({
			analyze: "x",
			scripts: "y",
			readModel: () => JSON.stringify({ ...RICH, modelVersion: 99 }),
			statModel: () => ({ stamp: "1:1" }),
		});
		expect(await engine.model("p", "/data/p/ls")).toBeNull();
	});

	test("`functions` refuse aussi un modèle périmé (pas de C d'une autre version)", async () => {
		const engine = new GhidraEngine({
			analyze: "x",
			scripts: "y",
			readModel: () => JSON.stringify(RICH),
			statModel: () => ({ stamp: "1:1" }),
		});
		const { modelVersion: _omitted2, ...v1 } = JSON.parse(JSON.stringify(RICH)) as Record<string, unknown>;
		void _omitted2;
		const stale = new GhidraEngine({
			analyze: "x",
			scripts: "y",
			readModel: () => JSON.stringify(v1),
			statModel: () => ({ stamp: "1:1" }),
		});
		await expect(stale.functions("p", "/data/p/ls")).rejects.toThrow();
	});
});

// ---------------------------------------------------------------------------
// Migration de version du modèle (`uv-ghidra-migration-1`) : un modèle v1 sur un
// projet `ready` doit être vu comme **périmé** (et non « absent »), pour que
// `open` déclenche la ré-export par réouverture au lieu de servir un 503 à vie.
// ---------------------------------------------------------------------------
describe("GhidraEngine — détection de migration", () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-ghidra-migr-"));

	test("modelVersionAt lit l'en-tête : v2 explicite, absence = v1", () => {
		const engine = new GhidraEngine({ analyze: "x", scripts: "y" });
		const v2 = join(dir, "v2-model.json");
		const v1 = join(dir, "v1-model.json");
		writeFileSync(v2, JSON.stringify({ modelVersion: 10, program: "ls", imageBase: "0x100000", functions: [] }), "utf8");
		writeFileSync(v1, JSON.stringify({ program: "ls", imageBase: "0x100000", functions: [] }), "utf8");
		expect(engine.modelVersionAt(v2)).toBe(MODEL_FORMAT_VERSION);
		expect(engine.modelVersionAt(v1)).toBe(1);
		expect(engine.modelVersionAt(join(dir, "absent.json"))).toBeNull();
	});

	test("healthSync refuse un modèle v1, accepte un modèle v2", () => {
		const engine = new GhidraEngine({ analyze: "x", scripts: "y" });
		mkdirSync(join(dir, "mig1"), { recursive: true });
		writeFileSync(join(dir, "mig1", "ls"), "binaire", "utf8");
		mkdirSync(join(dir, "mig1", "ghidra"), { recursive: true });
		const modelPath = join(dir, "mig1", "ghidra", "model.json");
		writeFileSync(modelPath, JSON.stringify({ program: "ls", imageBase: "0x100000", functions: [] }), "utf8");
		expect(engine.healthSync("mig1", `${dir}/mig1/ls`)).toBe(false);
		expect(engine.needsMigration("mig1", `${dir}/mig1/ls`)).toBe(true);
		writeFileSync(modelPath, JSON.stringify({ modelVersion: 10, program: "ls", imageBase: "0x100000", functions: [] }), "utf8");
		expect(engine.healthSync("mig1", `${dir}/mig1/ls`)).toBe(true);
		expect(engine.needsMigration("mig1", `${dir}/mig1/ls`)).toBe(false);
	});

	test("sans model.json, il n'y a rien à migrer (analyse non terminée)", () => {
		const engine = new GhidraEngine({ analyze: "x", scripts: "y" });
		mkdirSync(join(dir, "mig2"), { recursive: true });
		writeFileSync(join(dir, "mig2", "ls"), "binaire", "utf8");
		expect(engine.needsMigration("mig2", `${dir}/mig2/ls`)).toBe(false);
		expect(engine.healthSync("mig2", `${dir}/mig2/ls`)).toBe(false);
	});
});

// ------------------------------------------------------------------------
// Session persistante (G1) : aucun Ghidra, la session est injectée.
// ------------------------------------------------------------------------
describe("GhidraEngine — session persistante", () => {
	type Req = { op: string; payload: Record<string, unknown> };

	/** Projet temporaire : binaire, `.gpr` factice, faux `analyzeHeadless` qui note ses lancements. */
	function project() {
		const root = mkdtempSync(join(tmpdir(), "uv-session-"));
		const projectDir = join(root, "p1");
		const gpr = join(projectDir, "ghidra", "ghidra-gpr");
		mkdirSync(gpr, { recursive: true });
		writeFileSync(join(gpr, "uv.gpr"), "");
		const binary = join(projectDir, "ls");
		writeFileSync(binary, "bin");
		const events = join(root, "events.txt");
		writeFileSync(events, "");
		const analyze = join(root, "analyzeHeadless");
		writeFileSync(
			analyze,
			`#!/bin/sh\necho "spawn $*" >> "${events}"\necho "ApplyEdit: RENAME fonction a -> b @ 00104020"\n`,
		);
		chmodSync(analyze, 0o755);
		const log = () => readFileSync(events, "utf8").split("\n").filter(Boolean);
		const note = (line: string) => appendFileSync(events, `${line}\n`);
		return { root, binary, analyze, events, log, note, outDir: join(projectDir, "ghidra", "edit-out") };
	}

	/** Fausse session : `apply` écrit le C comme le ferait ApplyEdit, et note ce qu'elle reçoit. */
	function fakeSession(env: ReturnType<typeof project>, name: string, behaviour: (req: Req) => Record<string, unknown> | Error = () => ({})) {
		const requests: Req[] = [];
		let exit!: (code: number) => void;
		const session = {
			alive: true,
			closed: 0,
			killed: 0,
			exited: new Promise<number>((resolve) => (exit = resolve)),
			async request(op: string, payload: Record<string, unknown> = {}) {
				requests.push({ op, payload });
				if (op === "apply") {
					const out = String(payload.outDir);
					mkdirSync(out, { recursive: true });
					writeFileSync(join(out, "00104020.c"), "void b(void){}");
					writeFileSync(join(out, "00104020.json"), JSON.stringify({ entry: "00104020", name: "b" }));
				}
				const result = behaviour({ op, payload });
				if (result instanceof Error) throw result;
				return op === "apply" ? { log: "ApplyEdit: RENAME fonction a -> b @ 00104020\n", ...result } : result;
			},
			async close() {
				session.alive = false;
				session.closed++;
				env.note(`close ${name}`);
				exit(0);
			},
			kill() {
				session.alive = false;
				session.killed++;
				exit(137);
			},
		};
		return { session, requests };
	}

	const intent = { action: "rename", target: "/function/0x104020:Code_x86_64", value: "b" };
	const saved = process.env.UV_GHIDRA_SESSION;
	beforeAll(() => {
		delete process.env.UV_GHIDRA_SESSION;
	});
	afterAll(() => {
		if (saved === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved;
	});

	test("applyEdit passe par la session : requête `apply`, journal et C relus, aucun processus lancé", async () => {
		const env = project();
		const fake = fakeSession(env, "s1");
		const launches: Array<{ cmd: string[]; cwd: string }> = [];
		const engine = new GhidraEngine({
			analyze: "/inexistant/analyzeHeadless", // lancé = échec : la preuve qu'aucun spawn n'a lieu
			scripts: "/app/ghidra-scripts",
			sessionFactory: (cmd, cwd) => {
				launches.push({ cmd, cwd });
				return fake.session;
			},
		});
		const result = await engine.applyEdit("p1", env.binary, intent);
		expect(result.ok).toBe(true);
		expect(result.log).toContain("ApplyEdit: RENAME fonction a -> b @ 00104020");
		expect(result.code).toBe("void b(void){}");
		expect(result.snapshot).toEqual({ entry: "00104020", name: "b" } as never);
		expect(fake.requests.map((r) => r.op)).toEqual(["apply"]);
		expect(fake.requests[0]!.payload.outDir).toBe(env.outDir);
		const intentPath = String(fake.requests[0]!.payload.intentPath);
		expect(JSON.parse(readFileSync(intentPath, "utf8"))).toEqual(intent);
		// lancement : cwd sans .java (le dossier ghidra/ du projet), UvServer, `-process`, projet .gpr
		expect(launches).toHaveLength(1);
		expect(launches[0]!.cwd).toBe(join(dirname(env.binary), "ghidra"));
		expect(launches[0]!.cmd[0]).toBe("/inexistant/analyzeHeadless");
		expect(launches[0]!.cmd).toContain("-process");
		expect(launches[0]!.cmd).toContain("-noanalysis");
		expect(launches[0]!.cmd.slice(-2)).toEqual(["-postScript", "UvServer.java"]);
		expect(launches[0]!.cmd[launches[0]!.cmd.indexOf("-scriptPath") + 1]).toBe("/app/ghidra-scripts");
		expect(launches[0]!.cmd[0 + 1]).toBe(join(dirname(env.binary), "ghidra", "ghidra-gpr"));
		await engine.closeSession();
	});

	test("un échec métier du script reste un résultat `ok:false` (le contrat HTTP ne change pas)", async () => {
		const env = project();
		const { session } = fakeSession(env, "s1", () => ({ log: "ApplyEdit: ERROR nom invalide\n" }));
		const engine = new GhidraEngine({ analyze: "x", scripts: "y", sessionFactory: () => session });
		const result = await engine.applyEdit("p1", env.binary, intent);
		expect(result.ok).toBe(false);
		expect(result.log).toContain("ApplyEdit: ERROR nom invalide");
		await engine.closeSession();
	});

	test("la session est réutilisée d'une édition à l'autre (un seul démarrage)", async () => {
		const env = project();
		const { session, requests } = fakeSession(env, "s1");
		let created = 0;
		const engine = new GhidraEngine({ analyze: "x", scripts: "y", sessionFactory: () => (created++, session) });
		await engine.applyEdit("p1", env.binary, intent);
		await engine.applyEdit("p1", env.binary, { ...intent, value: "c" });
		expect(created).toBe(1);
		expect(requests.filter((r) => r.op === "apply")).toHaveLength(2);
		await engine.closeSession();
	});

	test("UV_GHIDRA_SESSION=0 : ancien chemin, un processus par édition, aucune session", async () => {
		const env = project();
		process.env.UV_GHIDRA_SESSION = "0";
		try {
			let created = 0;
			const engine = new GhidraEngine({ analyze: env.analyze, scripts: "/s", sessionFactory: () => (created++, fakeSession(env, "x").session) });
			const result = await engine.applyEdit("p1", env.binary, intent);
			expect(created).toBe(0);
			expect(result.ok).toBe(true);
			expect(env.log()).toHaveLength(1);
			expect(env.log()[0]).toContain("-postScript ApplyEdit.java");
		} finally {
			delete process.env.UV_GHIDRA_SESSION;
		}
	});

	test("session impossible (processus mort, délai) : repli sur l'ancien chemin, l'édition aboutit", async () => {
		const env = project();
		const { session } = fakeSession(env, "s1", () => new Error("session exited"));
		const engine = new GhidraEngine({ analyze: env.analyze, scripts: "/s", log: () => undefined, sessionFactory: () => session });
		const result = await engine.applyEdit("p1", env.binary, intent);
		expect(result.ok).toBe(true);
		expect(env.log().filter((l) => l.startsWith("spawn"))).toHaveLength(1);
		expect(session.killed).toBe(1); // la session défaillante n'est pas gardée
		expect(engine.hasSession("p1")).toBe(false);
	});

	test("pas de `.gpr` : pas de session, ancien chemin", async () => {
		const env = project();
		rmSync(join(dirname(env.binary), "ghidra", "ghidra-gpr", "uv.gpr"));
		let created = 0;
		const engine = new GhidraEngine({ analyze: env.analyze, scripts: "/s", sessionFactory: () => (created++, fakeSession(env, "x").session) });
		await engine.applyEdit("p1", env.binary, intent);
		expect(created).toBe(0);
		expect(env.log()).toHaveLength(1);
	});

	test("reexport ferme la session avant de lancer, puis la rouvre", async () => {
		const env = project();
		const sessions: ReturnType<typeof fakeSession>[] = [];
		const engine = new GhidraEngine({
			analyze: env.analyze,
			scripts: "/s",
			log: () => undefined,
			sessionFactory: () => {
				const fake = fakeSession(env, `s${sessions.length + 1}`);
				env.note(`open s${sessions.length + 1}`);
				sessions.push(fake);
				return fake.session;
			},
		});
		await engine.applyEdit("p1", env.binary, intent);
		await engine.reexport("p1", env.binary);
		await Bun.sleep(10);
		expect(env.log().map((l) => l.split(" ").slice(0, 2).join(" "))).toEqual(["open s1", "close s1", "spawn " + dirname(env.binary) + "/ghidra/ghidra-gpr", "open s2"]);
		expect(engine.hasSession("p1")).toBe(true);
		await engine.closeSession();
	});

	test("reexport sans session ouverte n'en démarre pas", async () => {
		const env = project();
		let created = 0;
		const engine = new GhidraEngine({ analyze: env.analyze, scripts: "/s", log: () => undefined, sessionFactory: () => (created++, fakeSession(env, "x").session) });
		await engine.reexport("p1", env.binary);
		expect(created).toBe(0);
	});

	test("start (analyse) ferme la session du projet", async () => {
		const env = project();
		const { session } = fakeSession(env, "s1");
		const engine = new GhidraEngine({ analyze: env.analyze, scripts: "/s", log: () => undefined, sessionFactory: () => session });
		await engine.applyEdit("p1", env.binary, intent);
		await engine.start("p1", env.binary);
		await engine.completion("p1");
		expect(session.closed).toBe(1);
		expect(env.log().map((l) => l.split(" ")[0])).toEqual(["close", "spawn"]);
	});

	test("une seule session vivante : ouvrir un autre projet ferme celle du premier", async () => {
		const first = project();
		const second = project();
		const a = fakeSession(first, "a");
		const b = fakeSession(second, "b");
		const queue = [a.session, b.session];
		const engine = new GhidraEngine({ analyze: "x", scripts: "y", sessionFactory: () => queue.shift()! });
		await engine.openSession("p1", first.binary);
		expect(engine.hasSession("p1")).toBe(true);
		await engine.openSession("p2", second.binary);
		expect(a.session.closed).toBe(1);
		expect(engine.hasSession("p1")).toBe(false);
		expect(engine.hasSession("p2")).toBe(true);
		await engine.closeSession();
		expect(b.session.closed).toBe(1);
	});

	test("closeSession(projet) ne ferme pas la session d'un autre projet", async () => {
		const env = project();
		const { session } = fakeSession(env, "s1");
		const engine = new GhidraEngine({ analyze: "x", scripts: "y", sessionFactory: () => session });
		await engine.openSession("p1", env.binary);
		await engine.closeSession("autre");
		expect(session.closed).toBe(0);
		await engine.closeSession("p1");
		expect(session.closed).toBe(1);
	});

	test("inactivité : la session est fermée après `idleMs`, et reprend à la demande", async () => {
		const env = project();
		const made: ReturnType<typeof fakeSession>[] = [];
		const engine = new GhidraEngine({
			analyze: "x",
			scripts: "y",
			idleMs: 30,
			sessionFactory: () => {
				const fake = fakeSession(env, `s${made.length + 1}`);
				made.push(fake);
				return fake.session;
			},
		});
		await engine.applyEdit("p1", env.binary, intent);
		expect(engine.hasSession("p1")).toBe(true);
		await Bun.sleep(80);
		expect(made[0]!.session.closed).toBe(1);
		expect(engine.hasSession("p1")).toBe(false);
		await engine.applyEdit("p1", env.binary, intent);
		expect(made).toHaveLength(2);
		await engine.closeSession();
	});

	test("l'activité repousse l'échéance d'inactivité", async () => {
		const env = project();
		const { session } = fakeSession(env, "s1");
		const engine = new GhidraEngine({ analyze: "x", scripts: "y", idleMs: 60, sessionFactory: () => session });
		await engine.applyEdit("p1", env.binary, intent);
		await Bun.sleep(40);
		await engine.applyEdit("p1", env.binary, intent);
		await Bun.sleep(40);
		expect(session.closed).toBe(0);
		await Bun.sleep(60);
		expect(session.closed).toBe(1);
	});

	test("openSession ne démarre rien pendant une analyse ni sans `.gpr`, et n'échoue jamais bruyamment", async () => {
		const env = project();
		rmSync(join(dirname(env.binary), "ghidra", "ghidra-gpr", "uv.gpr"));
		let created = 0;
		const engine = new GhidraEngine({ analyze: "x", scripts: "y", sessionFactory: () => (created++, fakeSession(env, "x").session) });
		expect(await engine.openSession("p1", env.binary)).toBeNull();
		expect(created).toBe(0);
	});

	test("session désactivée par l'option du constructeur", async () => {
		const env = project();
		let created = 0;
		const engine = new GhidraEngine({ analyze: "x", scripts: "y", session: false, sessionFactory: () => (created++, fakeSession(env, "x").session) });
		expect(await engine.openSession("p1", env.binary)).toBeNull();
		expect(created).toBe(0);
	});

	test("deux éditions simultanées utilisent la même session", async () => {
		const env = project();
		const { session, requests } = fakeSession(env, "s1");
		let created = 0;
		const engine = new GhidraEngine({ analyze: "x", scripts: "y", sessionFactory: () => (created++, session) });
		await Promise.all([engine.applyEdit("p1", env.binary, intent), engine.applyEdit("p1", env.binary, { ...intent, value: "c" })]);
		expect(created).toBe(1);
		expect(requests.filter((r) => r.op === "apply")).toHaveLength(2);
		await engine.closeSession();
	});
});
