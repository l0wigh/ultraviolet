/**
 * Moteur ghidra — tests **déterministes** : aucune analyse Ghidra n'est lancée,
 * aucune horloge, aucun réseau. On vérifie la lecture du `model.json`, le
 * rebasage des adresses (Ghidra → espace du service) et le cycle de vie du
 * moteur sur un dossier temporaire.
 */
import { describe, expect, test, beforeAll, afterAll } from "bun:test";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ghidraFunctions, parseGhidraModel, parseHex, toServiceAddress } from "../src/engines/ghidra-model";
import { GhidraEngine } from "../src/engines/ghidra-engine";
import { buildAddressMap, type AddressMap } from "../src/engines/address-map";
import { readWholeFile } from "../src/binary";

/** `model.json` réduit : deux fonctions, dont `main` à l'adresse de Ghidra. */
const FIXTURE = {
	program: "ls",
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

/** `AddressMap` de test : base PIE de rev.ng, sans lire de binaire. */
const map: AddressMap = {
	delta: 0x300000,
	base: 0x400000,
	format: "elf",
	toRevng: (address) => address + 0x300000,
	toEngine: (address) => address - 0x300000,
	toFileOffset: () => null,
	toRevngFromOffset: () => null,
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
		// Ghidra : main à 0x104d10, base d'image 0x100000, base rev.ng 0x400000.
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
