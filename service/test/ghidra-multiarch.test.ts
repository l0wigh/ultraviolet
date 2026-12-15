/**
 * G5 — Ghidra multi-architecture (docs/CONTRACT-import.md, CONTRACT-G5) : identifiants de fonction
 * indépendants de l'architecture, casse et registres du langage, `flow`, import brut (mapping identité),
 * sections issues du modèle, capacités (Debug/émulateur x86 seulement).
 *
 * Aucun Ghidra : des `model.json` factices au format v11 (ce que l'export de A produit).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CAPABILITIES, capabilitiesFor, supports } from "../src/capabilities";
import { buildGhidraAddressMap, buildRawAddressMap, isRawFormat, type AddressMap } from "../src/engines/address-map";
import {
	asmDialect,
	functionAddress,
	ghidraDisasm,
	ghidraFunctions,
	ghidraResolve,
	ghidraSegments,
	MODEL_FORMAT_VERSION,
	parseGhidraModel,
	serviceFunctionId,
	toServiceAddress,
	upperAsmInstruction,
	X86_64_DIALECT,
} from "../src/engines/ghidra-model";

const identity = (base: number): AddressMap => buildRawAddressMap(0x1000, base);

const fn = (entry: string, name: string, size: number) => ({
	entry,
	name,
	size,
	signature: `void ${name}(void)`,
	c: "",
	tokens: [],
	params: [],
	locals: [],
	highvars: [],
});
const ins = (address: string, mnemonic: string, operands: string, flow?: string) => ({
	address,
	text: operands ? `${mnemonic} ${operands}` : mnemonic,
	mnemonic,
	operands,
	bytes: "00",
	length: 4,
	...(flow ? { flow } : {}),
});

const ARM_REGISTERS = [
	...Array.from({ length: 13 }, (_, i) => ({ name: `r${i}`, bits: 32 })),
	{ name: "sp", bits: 32 },
	{ name: "lr", bits: 32 },
	{ name: "pc", bits: 32 },
	{ name: "cpsr", bits: 32 },
];

const ARM_MODEL = {
	modelVersion: 13,
	program: "fw.bin",
	format: "Raw Binary",
	language: "ARM:LE:32:v8",
	compiler: "default",
	addressSpace: "ram",
	registers: ARM_REGISTERS,
	imageBase: "08000000",
	functions: [fn("08000070", "FUN_08000070", 0x20), fn("08000090", "helper", 0x10)],
	imports: [],
	exports: [],
	segments: [{ name: "ram", start: "08000000", end: "080000af", size: 0xb0, r: true, w: true, x: true, initialized: true, perms: "rwx" }],
	strings: [],
	names: [],
	globals: [],
	literals: [],
	calls: [],
	xrefs: [],
	disasm: [
		{
			entry: "08000070",
			lines: [
				ins("08000070", "push", "{r4,lr}", "other"),
				ins("08000074", "ldr", "r0,[sp,#0x4]", "other"),
				ins("08000078", "cmp", "r0,#0x0", "other"),
				ins("0800007a", "bne", "LAB_08000084", "cjump"),
				ins("0800007e", "bl", "helper", "call"),
				ins("08000082", "b", "LAB_08000088", "jump"),
				ins("08000084", "bx", "lr", "ret"),
			],
		},
	],
};
const armModel = () => parseGhidraModel(JSON.stringify(ARM_MODEL))!;

describe("modèle v11 : champs G5", () => {
	test("language, compiler, addressSpace, registers, flow sont lus ; la version de format est 13", () => {
		const model = armModel();
		expect(model).toMatchObject({ language: "ARM:LE:32:v8", compiler: "default", addressSpace: "ram", format: "Raw Binary" });
		expect(model.registers!.map((entry) => entry.name)).toContain("lr");
		expect(model.disasm[0]!.lines[3]!.flow).toBe("cjump");
		// Le parseur ne juge pas la version : c'est le moteur qui re-exporte un modèle qui n'est pas la 11.
		expect(MODEL_FORMAT_VERSION).toBe(13);
		expect(model.modelVersion).toBe(13);
	});
});

describe("identifiants de fonction : jamais d'architecture en dur", () => {
	test("serviceFunctionId suit addressSpace du modèle", () => {
		expect(serviceFunctionId({ addressSpace: "ram" }, 0x8000070)).toBe("/function/0x8000070:ram");
		expect(serviceFunctionId({ addressSpace: "code" }, 0x10)).toBe("/function/0x10:code");
		expect(serviceFunctionId({ addressSpace: "Mon Espace" }, 0x10)).toBe("/function/0x10:Mon Espace");
		// Modèle sans espace (d'avant G5) : `ram`, l'espace de code de x86, ARM et AArch64.
		expect(serviceFunctionId({}, 0x10)).toBe("/function/0x10:ram");
	});

	test("un espace avec espace (ex. `Real Mode`) traverse fonctions, résolution et désassemblage", () => {
		const model = parseGhidraModel(JSON.stringify({ ...ARM_MODEL, addressSpace: "mem space" }))!;
		const map = identity(0x08000000);
		const functions = ghidraFunctions(model, map);
		expect(functions.map((entry) => entry.id)).toEqual(["/function/0x8000070:mem space", "/function/0x8000090:mem space"]);
		expect(ghidraResolve(model, map, "helper")).toMatchObject({ kind: "function", function: "/function/0x8000090:mem space" });
		expect(ghidraDisasm(model, map, "/function/0x8000070:mem space")!.function).toBe("/function/0x8000070:mem space");
		// et on retrouve l'adresse quel que soit le suffixe
		expect(functionAddress("/function/0x8000070:mem space")).toBe(0x8000070);
		expect(functionAddress("/function/0x8000070:Code_x86_64")).toBe(0x8000070);
		expect(functionAddress("/function/0x8000070")).toBe(0x8000070);
	});
});

describe("ARM : tokenisation, casse, flow", () => {
	const map = identity(0x08000000);
	const disasm = ghidraDisasm(armModel(), map, "/function/0x8000070:ram")!;
	const at = (address: string) => disasm.instructions.find((entry) => entry.address === address)!;

	test("registres du modèle : minuscules conservées, tokens registre", () => {
		const ldr = at("0x8000074");
		expect(ldr.mnemonic).toBe("ldr");
		expect(ldr.operands).toBe("r0,[sp,#0x4]");
		expect(ldr.tokens!.map((token) => token.text).join("")).toBe("ldr r0,[sp,#0x4]");
		const registers = ldr.tokens!.filter((token) => token.token === "asm.register").map((token) => token.text);
		expect(registers).toEqual(["r0", "sp"]);
	});

	test("même majuscule en entrée : un registre du modèle ARM passe en minuscules", () => {
		const shouty = parseGhidraModel(
			JSON.stringify({ ...ARM_MODEL, disasm: [{ entry: "08000070", lines: [ins("08000074", "LDR", "R0,[SP,#0x4]", "other")] }] }),
		)!;
		const line = ghidraDisasm(shouty, map, "/function/0x8000070:ram")!.instructions[0]!;
		expect(line.mnemonic).toBe("ldr");
		expect(line.operands).toBe("r0,[sp,#0x4]");
	});

	test("flow : call / jump / cjump / ret / other, sans rien déduire du mnémonique", () => {
		const kinds = Object.fromEntries(disasm.instructions.map((entry) => [entry.mnemonic, entry.kind]));
		expect(kinds).toEqual({ push: "other", ldr: "other", cmp: "other", bne: "cjump", bl: "call", b: "jump", bx: "ret" });
	});

	test("flow l'emporte sur le mnémonique (un `ret` x86 mal nommé ne compte pas)", () => {
		const odd = parseGhidraModel(
			JSON.stringify({ ...ARM_MODEL, disasm: [{ entry: "08000070", lines: [ins("08000070", "RETURN_VALUE", "r0", "other"), ins("08000074", "mov", "pc,lr", "ret")] }] }),
		)!;
		const kinds = ghidraDisasm(odd, map, "/function/0x8000070:ram")!.instructions.map((entry) => entry.kind);
		expect(kinds).toEqual(["other", "ret"]);
	});

	test("repli : sans `flow` (modèle d'avant), l'ancienne lecture du mnémonique x86 sert", () => {
		const legacy = parseGhidraModel(
			JSON.stringify({
				...ARM_MODEL,
				language: undefined,
				registers: undefined,
				disasm: [{ entry: "08000070", lines: [ins("08000070", "CALL", "0x08000090"), ins("08000075", "JNZ", "0x08000084"), ins("08000077", "RET", "")] }] },
			),
		)!;
		const kinds = ghidraDisasm(legacy, map, "/function/0x8000070:ram")!.instructions.map((entry) => entry.kind);
		expect(kinds).toEqual(["call", "cjump", "ret"]);
	});
});

describe("assembleur G4 : la casse du langage", () => {
	test("ARM/AArch64 : minuscules (Ghidra n'assemble que cela)", () => {
		const dialect = asmDialect(armModel());
		expect(dialect.upper).toBe(false);
		expect(upperAsmInstruction("MOV R0, R1", dialect)).toBe("mov r0, r1");
		expect(upperAsmInstruction("ldr r0, [sp, #0x4]", dialect)).toBe("ldr r0, [sp, #0x4]");
		const aarch64 = parseGhidraModel(
			JSON.stringify({ ...ARM_MODEL, language: "AARCH64:LE:64:v8A", registers: [{ name: "x0", bits: 64 }, { name: "x29", bits: 64 }, { name: "sp", bits: 64 }] }),
		)!;
		expect(upperAsmInstruction("MOV X0, X29", asmDialect(aarch64))).toBe("mov x0, x29");
	});

	test("x86 : majuscules, tailles en minuscules, symboles intacts", () => {
		const x86 = parseGhidraModel(
			JSON.stringify({ ...ARM_MODEL, language: "x86:LE:64:default", registers: [{ name: "RAX", bits: 64 }, { name: "RBP", bits: 64 }, { name: "EAX", bits: 32 }] }),
		)!;
		const dialect = asmDialect(x86);
		expect(dialect.upper).toBe(true);
		expect(upperAsmInstruction("mov rax, qword ptr [rbp - 8]", dialect)).toBe("MOV RAX, qword ptr [RBP - 8]");
		expect(upperAsmInstruction("xor eax, eax")).toBe("XOR EAX, EAX"); // dialecte par défaut = x86_64
		expect(X86_64_DIALECT.upper).toBe(true);
	});

	test("un symbole qui n'est pas un registre du langage garde sa casse", () => {
		expect(upperAsmInstruction("bl MyFunc", asmDialect(armModel()))).toBe("bl MyFunc");
	});
});

describe("import brut : mapping identité", () => {
	const bytes = new Uint8Array(0xb0).fill(0xaa);
	bytes.set([0x7f, 0x45, 0x4c, 0x46], 0); // un en-tête ELF dans le fichier ne doit pas être relu

	test("`Raw Binary` est un import brut", () => {
		expect(isRawFormat("Raw Binary")).toBe(true);
		expect(isRawFormat("raw binary")).toBe(true);
		expect(isRawFormat("ELF")).toBe(false);
		expect(isRawFormat("Portable Executable (PE)")).toBe(false);
		expect(isRawFormat(undefined)).toBe(false);
	});

	test("service 0x0800007a ↔ Ghidra 0x0800007a, offset fichier 0x7a, sans binary.ts/ELF", () => {
		const model = armModel();
		const map = buildGhidraAddressMap(bytes, model);
		expect(map.base).toBe(0x08000000);
		expect(map.delta).toBe(0);
		expect(toServiceAddress(model, map, 0x0800007a)).toBe(0x0800007a);
		expect(map.toCanonical(0x0800007a)).toBe(0x0800007a);
		expect(map.toEngine(0x0800007a)).toBe(0x0800007a);
		expect(map.toFileOffset(0x0800007a)).toBe(0x7a);
		expect(map.toCanonicalFromOffset(0x7a)).toBe(0x0800007a);
		expect(map.toFileOffset(0x080000b0)).toBeNull(); // hors du fichier
		expect(map.toFileOffset(0x07ffffff)).toBeNull();
	});

	test("l'adresse de base choisie à l'import passe par imageBase (0x10000 au lieu de 0x08000000)", () => {
		const model = parseGhidraModel(JSON.stringify({ ...ARM_MODEL, imageBase: "00010000" }))!;
		const map = buildGhidraAddressMap(bytes, model);
		expect(toServiceAddress(model, map, 0x1007a)).toBe(0x1007a);
		expect(map.toFileOffset(0x1007a)).toBe(0x7a);
	});

	test("segments du modèle, adresses du service identiques à celles de Ghidra", () => {
		const model = armModel();
		const segments = ghidraSegments(model, buildGhidraAddressMap(bytes, model));
		expect(segments).toHaveLength(1);
		expect(segments[0]).toMatchObject({ name: "ram", start: "0x8000000", perms: "rwx" });
	});
});

/* --- service : sections du modèle, capacités ------------------------------- */

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});
type App = ReturnType<typeof import("../src/app").createApp>;

/** Projet ghidra **brut** semé sur disque (`fw.bin` : 0xb0 octets) avec le modèle factice ci-dessus. */
async function rawArmApp(project: Record<string, unknown> = {}, model: Record<string, unknown> = ARM_MODEL): Promise<App> {
	const dir = mkdtempSync(join(tmpdir(), "uv-g5-raw-"));
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra"), { recursive: true });
	const binary = new Uint8Array(0xb0).fill(0x11);
	binary.set([0x7f, 0x45, 0x4c, 0x46], 0);
	writeFileSync(join(projectsDir, "p1", "fw.bin"), binary);
	writeFileSync(join(projectsDir, "p1", "ghidra", "model.json"), JSON.stringify(model));
	writeFileSync(
		join(dir, "state.json"),
		JSON.stringify({
			version: 1,
			projects: [
				{
					id: "p1",
					name: "fw.bin",
					size: 0xb0,
					sha256: "0".repeat(64),
					status: "ready",
					createdAt: new Date().toISOString(),
					timeoutMs: 1800000,
					engine: "ghidra",
					analysis: "default",
					loader: "raw",
					language: "ARM:LE:32:v8",
					compiler: "default",
					baseAddress: "0x08000000",
					...project,
				},
			],
		}),
	);
	const { UltravioletService } = await import("../src/service");
	const service = new UltravioletService({ projectsDir, cacheDir: join(dir, "cache"), stateFile: join(dir, "state.json") });
	cleanups.push(async () => {
		await service.shutdown();
		rmSync(dir, { recursive: true, force: true });
	});
	expect((await service.open("p1")).status).toBe(200);
	const { createApp } = await import("../src/app");
	return createApp(service, join(dir, "web"));
}

const get = async (app: App, path: string, method = "GET", body?: unknown) => {
	const response = await app.fetch(
		new Request(`http://127.0.0.1:7777${path}`, {
			method,
			headers: { "content-type": "application/json" },
			...(body === undefined ? {} : { body: JSON.stringify(body) }),
		}),
	);
	return { status: response.status, body: (await response.json()) as any };
};

describe("sections : celles du modèle, pour un projet ghidra", () => {
	test("binary/info d'un import brut : format et sections du modèle, adresses du service", async () => {
		const app = await rawArmApp();
		const { status, body } = await get(app, "/api/uv/binary/info");
		expect(status).toBe(200);
		expect(body.format).toBe("Raw Binary");
		expect(body.language).toBe("ARM:LE:32:v8");
		expect(body.size).toBe(0xb0);
		expect(body.sections).toEqual([{ name: "ram", fileOffset: 0, fileSize: 0xb0, address: "0x8000000", perms: "rwx" }]);
		expect(body.segments).toEqual([{ address: "0x8000000", memorySize: 0xb0, fileOffset: 0, fileSize: 0xb0, flags: "rwx" }]);
	});

	test("binary/locate : 0x0800007a → offset 0x7a, malgré le « ELF » au début du fichier", async () => {
		const app = await rawArmApp();
		const { status, body } = await get(app, "/api/uv/binary/locate?address=0x0800007a");
		expect(status).toBe(200);
		expect(body).toMatchObject({ address: "0x800007a", offset: 0x7a });
	});

	test("les fonctions portent l'espace du modèle", async () => {
		const app = await rawArmApp();
		const { body } = await get(app, "/api/uv/resolve?q=helper");
		expect(body).toMatchObject({ kind: "function", function: "/function/0x8000090:ram", address: "0x8000090" });
	});
});

describe("capacités : Debug/émulateur seulement pour x86", () => {
	test("table : supports(…, emulator, debug, langage)", () => {
		expect(supports("ghidra", "emulator", "debug", "x86:LE:64:default")).toBe(true);
		expect(supports("ghidra", "emulator", "debug", "x86:LE:32:default")).toBe(true);
		expect(supports("ghidra", "emulator", "debug", "ARM:LE:32:v8")).toBe(false);
		expect(supports("ghidra", "emulator", "debug", "AARCH64:LE:64:v8A")).toBe(false);
		expect(supports("ghidra", "emulator", "debug")).toBe(true); // langage inconnu : on ne retire rien
		expect(supports("ghidra", "emulator", "other", "x86:LE:64:default")).toBe(false);
	});

	test("capabilitiesFor : `emulator` n'apparaît que si le langage est connu", () => {
		expect(capabilitiesFor("ghidra")).toEqual({ engine: "ghidra", actions: JSON.parse(JSON.stringify(CAPABILITIES.ghidra)) });
		expect(capabilitiesFor("ghidra", "x86:LE:64:default").actions.emulator).toEqual(["debug"]);
		expect(capabilitiesFor("ghidra", "ARM:LE:32:v8").actions.emulator).toEqual([]);
		expect(capabilitiesFor("ghidra", "ARM:LE:32:v8").actions.function).toEqual([...CAPABILITIES.ghidra.function]);
	});

	test("GET /capabilities d'un projet ARM : emulator vide (le web masque Debug)", async () => {
		const app = await rawArmApp();
		const { status, body } = await get(app, "/api/uv/capabilities");
		expect(status).toBe(200);
		expect(body).toEqual({ engine: "ghidra", actions: { ...structuredClone(CAPABILITIES.ghidra), emulator: [] } });
	});

	test("GET /capabilities d'un projet x86 : emulator [debug]", async () => {
		const app = await rawArmApp({ language: "x86:LE:64:default" }, { ...ARM_MODEL, language: "x86:LE:64:default" });
		const { body } = await get(app, "/api/uv/capabilities");
		expect(body.actions.emulator).toEqual(["debug"]);
	});

	test("projet sans `language` stocké : on lit celui du modèle", async () => {
		const app = await rawArmApp({ language: undefined });
		const { body } = await get(app, "/api/uv/capabilities");
		expect(body.actions.emulator).toEqual([]);
	});

	test("POST /emu/start d'un projet ARM : 422 unsupported-for-engine (message anglais)", async () => {
		const app = await rawArmApp();
		const { status, body } = await get(app, "/api/uv/emu/start", "POST", {});
		expect(status).toBe(422);
		expect(body.error).toEqual({
			code: "unsupported-for-engine",
			message: "The emulator only supports x86 programs; this project uses another processor.",
		});
	});
});
