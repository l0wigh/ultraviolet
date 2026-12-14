/**
 * G5 — options d'import Ghidra : validation, arguments d'`analyzeHeadless`, détection `unknown-format`,
 * trajet complet `POST /projects` → projet (vue, stockage, code d'erreur stable).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { GhidraEngine } from "../src/engines/ghidra-engine";
import { importArgs, detectUnknownFormat, validateImportOptions, UNKNOWN_FORMAT_MESSAGE } from "../src/engines/ghidra-import";
import { LanguageCatalog } from "../src/engines/ghidra-languages";
import { makeHarness, projectJson, uploadRequest, waitFor, type Harness } from "./helpers";

const HOME = join(import.meta.dir, "fixtures", "ghidra-home");
const catalog = new LanguageCatalog(() => HOME);

/** Le log **réel** d'`analyzeHeadless` pour un binaire inconnu en loader auto (mesuré, exit code 0). */
const REAL_UNKNOWN_FORMAT_LOG = [
	"INFO  No load spec found for import file: raw-arm.bin (ProgramLoader)",
	"ERROR The ProgramLoader could not successfully load file:///tmp/g5x/raw-arm.bin with the provided import parameters. Please ensure that the correct language/compiler spec options were used (e.g., -processor, -cspec).",
	"ERROR REPORT: Import failed for file: file:///tmp/g5x/raw-arm.bin (HeadlessAnalyzer)",
].join("\n");

describe("detectUnknownFormat : le seul critère fiable est « No load spec found »", () => {
	test("le log réel d'un binaire inconnu", () => {
		expect(detectUnknownFormat(REAL_UNKNOWN_FORMAT_LOG)).toBe(true);
	});
	test("« Import failed » seul reste une erreur générique", () => {
		expect(detectUnknownFormat("ERROR REPORT: Import failed for file: file:///tmp/g5x/raw-arm.bin (HeadlessAnalyzer)")).toBe(false);
	});
	test("log normal, log vide", () => {
		expect(detectUnknownFormat("INFO  REPORT: Analysis succeeded for file: file:///tmp/ls (HeadlessAnalyzer)")).toBe(false);
		expect(detectUnknownFormat("")).toBe(false);
	});
});

describe("validateImportOptions", () => {
	const ok = (input: Record<string, unknown>) => {
		const result = validateImportOptions(input, catalog);
		if (!result.ok) throw new Error(`${result.code}: ${result.message}`);
		return result.options;
	};
	const ko = (input: Record<string, unknown>, lookup: typeof catalog | null = catalog) => {
		const result = validateImportOptions(input, lookup);
		if (result.ok) throw new Error("accepté à tort");
		return result;
	};

	test("rien : auto, aucune option", () => {
		expect(ok({})).toEqual({ loader: "auto" });
		expect(ok({ loader: "", language: "" })).toEqual({ loader: "auto" });
	});
	test("auto + language (+ compiler)", () => {
		expect(ok({ language: "ARM:LE:32:v8", compiler: "default" })).toEqual({ loader: "auto", language: "ARM:LE:32:v8", compiler: "default" });
	});
	test("raw + language + baseAddress : 0x optionnel, minuscules, préfixé 0x", () => {
		expect(ok({ loader: "raw", language: "ARM:LE:32:v8", baseAddress: "08000000" })).toEqual({
			loader: "raw",
			language: "ARM:LE:32:v8",
			baseAddress: "0x08000000",
		});
		expect(ok({ loader: "raw", language: "ARM:LE:32:v8", baseAddress: "0X8000ABC" }).baseAddress).toBe("0x8000abc");
	});

	test("raw sans langage → language-required (400)", () => {
		expect(ko({ loader: "raw" })).toEqual({
			ok: false,
			code: "language-required",
			message: "A language is required to import a raw binary.",
			status: 400,
		});
	});
	test("compiler sans langage → language-required", () => {
		expect(ko({ compiler: "gcc" }).code).toBe("language-required");
	});
	test("baseAddress mal formée → invalid-base-address", () => {
		for (const value of ["zz", "0x", "0x12g", "-1", "1 2", "0x" + "f".repeat(17)]) {
			expect(ko({ loader: "raw", language: "ARM:LE:32:v8", baseAddress: value }).code, value).toBe("invalid-base-address");
		}
	});
	test("baseAddress sans loader raw → raw-base-address-only", () => {
		expect(ko({ language: "ARM:LE:32:v8", baseAddress: "0x1000" }).code).toBe("raw-base-address-only");
		expect(ko({ baseAddress: "0x1000" }).code).toBe("raw-base-address-only");
	});
	test("langage inconnu / compilateur inconnu", () => {
		expect(ko({ language: "Nope:LE:32:x" })).toMatchObject({ code: "unknown-language", status: 400 });
		expect(ko({ language: "ARM:LE:32:v8", compiler: "windows" })).toMatchObject({ code: "unknown-compiler", status: 400 });
	});
	test("loader inconnu → invalid-loader", () => {
		expect(ko({ loader: "elf" })).toMatchObject({ code: "invalid-loader", status: 400 });
	});
	test("catalogue indisponible : on ne peut pas vérifier le langage, Ghidra tranchera", () => {
		expect(ok2({ language: "Whatever:LE:8:x" })).toEqual({ loader: "auto", language: "Whatever:LE:8:x" });
	});
	const ok2 = (input: Record<string, unknown>) => {
		const result = validateImportOptions(input, null);
		if (!result.ok) throw new Error(result.code);
		return result.options;
	};
});

describe("arguments d'analyzeHeadless", () => {
	const engine = new GhidraEngine({ analyze: "/ghidra/support/analyzeHeadless", scripts: "/app/ghidra-scripts" });
	test("importArgs : rien en auto sans langage", () => {
		expect(importArgs(undefined)).toEqual([]);
		expect(importArgs({ loader: "auto" })).toEqual([]);
	});
	test("auto + language : -processor seulement ; + compiler : -cspec", () => {
		expect(importArgs({ loader: "auto", language: "ARM:LE:32:v8" })).toEqual(["-processor", "ARM:LE:32:v8"]);
		expect(importArgs({ loader: "auto", language: "ARM:LE:32:v8", compiler: "default" })).toEqual(["-processor", "ARM:LE:32:v8", "-cspec", "default"]);
	});
	test("raw : -processor [-cspec] -loader BinaryLoader [-loader-baseAddr <hex nu>]", () => {
		expect(importArgs({ loader: "raw", language: "ARM:LE:32:v8", compiler: "default", baseAddress: "0x08000000" })).toEqual([
			"-processor", "ARM:LE:32:v8", "-cspec", "default", "-loader", "BinaryLoader", "-loader-baseAddr", "08000000",
		]);
		expect(importArgs({ loader: "raw", language: "x86:LE:32:default" })).toEqual(["-processor", "x86:LE:32:default", "-loader", "BinaryLoader"]);
	});
	test("analysisArgs : les options suivent le fichier importé, avant les scripts", () => {
		const args = engine.analysisArgs("/data/p/fw.bin", "/data/p/ghidra/model.json", "default", {
			loader: "raw",
			language: "ARM:LE:32:v8",
			baseAddress: "0x08000000",
		});
		const importAt = args.indexOf("-import");
		expect(args.slice(importAt, importAt + 4)).toEqual(["-import", "/data/p/fw.bin", "-processor", "ARM:LE:32:v8"]);
		expect(args.indexOf("-loader-baseAddr")).toBeLessThan(args.indexOf("-postScript"));
		expect(args[args.indexOf("-loader-baseAddr") + 1]).toBe("08000000");
	});
	test("sans options : la commande d'avant, à l'identique", () => {
		expect(engine.analysisArgs("/data/p/ls", "/m.json")).toEqual(engine.analysisArgs("/data/p/ls", "/m.json", "default", undefined));
		expect(engine.analysisArgs("/data/p/ls", "/m.json")).not.toContain("-processor");
	});
});

const harnesses: Harness[] = [];
const saved = { analyze: process.env.UV_GHIDRA_ANALYZE };
afterEach(async () => {
	for (const harness of harnesses.splice(0)) {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	}
	if (saved.analyze === undefined) delete process.env.UV_GHIDRA_ANALYZE;
	else process.env.UV_GHIDRA_ANALYZE = saved.analyze;
});

/** Faux analyzeHeadless : écrit `message` sur stdout (le log du projet) et sort avec `code`, sans model.json. */
function fakeHeadless(dir: string, message: string, code: number, args = false): string {
	const path = join(dir, "analyzeHeadless-fake");
	writeFileSync(path, `#!/usr/bin/env bash\n${args ? 'printf "%s\\n" "$@" > "$1/args.txt"\n' : ""}cat <<'EOF'\n${message}\nEOF\nexit ${code}\n`);
	chmodSync(path, 0o755);
	return path;
}

function form(fields: Record<string, string>): Request {
	const data = new FormData();
	data.set("file", new File([new Uint8Array(32).fill(0x90)], "raw-arm.bin"));
	data.set("engine", "ghidra");
	for (const [name, value] of Object.entries(fields)) data.set(name, value);
	return new Request("http://127.0.0.1:7777/api/uv/projects", { method: "POST", body: data });
}

describe("POST /api/uv/projects — options d'import", () => {
	test("refus de validation : 400, enveloppe { error: { code, message } }, rien n'est créé", async () => {
		const harness = makeHarness({ fake: "sleeping", ghidraHome: HOME });
		harnesses.push(harness);
		const cases: Array<[Record<string, string>, string]> = [
			[{ loader: "raw" }, "language-required"],
			[{ loader: "raw", language: "ARM:LE:32:v8", baseAddress: "nope" }, "invalid-base-address"],
			[{ language: "ARM:LE:32:v8", baseAddress: "0x10" }, "raw-base-address-only"],
			[{ language: "Nope:LE:32:x" }, "unknown-language"],
			[{ language: "ARM:LE:32:v8", compiler: "windows" }, "unknown-compiler"],
		];
		for (const [fields, code] of cases) {
			const response = await harness.service.create(form(fields));
			expect(response.status, code).toBe(400);
			const body = (await response.json()) as { error: { code: string; message: string } };
			expect(body.error.code).toBe(code);
			expect(body.error.message.length).toBeGreaterThan(0);
		}
		const list = (await (await harness.service.list()).json()) as unknown[];
		expect(list).toEqual([]);
	});

	test("projet raw : language, compiler, loader, baseAddress stockés et exposés (POST puis GET)", async () => {
		const harness = makeHarness({ fake: "sleeping", ghidraHome: HOME });
		harnesses.push(harness);
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(harness.dir, "", 0);
		const response = await harness.service.create(
			form({ loader: "raw", language: "ARM:LE:32:v8", compiler: "default", baseAddress: "08000000" }),
		);
		expect(response.status).toBe(201);
		const created = (await response.json()) as Record<string, unknown>;
		expect(created).toMatchObject({ engine: "ghidra", language: "ARM:LE:32:v8", compiler: "default", loader: "raw", baseAddress: "0x08000000" });
		const stored = await projectJson(harness.service, created.id as string);
		expect(stored).toMatchObject({ language: "ARM:LE:32:v8", compiler: "default", loader: "raw", baseAddress: "0x08000000" });
	});

	test("sans option : loader `auto`, pas de language ni de baseAddress", async () => {
		const harness = makeHarness({ fake: "sleeping", ghidraHome: HOME });
		harnesses.push(harness);
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(harness.dir, "", 0);
		const created = (await (await harness.service.create(form({}))).json()) as Record<string, unknown>;
		expect(created.loader).toBe("auto");
		expect(created.language).toBeUndefined();
		expect(created.baseAddress).toBeUndefined();
	});

	test("rizin : les options sont ignorées (comme `analysis`)", async () => {
		const harness = makeHarness({ fake: "sleeping", ghidraHome: HOME });
		harnesses.push(harness);
		const data = new FormData();
		data.set("file", new File([new Uint8Array(4)], "x"));
		data.set("engine", "rizin");
		data.set("language", "ARM:LE:32:v8");
		const response = await harness.service.create(new Request("http://x/api/uv/projects", { method: "POST", body: data }));
		const created = (await response.json()) as Record<string, unknown>;
		expect(created.language).toBeUndefined();
		expect(created.loader).toBeUndefined();
	});

	test("les arguments atteignent analyzeHeadless", async () => {
		const harness = makeHarness({ fake: "sleeping", ghidraHome: HOME });
		harnesses.push(harness);
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(harness.dir, "", 0, true);
		const created = (await (
			await harness.service.create(form({ loader: "raw", language: "ARM:LE:32:v8", baseAddress: "0x08000000" }))
		).json()) as { id: string };
		const argsFile = join(harness.projectsDir, created.id, "ghidra", "ghidra-gpr", "args.txt");
		await waitFor(() => Bun.file(argsFile).size > 0);
		const lines = (await Bun.file(argsFile).text()).split("\n");
		const at = lines.indexOf("-import");
		expect(lines.slice(at + 2, at + 9)).toEqual(["-processor", "ARM:LE:32:v8", "-loader", "BinaryLoader", "-loader-baseAddr", "08000000", "-postScript"]);
	});
});

describe("unknown-format de bout en bout", () => {
	test("binaire inconnu en auto : exit 0, pas de model.json → failed + code stable unknown-format", async () => {
		const harness = makeHarness({ fake: "sleeping", ghidraHome: HOME });
		harnesses.push(harness);
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(harness.dir, REAL_UNKNOWN_FORMAT_LOG, 0);
		const created = (await (await harness.service.create(form({}))).json()) as { id: string };
		await waitFor(async () => ((await projectJson(harness.service, created.id)) as { status: string }).status === "failed");
		const project = (await projectJson(harness.service, created.id)) as { status: string; code?: string; error?: string };
		expect(project.code).toBe("unknown-format");
		expect(project.error).toBe(UNKNOWN_FORMAT_MESSAGE);
		const list = (await (await harness.service.list()).json()) as Array<{ code?: string }>;
		expect(list[0]!.code).toBe("unknown-format");
	});

	test("« Import failed » seul avec un -processor : erreur générique, sans code", async () => {
		const harness = makeHarness({ fake: "sleeping", ghidraHome: HOME });
		harnesses.push(harness);
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(
			harness.dir,
			"ERROR REPORT: Import failed for file: file:///tmp/g5x/raw-arm.bin (HeadlessAnalyzer)",
			0,
		);
		const created = (await (
			await harness.service.create(form({ loader: "raw", language: "ARM:LE:32:v8" }))
		).json()) as { id: string };
		await waitFor(async () => ((await projectJson(harness.service, created.id)) as { status: string }).status === "failed");
		const project = (await projectJson(harness.service, created.id)) as { code?: string; error?: string };
		expect(project.code).toBeUndefined();
		expect(project.error).toStartWith("Ghidra analysis failed:");
	});
});
