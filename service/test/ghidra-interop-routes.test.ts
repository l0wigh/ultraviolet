/**
 * Interop Ghidra (bloc G13) : import d'archives `.gzf`, export `gzf` / SARIF / C, import d'annotations SARIF.
 *
 * Contrat : `docs/CONTRACT-interop.md`. Session simulée : un script qui parle le protocole de la session (`interop.*`,
 * contrat §4) ; le reste (réexport) passe par le faux standard `fake-ghidra-session.ts`. L'import `.gzf` passe par un faux
 * `analyzeHeadless` qui note ses arguments.
 *
 * | route / sujet                                        | code                        | session               | test                  |
 * | ---------------------------------------------------- | --------------------------- | --------------------- | --------------------- |
 * | POST /projects (`.gzf`)                              | service.ts create           | analyzeHeadless       | « import gzf »        |
 * | invalid-gzf                                          | ghidra-engine.invalidArchive| —                     | « import gzf »        |
 * | GET /projects/:id/export?format=gzf                  | service.ts exportProject    | save, interop.exportGzf   | « export »        |
 * | GET /projects/:id/export?format=sarif                | service.ts exportProject    | save, interop.exportSarif | « export »        |
 * | GET /projects/:id/export?format=c                    | service.ts exportProject    | save, interop.exportC | « export »            |
 * | POST /projects/:id/import-sarif                      | service.ts importSarif      | interop.importSarif   | « import-sarif »      |
 * | capacités, Rizin 422                                 | capabilities.ts             | —                     | « capacités, rizin »  |
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { CAPABILITIES, capabilitiesFor, supports } from "../src/capabilities";
import { GhidraEngine } from "../src/engines/ghidra-engine";
import {
	EXPORT_C_TIMEOUT_MS,
	EXPORT_TIMEOUT_MS,
	GZF_NEEDS_GHIDRA_MESSAGE,
	INVALID_GZF_MESSAGE,
	INVALID_SARIF_MESSAGE,
	contentDisposition,
	detectInvalidArchive,
	exportBaseName,
	exportFileName,
	isGzfName,
	parseExportFormat,
	readImportResult,
} from "../src/engines/ghidra-interop";
import { UltravioletService } from "../src/service";
import { fakeRizinWiring, makeHarness, projectJson, waitFor, type Harness } from "./helpers";

type Json = Record<string, any>;

const cleanup: string[] = [];
const closers: Array<() => Promise<void>> = [];
const harnesses: Harness[] = [];
const ENV_KEYS = ["UV_GHIDRA_SESSION", "UV_GHIDRA_ANALYZE", "UV_GHIDRA_PREWARM", "UV_ANALYSIS_POLL_MS", "UV_SCRIPT_POLL_MS", "UV_SCRIPTS_DIR", "UV_GHIDRA_HOME"] as const;
const savedEnv = Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]]));

beforeEach(() => {
	process.env.UV_GHIDRA_SESSION = "1";
	process.env.UV_GHIDRA_PREWARM = "0";
	process.env.UV_ANALYSIS_POLL_MS = "20";
	process.env.UV_SCRIPT_POLL_MS = "20";
});
afterEach(async () => {
	for (const close of closers.splice(0)) await close();
	for (const harness of harnesses.splice(0)) {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	}
	for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true });
	for (const key of ENV_KEYS) {
		const value = savedEnv[key];
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	}
});

const model = () => ({
	modelVersion: 11,
	program: "ls",
	imageBase: "0x100000",
	decompileOnDemand: true,
	functions: ["00107000", "00106e80"].map((entry, index) => ({
		entry,
		name: index === 0 ? "second" : "FUN_00106e80",
		size: 0x20,
		c: "int f(void)\n{\n  return 1;\n}",
		signature: "int f(void)",
		returnType: "int",
		comment: "",
		params: [],
		locals: [],
		highvars: [],
		tokens: [],
		warnings: [],
		decompiled: true,
	})),
	imports: [],
	exports: [],
	segments: [{ name: ".text", start: "00101000", end: "00110000", size: 0xf000, r: true, w: false, x: true }],
	names: [],
	globals: [],
	strings: [],
	xrefs: [],
});

/** Contenus que la session simulée écrit (le vrai Ghidra écrit une archive, un SARIF, un zip). */
const GZF_BYTES = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x47, 0x5a, 0x46, 0x00, 0xff]);
const SARIF_TEXT = JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "Ghidra" } }, results: [] }] });
const ZIP_BYTES = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x01, 0x02, 0x7f]);

/**
 * Session simulée. `interop.export*` : écrit le fichier demandé (`path`) et répond `{path, bytes, …}` ; `interop.importSarif` :
 * copie le fichier reçu dans `imported.sarif`, répond `{functions: 2}`, ou `invalid-sarif` si le fichier ne commence pas par `{`.
 * `script.json` (`{op: {ok, body}}`) remplace n'importe quelle réponse. `status-queue.json` : file de `analysis.status`.
 * Tout appel (sauf ping) est noté dans `calls.log`. Les ops `scripts.*` suivent le modèle de G12 (file `output-queue.json`).
 */
const SESSION_SCRIPT = (fake: string) => `
import { appendFileSync, copyFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const [stateDir, ...args] = process.argv.slice(2);
if (!args.includes("UvServer.java")) {
	await import(${JSON.stringify(fake)});
} else {
	process.stdout.write('UVRPC {"id":null,"ok":true,"body":{"ready":true}}\\n');
	const readJson = (name, fallback) => (existsSync(join(stateDir, name)) ? JSON.parse(readFileSync(join(stateDir, name), "utf8")) : fallback);
	const defaults = { "scripts.run": { started: true }, "scripts.stop": { stopped: true }, "symbols.bookmarks": { bookmarks: [] } };
	let buffer = "";
	process.stdin.setEncoding("utf8");
	process.stdin.on("data", (chunk) => {
		buffer += chunk;
		let newline;
		while ((newline = buffer.indexOf("\\n")) >= 0) {
			const line = buffer.slice(0, newline);
			buffer = buffer.slice(newline + 1);
			const request = JSON.parse(line);
			const reply = (ok, body) => process.stdout.write("UVRPC " + JSON.stringify({ id: request.id, ok, body }) + "\\n");
			const { id, ...rest } = request;
			if (request.op !== "ping") appendFileSync(join(stateDir, "calls.log"), request.op + " " + JSON.stringify(rest) + "\\n");
			const override = readJson("script.json", {})[request.op];
			const queue = (name, fallback) => {
				const items = readJson(name, [fallback]);
				if (items.length > 1) writeFileSync(join(stateDir, name), JSON.stringify(items.slice(1)));
				return items[0];
			};
			if (request.op === "ping") reply(true, { pong: true });
			else if (request.op === "quit") { reply(true, { bye: true }); process.exit(0); }
			else if (override) reply(override.ok, override.body);
			else if (request.op === "save") reply(true, { saved: true });
			else if (request.op === "interop.exportGzf") { writeFileSync(request.path, Buffer.from(${JSON.stringify(GZF_BYTES.toString("hex"))}, "hex")); reply(true, { path: request.path, bytes: ${GZF_BYTES.length} }); }
			else if (request.op === "interop.exportSarif") { writeFileSync(request.path, ${JSON.stringify(SARIF_TEXT)}); reply(true, { path: request.path, bytes: ${SARIF_TEXT.length}, functions: 2, symbols: 5, comments: 1 }); }
			else if (request.op === "interop.exportC") { writeFileSync(request.path, Buffer.from(${JSON.stringify(ZIP_BYTES.toString("hex"))}, "hex")); reply(true, { path: request.path, bytes: ${ZIP_BYTES.length}, functions: 2, errors: 0 }); }
			else if (request.op === "interop.importSarif") {
				const text = readFileSync(request.path, "utf8");
				copyFileSync(request.path, join(stateDir, "imported.sarif"));
				if (!text.startsWith("{")) reply(false, { code: "invalid-sarif", message: "not sarif" });
				else reply(true, { functions: 2 });
			}
			else if (request.op === "scripts.output") reply(true, queue("output-queue.json", { chunks: [], state: "running" }));
			else if (request.op === "analysis.status") reply(true, queue("status-queue.json", { state: "idle" }));
			else reply(true, defaults[request.op] ?? {});
		}
	});
	process.stdin.on("end", () => process.exit(0));
}
`;

const QUIET_SCRIPT = "//@category Ultraviolet\n//@description Does nothing.\nclass Quiet {}\n";

/** Service + application sur des projets prêts : `p1` ghidra (ouvert), `p2` rizin, `p3` ghidra pas prêt. */
async function ghidra(options: { open?: boolean; name?: string } = {}) {
	const dir = mkdtempSync(join(tmpdir(), "uv-interop-svc-"));
	cleanup.push(dir);
	const userDir = join(dir, "data", "scripts");
	mkdirSync(userDir, { recursive: true });
	writeFileSync(join(userDir, "Quiet.java"), QUIET_SCRIPT);
	process.env.UV_SCRIPTS_DIR = userDir;
	process.env.UV_GHIDRA_HOME = join(dir, "ghidra-home");
	const name = options.name ?? "ls";
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr", "uv.gpr"), "");
	writeFileSync(join(projectsDir, "p1", name), readFileSync("/bin/ls"));
	const modelJson = JSON.stringify(model());
	writeFileSync(join(projectsDir, "p1", "ghidra", "model.json"), modelJson);
	writeFileSync(join(dir, "model-fixture.json"), modelJson);
	mkdirSync(join(projectsDir, "p2"), { recursive: true });
	writeFileSync(join(projectsDir, "p2", "ls"), readFileSync("/bin/ls"));
	mkdirSync(join(projectsDir, "p3"), { recursive: true });
	writeFileSync(join(projectsDir, "p3", "ls"), readFileSync("/bin/ls"));
	const base = { size: 151336, sha256: "0".repeat(64), createdAt: new Date().toISOString(), timeoutMs: 1800000 };
	writeFileSync(
		join(dir, "state.json"),
		JSON.stringify({
			version: 1,
			projects: [
				{ id: "p1", name, status: "ready", engine: "ghidra", analysis: "default", ...base },
				{ id: "p2", name: "ls", status: "ready", engine: "rizin", ...base },
				{ id: "p3", name: "ls", status: "analyzing", engine: "ghidra", analysis: "default", ...base },
			],
		}),
	);
	const sessionFile = join(dir, "interop-session.ts");
	writeFileSync(sessionFile, SESSION_SCRIPT(join(import.meta.dir, "fake-ghidra-session.ts")));
	const script = join(dir, "fake-analyze.sh");
	writeFileSync(script, `#!/bin/sh\nexec bun ${JSON.stringify(sessionFile)} ${JSON.stringify(dir)} "$@"\n`);
	chmodSync(script, 0o755);
	process.env.UV_GHIDRA_ANALYZE = script;
	const service = new UltravioletService({ ...fakeRizinWiring(), projectsDir, cacheDir: join(dir, "cache"), stateFile: join(dir, "state.json") });
	closers.push(() => service.shutdown());
	if (options.open !== false) expect((await service.open("p1")).status).toBe(200);
	const app = createApp(service, join(dir, "web"));
	const raw = (method: string, path: string, body?: string | FormData, headers?: Record<string, string>) =>
		app.fetch(new Request(`http://127.0.0.1:7777${path}`, { method, ...(body !== undefined ? { body, ...(headers ? { headers } : {}) } : {}) }));
	const send = async (method: string, path: string, body?: unknown) => {
		const response = await raw(method, path, body === undefined ? undefined : JSON.stringify(body), body === undefined ? undefined : { "content-type": "application/json" });
		return { status: response.status, body: (await response.json()) as Json };
	};
	const sarifForm = (content: Uint8Array | string | null, fileName = "notes.sarif"): FormData => {
		const form = new FormData();
		if (content !== null) form.set("file", new File([content], fileName, { type: "application/json" }));
		return form;
	};
	const importSarif = async (id: string, form: FormData) => {
		const response = await app.fetch(new Request(`http://127.0.0.1:7777/api/uv/projects/${id}/import-sarif`, { method: "POST", body: form }));
		return { status: response.status, body: (await response.json()) as Json };
	};
	const write = (file: string, value: unknown) => writeFileSync(join(dir, file), JSON.stringify(value));
	const calls = (op?: string): Json[] =>
		(existsSync(join(dir, "calls.log")) ? readFileSync(join(dir, "calls.log"), "utf8").split("\n") : [])
			.filter((line) => line.length > 0 && !line.startsWith("spawn ") && !line.startsWith("session-") && (op === undefined || line.startsWith(`${op} `)))
			.map((line) => ({ op: line.slice(0, line.indexOf(" ")), ...JSON.parse(line.slice(line.indexOf(" ") + 1)) }));
	const spawns = (): string[] =>
		existsSync(join(dir, "calls.log")) ? readFileSync(join(dir, "calls.log"), "utf8").split("\n").filter((line) => line.startsWith("spawn ")) : [];
	return {
		service,
		app,
		dir,
		projectsDir,
		send,
		raw,
		get: (path: string) => send("GET", path),
		sarifForm,
		importSarif,
		script: (entries: Record<string, unknown>) => write("script.json", entries),
		status: (queue: unknown[]) => write("status-queue.json", queue),
		calls,
		spawns,
		epoch: async () => (await send("GET", "/api/uv/edits")).body.epoch as number,
		/** Fichiers laissés dans `<projet>/ghidra/interop/` (récursif) : doit toujours être vide après une opération. */
		leftovers: (id = "p1"): string[] => {
			const root = join(projectsDir, id, "ghidra", "interop");
			if (!existsSync(root)) return [];
			return readdirSync(root, { recursive: true }).map(String);
		},
	};
}

const errorOf = (result: { status: number; body: Json }): [number, unknown] => [result.status, result.body.error?.code];

describe("ghidra-interop.ts : validation et nommage", () => {
	test("isGzfName : suffixe .gzf, insensible à la casse", () => {
		expect(isGzfName("prog.gzf")).toBe(true);
		expect(isGzfName("PROG.GZF")).toBe(true);
		expect(isGzfName("prog.gzf.bak")).toBe(false);
		expect(isGzfName("gzf")).toBe(false);
		expect(isGzfName("")).toBe(false);
		expect(isGzfName(undefined)).toBe(false);
	});

	test("exportBaseName : sans extension, caractères hors [A-Za-z0-9._-] → _, vide → program", () => {
		expect(exportBaseName("ls")).toBe("ls");
		expect(exportBaseName("prog.gzf")).toBe("prog");
		expect(exportBaseName("my prog (1).bin")).toBe("my_prog__1_");
		expect(exportBaseName("a.b.c")).toBe("a.b");
		expect(exportBaseName("é.exe")).toBe("_");
		expect(exportBaseName(".bashrc")).toBe(".bashrc");
		expect(exportBaseName("")).toBe("program");
		expect(exportBaseName(".gzf")).toBe(".gzf");
		expect(exportBaseName("dir/sub/x.elf")).toBe("x");
	});

	test("exportFileName et Content-Disposition", () => {
		const gzf = parseExportFormat("gzf")!;
		expect(exportFileName("prog.gzf", gzf)).toBe("prog.gzf");
		expect(exportFileName("ls", parseExportFormat("sarif")!)).toBe("ls.sarif");
		expect(exportFileName("ls", parseExportFormat("c")!)).toBe("ls-c.zip");
		expect(contentDisposition("ls-c.zip")).toBe("attachment; filename=ls-c.zip");
	});

	test("parseExportFormat : trois formats, rien d'autre ; délais 5 min / 15 min", () => {
		expect(parseExportFormat(null)).toBeNull();
		expect(parseExportFormat("")).toBeNull();
		expect(parseExportFormat("GZF")).toBeNull();
		expect(parseExportFormat("zip")).toBeNull();
		expect(parseExportFormat("gzf")).toMatchObject({ op: "interop.exportGzf", contentType: "application/octet-stream", timeoutMs: EXPORT_TIMEOUT_MS });
		expect(parseExportFormat("sarif")).toMatchObject({ op: "interop.exportSarif", contentType: "application/json", timeoutMs: EXPORT_TIMEOUT_MS });
		expect(parseExportFormat("c")).toMatchObject({ op: "interop.exportC", contentType: "application/zip", timeoutMs: EXPORT_C_TIMEOUT_MS });
		expect(EXPORT_TIMEOUT_MS).toBe(5 * 60 * 1000);
		expect(EXPORT_C_TIMEOUT_MS).toBe(15 * 60 * 1000);
	});

	test("detectInvalidArchive : « No load spec found » ou « GZF »", () => {
		expect(detectInvalidArchive("INFO  No load spec found for import file: x.gzf (ProgramLoader)")).toBe(true);
		expect(detectInvalidArchive("ERROR GZF file is corrupt")).toBe(true);
		expect(detectInvalidArchive("INFO  REPORT: Import succeeded")).toBe(false);
		expect(detectInvalidArchive("")).toBe(false);
	});

	test("readImportResult : functions entier ≥ 0, sinon null", () => {
		expect(readImportResult({ functions: 3 })).toEqual({ functions: 3 });
		expect(readImportResult({ functions: -1 })).toBeNull();
		expect(readImportResult({ functions: "3" })).toBeNull();
		expect(readImportResult({})).toBeNull();
		expect(readImportResult(null)).toBeNull();
	});

	test("analysisArgs d'une archive : pas d'analyse, ni SetFull…, ni analyseurs, ni CreateMain…, pas d'options d'import", () => {
		const engine = new GhidraEngine({ analyze: "/ghidra/support/analyzeHeadless", scripts: "/app/ghidra-scripts" });
		const args = engine.analysisArgs("/data/p/prog.gzf", "/data/p/ghidra/model.json", "full", { loader: "raw", language: "ARM:LE:32:v8" }, "/data/p/analyzers.json", true);
		expect(args.slice(args.indexOf("-scriptPath"))).toEqual([
			"-scriptPath",
			"/app/ghidra-scripts",
			"-import",
			"/data/p/prog.gzf",
			"-noanalysis",
			"-postScript",
			"ExtractOriginalFile.java",
			"/data/p/original.bin",
			"-postScript",
			"ExportModel.java",
			"/data/p/ghidra/model.json",
			args.at(-1)!,
		]);
		const joined = args.join(" ");
		for (const forbidden of ["SetFullAnalysisOptions", "CreateMainFromEntry", "-preScript", "-processor", "-loader", "-analysisTimeoutPerFile"]) {
			expect(joined, forbidden).not.toContain(forbidden);
		}
		// Un import ordinaire garde sa commande (rien n'a changé pour lui).
		expect(engine.analysisArgs("/data/p/ls", "/m.json")).toEqual(engine.analysisArgs("/data/p/ls", "/m.json", "default", undefined, undefined, false));
		expect(engine.analysisArgs("/data/p/ls", "/m.json")).not.toContain("-noanalysis");
	});
});

describe("capacités, rizin", () => {
	test("table : ghidra a les 5 actions, rizin aucune", () => {
		expect(CAPABILITIES.ghidra.interop).toEqual(["import-gzf", "export-gzf", "export-sarif", "import-sarif", "export-c"]);
		expect(CAPABILITIES.rizin.interop).toEqual([]);
		for (const action of CAPABILITIES.ghidra.interop) {
			expect(supports("ghidra", "interop", action), action).toBe(true);
			expect(supports("rizin", "interop", action), action).toBe(false);
		}
		expect(capabilitiesFor("ghidra").actions.interop).toEqual([...CAPABILITIES.ghidra.interop]);
		expect(capabilitiesFor("rizin").actions.interop).toEqual([]);
	});

	test("GET /capabilities annonce interop pour ghidra (projet ouvert) et le vide pour rizin", async () => {
		const h = await ghidra();
		const response = await h.get("/api/uv/capabilities");
		expect(response.status).toBe(200);
		expect(response.body.actions.interop).toEqual(["import-gzf", "export-gzf", "export-sarif", "import-sarif", "export-c"]);
	});

	test("rizin : 422 unsupported-for-engine sur les deux routes, quel que soit le format, sans appeler la session", async () => {
		const h = await ghidra();
		for (const format of ["gzf", "sarif", "c", "nope", ""]) {
			const response = await h.get(`/api/uv/projects/p2/export?format=${format}`);
			expect(errorOf(response), format).toEqual([422, "unsupported-for-engine"]);
		}
		expect(errorOf(await h.get("/api/uv/projects/p2/export"))).toEqual([422, "unsupported-for-engine"]);
		expect(errorOf(await h.importSarif("p2", h.sarifForm(SARIF_TEXT)))).toEqual([422, "unsupported-for-engine"]);
		expect(h.calls().filter((call) => call.op.startsWith("interop."))).toEqual([]);
	});
});

describe("export", () => {
	test("gzf : 200, octet-stream, <nom>.gzf, corps = ce que la session a écrit ; la session sauvegarde d'abord", async () => {
		const h = await ghidra();
		const response = await h.raw("GET", "/api/uv/projects/p1/export?format=gzf");
		expect(response.status).toBe(200);
		expect(response.headers.get("content-type")).toBe("application/octet-stream");
		expect(response.headers.get("content-disposition")).toBe("attachment; filename=ls.gzf");
		expect(Buffer.from(await response.arrayBuffer()).equals(GZF_BYTES)).toBe(true);
		const ops = h.calls().map((call) => call.op);
		expect(ops.indexOf("save")).toBeGreaterThanOrEqual(0);
		expect(ops.indexOf("save")).toBeLessThan(ops.indexOf("interop.exportGzf"));
		const [call] = h.calls("interop.exportGzf");
		expect(call!.path).toStartWith(join(h.projectsDir, "p1", "ghidra", "interop") + "/");
		expect(call!.path).toEndWith("/ls.gzf");
		expect(h.leftovers()).toEqual([]);
	});

	test("sarif : 200, application/json, <nom>.sarif, corps JSON", async () => {
		const h = await ghidra();
		const response = await h.raw("GET", "/api/uv/projects/p1/export?format=sarif");
		expect(response.status).toBe(200);
		expect(response.headers.get("content-type")).toBe("application/json");
		expect(response.headers.get("content-disposition")).toBe("attachment; filename=ls.sarif");
		expect(JSON.parse(await response.text()).version).toBe("2.1.0");
		expect(h.calls("interop.exportSarif")).toHaveLength(1);
		expect(h.leftovers()).toEqual([]);
	});

	test("c : 200, application/zip, <nom>-c.zip, corps = le zip", async () => {
		const h = await ghidra();
		const response = await h.raw("GET", "/api/uv/projects/p1/export?format=c");
		expect(response.status).toBe(200);
		expect(response.headers.get("content-type")).toBe("application/zip");
		expect(response.headers.get("content-disposition")).toBe("attachment; filename=ls-c.zip");
		expect(Buffer.from(await response.arrayBuffer()).equals(ZIP_BYTES)).toBe(true);
		const [call] = h.calls("interop.exportC");
		expect(call!.path).toEndWith("/ls-c.zip");
		expect(h.leftovers()).toEqual([]);
	});

	test("nom du fichier : nom du projet sans extension, caractères spéciaux → _", async () => {
		const h = await ghidra({ name: "my prog (1).v2.bin" });
		const response = await h.raw("GET", "/api/uv/projects/p1/export?format=gzf");
		expect(response.status).toBe(200);
		expect(response.headers.get("content-disposition")).toBe("attachment; filename=my_prog__1_.v2.gzf");
		const zip = await h.raw("GET", "/api/uv/projects/p1/export?format=c");
		expect(zip.headers.get("content-disposition")).toBe("attachment; filename=my_prog__1_.v2-c.zip");
	});

	test("l'export n'exige pas que le projet soit ouvert (la session s'ouvre pour la requête)", async () => {
		const h = await ghidra({ open: false });
		const response = await h.raw("GET", "/api/uv/projects/p1/export?format=sarif");
		expect(response.status).toBe(200);
		expect(JSON.parse(await response.text()).version).toBe("2.1.0");
	});

	test("400 invalid-format : format absent, vide ou inconnu ; la session n'est pas appelée", async () => {
		const h = await ghidra();
		for (const path of ["/api/uv/projects/p1/export", "/api/uv/projects/p1/export?format=", "/api/uv/projects/p1/export?format=zip", "/api/uv/projects/p1/export?format=GZF"]) {
			const response = await h.get(path);
			expect(errorOf(response), path).toEqual([400, "invalid-format"]);
		}
		expect(h.calls("interop.exportGzf")).toEqual([]);
	});

	test("404 project-not-found ; 409 project-not-ready (projet pas prêt) ; méthode autre que GET refusée", async () => {
		const h = await ghidra();
		expect(errorOf(await h.get("/api/uv/projects/nope/export?format=gzf"))).toEqual([404, "project-not-found"]);
		expect(errorOf(await h.get("/api/uv/projects/p3/export?format=gzf"))).toEqual([409, "project-not-ready"]);
		expect((await h.send("POST", "/api/uv/projects/p1/export?format=gzf")).status).toBe(405);
		expect(h.calls("interop.exportGzf")).toEqual([]);
	});

	test("409 script-running pendant un script, 409 analysis-running pendant une analyse ; levée à la fin", async () => {
		const scripts = await ghidra();
		const run = await scripts.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java" });
		expect(run.status).toBe(202);
		expect(errorOf(await scripts.get("/api/uv/projects/p1/export?format=gzf"))).toEqual([409, "script-running"]);
		expect(scripts.calls("interop.exportGzf")).toEqual([]);

		const busy = await ghidra();
		busy.status([{ state: "running", message: "busy" }]);
		expect((await busy.send("POST", "/api/uv/analysis/run")).status).toBe(202);
		expect(errorOf(await busy.get("/api/uv/projects/p1/export?format=sarif"))).toEqual([409, "analysis-running"]);
		expect(errorOf(await busy.get("/api/uv/projects/p1/export?format=c"))).toEqual([409, "analysis-running"]);
		expect(busy.calls("interop.exportSarif")).toEqual([]);
	});

	test("500 export-failed : erreur de la session (message conservé) ; réponse sans fichier", async () => {
		const h = await ghidra();
		h.script({ "interop.exportGzf": { ok: false, body: { code: "export-failed", message: "Cannot save the archive." } } });
		const failed = await h.get("/api/uv/projects/p1/export?format=gzf");
		expect(errorOf(failed)).toEqual([500, "export-failed"]);
		expect(failed.body.error.message).toBe("Cannot save the archive.");
		h.script({ "interop.exportSarif": { ok: true, body: { path: "/nowhere", bytes: 0 } }, "interop.exportC": { ok: false, body: { code: "whatever", message: "boom" } } });
		// la session répond « ok » mais n'a rien écrit : jamais un corps vide présenté comme un succès
		h.script({ "interop.exportSarif": { ok: true, body: {} } });
		expect(errorOf(await h.get("/api/uv/projects/p1/export?format=sarif"))).toEqual([500, "export-failed"]);
		h.script({ "interop.exportC": { ok: false, body: { code: "whatever", message: "boom" } } });
		expect(errorOf(await h.get("/api/uv/projects/p1/export?format=c"))).toEqual([500, "export-failed"]);
		expect(h.leftovers()).toEqual([]);
	});

	test("l'export ne change ni l'epoch ni le journal", async () => {
		const h = await ghidra();
		const before = await h.epoch();
		expect((await h.raw("GET", "/api/uv/projects/p1/export?format=gzf")).status).toBe(200);
		expect(await h.epoch()).toBe(before);
	});
});

describe("import-sarif", () => {
	test("200 {imported, epoch +1, functions} ; le fichier arrive intact à la session ; modèle refait ; fichier supprimé", async () => {
		const h = await ghidra();
		const before = await h.epoch();
		const spawnsBefore = h.spawns().length;
		const response = await h.importSarif("p1", h.sarifForm(SARIF_TEXT));
		expect(response.status).toBe(200);
		expect(response.body).toEqual({ imported: true, epoch: before + 1, functions: 2 });
		expect(await h.epoch()).toBe(before + 1);
		expect(readFileSync(join(h.dir, "imported.sarif"), "utf8")).toBe(SARIF_TEXT);
		const [call] = h.calls("interop.importSarif");
		expect(call!.path).toStartWith(join(h.projectsDir, "p1", "ghidra", "interop") + "/");
		// le modèle exporté est refait (réexport headless) après la sauvegarde de la session
		expect(h.spawns().length).toBeGreaterThan(spawnsBefore);
		expect(h.spawns().some((line) => line.includes("ExportModel.java"))).toBe(true);
		expect(h.leftovers()).toEqual([]);
	});

	test("l'epoch avance à chaque import", async () => {
		const h = await ghidra();
		const first = await h.importSarif("p1", h.sarifForm(SARIF_TEXT));
		const second = await h.importSarif("p1", h.sarifForm(SARIF_TEXT));
		expect(second.body.epoch).toBe(first.body.epoch + 1);
	});

	test("422 invalid-sarif : message du contrat, epoch inchangé, fichier supprimé", async () => {
		const h = await ghidra();
		const before = await h.epoch();
		const response = await h.importSarif("p1", h.sarifForm("this is not json"));
		expect(errorOf(response)).toEqual([422, "invalid-sarif"]);
		expect(response.body.error.message).toBe(INVALID_SARIF_MESSAGE);
		expect(INVALID_SARIF_MESSAGE).toBe("This file is not a valid annotations file.");
		expect(await h.epoch()).toBe(before);
		expect(h.leftovers()).toEqual([]);
	});

	test("400 missing-file (pas de champ, pas de multipart) · 400 empty-file", async () => {
		const h = await ghidra();
		expect(errorOf(await h.importSarif("p1", h.sarifForm(null)))).toEqual([400, "missing-file"]);
		const plain = await h.send("POST", "/api/uv/projects/p1/import-sarif", { file: "x" });
		expect(errorOf(plain)).toEqual([400, "missing-file"]);
		expect(errorOf(await h.importSarif("p1", h.sarifForm("")))).toEqual([400, "empty-file"]);
		expect(h.calls("interop.importSarif")).toEqual([]);
	});

	test("404 project-not-found · 409 project-not-ready (pas prêt, ou pas ouvert) · méthode autre que POST refusée", async () => {
		const h = await ghidra();
		expect(errorOf(await h.importSarif("nope", h.sarifForm(SARIF_TEXT)))).toEqual([404, "project-not-found"]);
		expect(errorOf(await h.importSarif("p3", h.sarifForm(SARIF_TEXT)))).toEqual([409, "project-not-ready"]);
		expect((await h.get("/api/uv/projects/p1/import-sarif")).status).toBe(405);
		const closed = await ghidra({ open: false });
		expect(errorOf(await closed.importSarif("p1", closed.sarifForm(SARIF_TEXT)))).toEqual([409, "project-not-ready"]);
		expect(closed.calls("interop.importSarif")).toEqual([]);
	});

	test("garde d'écriture : 409 script-running / analysis-running, la session n'est pas appelée", async () => {
		const scripts = await ghidra();
		expect((await scripts.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java" })).status).toBe(202);
		expect(errorOf(await scripts.importSarif("p1", scripts.sarifForm(SARIF_TEXT)))).toEqual([409, "script-running"]);
		expect(scripts.calls("interop.importSarif")).toEqual([]);

		const busy = await ghidra();
		busy.status([{ state: "running", message: "busy" }]);
		expect((await busy.send("POST", "/api/uv/analysis/run")).status).toBe(202);
		expect(errorOf(await busy.importSarif("p1", busy.sarifForm(SARIF_TEXT)))).toEqual([409, "analysis-running"]);
		expect(busy.calls("interop.importSarif")).toEqual([]);
	});

	test("refus de la session : analysis-running reste 409 ; autre erreur → 500 import-failed ; epoch inchangé", async () => {
		const h = await ghidra();
		const before = await h.epoch();
		h.script({ "interop.importSarif": { ok: false, body: { code: "analysis-running", message: "An analysis is running; try again when it has finished." } } });
		expect(errorOf(await h.importSarif("p1", h.sarifForm(SARIF_TEXT)))).toEqual([409, "analysis-running"]);
		h.script({ "interop.importSarif": { ok: false, body: { code: "whatever", message: "The import crashed." } } });
		const crashed = await h.importSarif("p1", h.sarifForm(SARIF_TEXT));
		expect(errorOf(crashed)).toEqual([500, "import-failed"]);
		expect(crashed.body.error.message).toBe("The import crashed.");
		expect(await h.epoch()).toBe(before);
		expect(h.leftovers()).toEqual([]);
	});

	test("réponse illisible de la session → 502, epoch inchangé", async () => {
		const h = await ghidra();
		const before = await h.epoch();
		h.script({ "interop.importSarif": { ok: true, body: { functions: "many" } } });
		expect((await h.importSarif("p1", h.sarifForm(SARIF_TEXT))).status).toBe(502);
		expect(await h.epoch()).toBe(before);
	});
});

/** Faux `analyzeHeadless` : note ses arguments ; avec `model`, écrit le modèle à l'endroit demandé après `ExportModel.java`. */
function fakeHeadless(dir: string, options: { log?: string; model?: boolean; original?: string } = {}): string {
	const path = join(dir, "analyzeHeadless-fake");
	const modelFile = join(dir, "model-fixture.json");
	writeFileSync(modelFile, JSON.stringify(model()));
	const body = [
		"#!/usr/bin/env bash",
		`printf "%s\\n" "$@" > "$1/args.txt"`,
		options.model
			? `args=("$@"); for i in "\${!args[@]}"; do if [ "\${args[$i]}" = "ExportModel.java" ]; then cp ${JSON.stringify(modelFile)} "\${args[$((i+1))]}"; fi; done`
			: "",
		options.original !== undefined
			? `args=("$@"); for i in "\${!args[@]}"; do if [ "\${args[$i]}" = "ExtractOriginalFile.java" ]; then printf %s ${JSON.stringify(options.original)} > "\${args[$((i+1))]}"; fi; done`
			: "",
		`cat <<'EOF'\n${options.log ?? ""}\nEOF`,
		"exit 0",
		"",
	].join("\n");
	writeFileSync(path, body);
	chmodSync(path, 0o755);
	return path;
}

const gzfForm = (fields: Record<string, string> = {}, name = "prog.gzf", content: Uint8Array = GZF_BYTES): Request => {
	const data = new FormData();
	data.set("file", new File([content], name));
	for (const [field, value] of Object.entries(fields)) data.set(field, value);
	return new Request("http://127.0.0.1:7777/api/uv/projects", { method: "POST", body: data });
};

describe("import gzf", () => {
	const HOME = join(import.meta.dir, "fixtures", "ghidra-home");
	const argsOf = async (harness: Harness, id: string): Promise<string[]> => {
		const file = join(harness.projectsDir, id, "ghidra", "ghidra-gpr", "args.txt");
		await waitFor(() => existsSync(file) && Bun.file(file).size > 0);
		return (await Bun.file(file).text()).split("\n").filter((line) => line.length > 0);
	};
	const harness = (): Harness => {
		const h = makeHarness({ fake: "sleeping", ghidraHome: HOME });
		harnesses.push(h);
		return h;
	};

	test("engine=ghidra : 201 queued, name = nom du fichier, source gzf ; fichier écrit tel quel ; projet prêt", async () => {
		const h = harness();
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(h.dir, { model: true });
		const response = await h.service.create(gzfForm({ engine: "ghidra" }));
		expect(response.status).toBe(201);
		const created = (await response.json()) as Json;
		expect(created).toMatchObject({ status: "queued", name: "prog.gzf", engine: "ghidra", source: "gzf" });
		expect(readFileSync(join(h.projectsDir, created.id, "prog.gzf")).equals(GZF_BYTES)).toBe(true);
		await waitFor(async () => (await projectJson(h.service, created.id)).status === "ready");
		expect(await projectJson(h.service, created.id)).toMatchObject({ source: "gzf", name: "prog.gzf" });
		const list = (await (await h.service.list()).json()) as Json[];
		expect(list.find((project) => project.id === created.id)).toMatchObject({ source: "gzf" });
	});

	test("arguments d'analyzeHeadless : import tel quel, -noanalysis, ExportModel seul ; ni SetFull…, ni analyseurs, ni CreateMain…", async () => {
		const h = harness();
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(h.dir, { model: true });
		const created = (await (await h.service.create(gzfForm({ engine: "ghidra", analysis: "full" }))).json()) as Json;
		const args = await argsOf(h, created.id);
		const at = args.indexOf("-import");
		expect(args.slice(at, at + 3)).toEqual(["-import", join(h.projectsDir, created.id, "prog.gzf"), "-noanalysis"]);
		expect(args[at + 3]).toBe("-postScript");
		expect(args[at + 4]).toBe("ExtractOriginalFile.java");
		expect(args[at + 5]).toBe(join(h.projectsDir, created.id, "original.bin"));
		expect(args[at + 6]).toBe("-postScript");
		expect(args[at + 7]).toBe("ExportModel.java");
		expect(args.filter((arg) => arg === "-postScript")).toHaveLength(2);
		const joined = args.join(" ");
		for (const forbidden of ["SetFullAnalysisOptions", "CreateMainFromEntry", "-preScript", "-processor", "-loader", "analyzers"]) {
			expect(joined, forbidden).not.toContain(forbidden);
		}
		expect(args.includes("uv")).toBe(true);
	});

	test("octets d'origine extraits : ils prennent la place de l'archive (carte d'adresses, listing), l'archive est rangée à côté", async () => {
		const h = harness();
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(h.dir, { model: true, original: "ELF-ORIGINAL" });
		const created = (await (await h.service.create(gzfForm({ engine: "ghidra" }))).json()) as Json;
		await waitFor(async () => (await projectJson(h.service, created.id)).status === "ready");
		const dir = join(h.projectsDir, created.id);
		expect(readFileSync(join(dir, "prog.gzf"), "utf8")).toBe("ELF-ORIGINAL");
		expect(new Uint8Array(readFileSync(join(dir, "archive.gzf")))).toEqual(GZF_BYTES);
		expect(existsSync(join(dir, "original.bin"))).toBe(false);
	});

	test("pas d'octets d'origine dans l'archive : elle reste en place", async () => {
		const h = harness();
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(h.dir, { model: true });
		const created = (await (await h.service.create(gzfForm({ engine: "ghidra" }))).json()) as Json;
		await waitFor(async () => (await projectJson(h.service, created.id)).status === "ready");
		const dir = join(h.projectsDir, created.id);
		expect(new Uint8Array(readFileSync(join(dir, "prog.gzf")))).toEqual(GZF_BYTES);
		expect(existsSync(join(dir, "archive.gzf"))).toBe(false);
	});

	test("nom en majuscules (.GZF) reconnu ; analysis, analyzers, language, compiler, loader, baseAddress ignorés sans erreur", async () => {
		const h = harness();
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(h.dir, { model: true });
		const response = await h.service.create(
			gzfForm({ engine: "ghidra", analysis: "full", analyzers: '{"Stack":true}', language: "Nope:LE:32:x", compiler: "windows", loader: "raw", baseAddress: "zz" }, "PROG.GZF"),
		);
		expect(response.status).toBe(201);
		const created = (await response.json()) as Json;
		expect(created.source).toBe("gzf");
		expect(created.name).toBe("PROG.GZF");
		for (const field of ["language", "compiler", "baseAddress"]) expect(created[field], field).toBeUndefined();
		expect(created.analyzers ?? {}).toEqual({});
		expect(created.loader).not.toBe("raw");
	});

	test("la validation d'analysis reste faite : 400 invalid-analysis, rien n'est créé", async () => {
		const h = harness();
		const response = await h.service.create(gzfForm({ engine: "ghidra", analysis: "deep" }));
		expect(response.status).toBe(400);
		expect(((await response.json()) as Json).error.code).toBe("invalid-analysis");
		expect(await (await h.service.list()).json()).toEqual([]);
	});

	test("rizin (explicite ou par défaut) → 422 unsupported-for-engine, message du contrat, rien n'est créé", async () => {
		const h = harness();
		for (const fields of [{ engine: "rizin" }, {}] as Array<Record<string, string>>) {
			const response = await h.service.create(gzfForm(fields));
			expect(response.status).toBe(422);
			const body = (await response.json()) as Json;
			expect(body.error.code).toBe("unsupported-for-engine");
			expect(body.error.message).toBe(GZF_NEEDS_GHIDRA_MESSAGE);
		}
		expect(GZF_NEEDS_GHIDRA_MESSAGE).toBe("Ghidra archives need the Ghidra engine.");
		expect(await (await h.service.list()).json()).toEqual([]);
	});

	test("un autre fichier : pas de source, et la commande d'import ordinaire (analyse, ExportModel)", async () => {
		const h = harness();
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(h.dir, { model: true });
		const data = new FormData();
		data.set("file", new File([new Uint8Array(32).fill(0x90)], "raw.bin"));
		data.set("engine", "ghidra");
		const created = (await (await h.service.create(new Request("http://x/api/uv/projects", { method: "POST", body: data }))).json()) as Json;
		expect(created.source).toBeUndefined();
		const args = await argsOf(h, created.id);
		expect(args).not.toContain("-noanalysis");
		expect(args.join(" ")).toContain("CreateMainFromEntry");
	});

	test("invalid-gzf : pas de model.json et « No load spec found » → failed, code et message stables", async () => {
		const h = harness();
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(h.dir, { log: "INFO  No load spec found for import file: prog.gzf (ProgramLoader)" });
		const created = (await (await h.service.create(gzfForm({ engine: "ghidra" }))).json()) as Json;
		await waitFor(async () => (await projectJson(h.service, created.id)).status === "failed");
		const project = await projectJson(h.service, created.id);
		expect(project.code).toBe("invalid-gzf");
		expect(project.error).toBe(INVALID_GZF_MESSAGE);
		expect(INVALID_GZF_MESSAGE).toBe("This file is not a valid Ghidra archive.");
		expect(project.source).toBe("gzf");
	});

	test("invalid-gzf aussi quand le log parle de GZF", async () => {
		const h = harness();
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(h.dir, { log: "ERROR GZF import failed: not a Ghidra file" });
		const created = (await (await h.service.create(gzfForm({ engine: "ghidra" }, "x.gzf", new Uint8Array([1, 2, 3])))).json()) as Json;
		await waitFor(async () => (await projectJson(h.service, created.id)).status === "failed");
		expect((await projectJson(h.service, created.id)).code).toBe("invalid-gzf");
	});

	test("échec sans marqueur : message générique existant, pas de code invalid-gzf", async () => {
		const h = harness();
		process.env.UV_GHIDRA_ANALYZE = fakeHeadless(h.dir, { log: "ERROR something else went wrong" });
		const created = (await (await h.service.create(gzfForm({ engine: "ghidra" }))).json()) as Json;
		await waitFor(async () => (await projectJson(h.service, created.id)).status === "failed");
		const project = await projectJson(h.service, created.id);
		expect(project.code).toBeUndefined();
		expect(String(project.error)).toStartWith("Ghidra analysis failed:");
	});
});
