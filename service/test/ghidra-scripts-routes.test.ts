/**
 * Scripts Ghidra (bloc G12) : bibliothèque, exécution, sortie, journal, annulation, garde d'écriture, capacités, Rizin.
 *
 * Contrat : `docs/CONTRACT-scripts.md`. Session simulée : un script qui parle le protocole de la session
 * (`scripts.run|output|stop|undo|redo`, contrat §5) d'après des fichiers d'état écrits par le test ; le reste (réexport)
 * passe par le faux standard `fake-ghidra-session.ts`. Les racines (`UV_SCRIPTS_DIR`, `UV_GHIDRA_HOME`) sont temporaires.
 *
 * | route / sujet                                        | fichier                   | session                  | test                 |
 * | ---------------------------------------------------- | ------------------------- | ------------------------ | -------------------- |
 * | GET /scripts                                         | ghidra-scripts.ts (scan)  | —                        | « bibliothèque »     |
 * | GET /scripts/source?path=                            | ghidra-scripts.ts         | —                        | « source »           |
 * | PUT /scripts                                         | ghidra-scripts.ts         | —                        | « écriture »         |
 * | POST /scripts/run                                    | service.ts #scriptsStart  | scripts.run              | « run »              |
 * | GET /scripts/run/<id>/output?after=                  | ScriptTask                | scripts.output           | « sortie »           |
 * | fin du flux : réexport, journal, epoch               | ScriptTask                | save                     | « fin du flux »      |
 * | POST /scripts/run/<id>/stop                          | ScriptTask.requestStop    | scripts.stop             | « stop »             |
 * | POST /edits/undo|redo (entrée script-run)            | service.ts #scriptStep    | scripts.undo / redo      | « annuler »          |
 * | garde d'écriture 409 script-running                  | ghidra-engine.ts          | —                        | « garde »            |
 * | capacités, Rizin                                     | capabilities.ts           | —                        | « capacités, rizin » |
 * | commande `script`, complétion, aide                  | command/*, service.ts     | scripts.run              | « commande »         |
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { CAPABILITIES } from "../src/capabilities";
import { completeScripts, scriptWord } from "../src/command/complete";
import { commandHelp, parseCommand } from "../src/command/parse";
import {
	MAX_OUTPUT_BYTES,
	MAX_RUNS,
	ScriptRuns,
	ScriptTask,
	parseArgs,
	parseHeader,
	resolveScript,
	scanLibrary,
	splitArgs,
	type ScriptTaskHost,
} from "../src/engines/ghidra-scripts";
import { UltravioletService } from "../src/service";
import { fakeRizinWiring, makeHarness, uploadRequest, waitFor, writeFakeRizinStateful } from "./helpers";

type Json = Record<string, any>;

const FIXTURES = join(import.meta.dir, "fixtures", "scripts");
const fixture = (name: string) => readFileSync(join(FIXTURES, name), "utf8");

const cleanup: string[] = [];
const closers: Array<() => Promise<void>> = [];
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

/**
 * Session simulée. `scripts.output` : file `output-queue.json` (une réponse consommée par appel, la dernière se répète) ;
 * `analysis.status` : file `status-queue.json` ; `save` attend `save-delay.json` ms ; `scripts.run|stop|undo|redo` et les
 * autres ops : `script.json` (`{op: {ok, body}}`) ou une réponse par défaut. Tout appel (sauf ping) est noté dans `calls.log`.
 */
const SESSION_SCRIPT = (fake: string) => `
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const [stateDir, ...args] = process.argv.slice(2);
if (!args.includes("UvServer.java")) {
	await import(${JSON.stringify(fake)});
} else {
	process.stdout.write('UVRPC {"id":null,"ok":true,"body":{"ready":true}}\\n');
	const readJson = (name, fallback) => (existsSync(join(stateDir, name)) ? JSON.parse(readFileSync(join(stateDir, name), "utf8")) : fallback);
	const defaults = { "scripts.run": { started: true }, "scripts.stop": { stopped: true }, "scripts.undo": { done: true }, "scripts.redo": { done: true }, "symbols.bookmarks": { bookmarks: [] } };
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
			const queue = (name, fallback) => {
				const items = readJson(name, [fallback]);
				if (items.length > 1) writeFileSync(join(stateDir, name), JSON.stringify(items.slice(1)));
				return items[0];
			};
			if (request.op === "ping") reply(true, { pong: true });
			else if (request.op === "save") {
				const delay = readJson("save-delay.json", 0);
				setTimeout(() => reply(true, { saved: true }), delay);
			} else if (request.op === "quit") { reply(true, { bye: true }); process.exit(0); }
			else if (request.op === "scripts.output") {
				const next = queue("output-queue.json", { chunks: [], state: "running" });
				if (next.__error) reply(false, next.__error); else reply(true, next);
			} else if (request.op === "analysis.status") reply(true, queue("status-queue.json", { state: "idle" }));
			else {
				const entry = readJson("script.json", {})[request.op] ?? { ok: true, body: defaults[request.op] ?? {} };
				reply(entry.ok, entry.body);
			}
		}
	});
	process.stdin.on("end", () => process.exit(0));
}
`;

const b64 = (text: string) => Buffer.from(text, "utf8").toString("base64");
const chunk = (seq: number, fd: 1 | 2, text: string) => ({ seq, fd, b64: b64(text) });
const text = (chunks: Array<{ b64: string }>) => chunks.map((entry) => Buffer.from(entry.b64, "base64").toString("utf8")).join("");

/** Service + application sur un projet ghidra `p1` servi par la session simulée ; racines de scripts temporaires. */
async function ghidra(options: { open?: boolean; scripts?: Record<string, string>; builtin?: Record<string, string>; noUserDir?: boolean } = {}) {
	const dir = mkdtempSync(join(tmpdir(), "uv-scripts-svc-"));
	cleanup.push(dir);
	const userDir = join(dir, "data", "scripts");
	const home = join(dir, "ghidra-home");
	if (!options.noUserDir) {
		mkdirSync(userDir, { recursive: true });
		for (const [name, source] of Object.entries(options.scripts ?? {})) writeFileSync(join(userDir, name), source);
	}
	for (const [relative, source] of Object.entries(options.builtin ?? {})) {
		const [feature, ...rest] = relative.split("/");
		const file = join(home, "Ghidra", "Features", feature!, "ghidra_scripts", ...rest);
		mkdirSync(join(file, ".."), { recursive: true });
		writeFileSync(file, source);
	}
	process.env.UV_SCRIPTS_DIR = userDir;
	process.env.UV_GHIDRA_HOME = home;
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr", "uv.gpr"), "");
	writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
	const modelJson = JSON.stringify(model());
	writeFileSync(join(projectsDir, "p1", "ghidra", "model.json"), modelJson);
	writeFileSync(join(dir, "model-fixture.json"), modelJson);
	const base = { size: 151336, sha256: "0".repeat(64), createdAt: new Date().toISOString(), timeoutMs: 1800000, engine: "ghidra", analysis: "default" };
	writeFileSync(join(dir, "state.json"), JSON.stringify({ version: 1, projects: [{ id: "p1", name: "ls", status: "ready", ...base }] }));
	const sessionFile = join(dir, "scripts-session.ts");
	writeFileSync(sessionFile, SESSION_SCRIPT(join(import.meta.dir, "fake-ghidra-session.ts")));
	const script = join(dir, "fake-analyze.sh");
	writeFileSync(script, `#!/bin/sh\nexec bun ${JSON.stringify(sessionFile)} ${JSON.stringify(dir)} "$@"\n`);
	chmodSync(script, 0o755);
	process.env.UV_GHIDRA_ANALYZE = script;
	const service = new UltravioletService({ ...fakeRizinWiring(), projectsDir, cacheDir: join(dir, "cache"), stateFile: join(dir, "state.json") });
	closers.push(() => service.shutdown());
	if (options.open !== false) expect((await service.open("p1")).status).toBe(200);
	const app = createApp(service, join(dir, "web"));
	const send = async (method: string, path: string, body?: unknown) => {
		const response = await app.fetch(
			new Request(`http://127.0.0.1:7777${path}`, {
				method,
				...(body !== undefined ? { headers: { "content-type": "application/json" }, body: JSON.stringify(body) } : {}),
			}),
		);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const write = (name: string, value: unknown) => writeFileSync(join(dir, name), JSON.stringify(value));
	const calls = (op?: string): Json[] =>
		(existsSync(join(dir, "calls.log")) ? readFileSync(join(dir, "calls.log"), "utf8").split("\n") : [])
			.filter((line) => line.length > 0 && (op === undefined || line.startsWith(`${op} `)))
			.map((line) => ({ op: line.slice(0, line.indexOf(" ")), ...JSON.parse(line.slice(line.indexOf(" ") + 1)) }));
	const h = {
		service,
		dir,
		userDir,
		home,
		send,
		get: (path: string) => send("GET", path),
		/** Réponses de la session pour les ops hors file (`scripts.run|stop|undo|redo`, …). */
		script: (entries: Record<string, unknown>) => write("script.json", entries),
		/** File de réponses de `scripts.output` (la dernière se répète). */
		output: (queue: unknown[]) => write("output-queue.json", queue),
		status: (queue: unknown[]) => write("status-queue.json", queue),
		saveDelay: (ms: number) => write("save-delay.json", ms),
		calls,
		epoch: async () => (await send("GET", "/api/uv/edits")).body.epoch as number,
		journal: async () => (await send("GET", "/api/uv/edits")).body,
		/** Lance un script utilisateur ; renvoie le `runId`. */
		run: async (name: string, args?: unknown): Promise<string> => {
			const response = await send("POST", "/api/uv/scripts/run", { path: `scripts/${name}`, ...(args === undefined ? {} : { args }) });
			expect(response.status).toBe(202);
			return response.body.runId as string;
		},
		finished: async (runId: string) => {
			await waitFor(async () => (await send("GET", `/api/uv/scripts/run/${runId}/output`)).body.done === true);
			return (await send("GET", `/api/uv/scripts/run/${runId}/output`)).body;
		},
	};
	return h;
}

const ok = (body: unknown) => ({ ok: true, body });
const err = (code: string, message: string, extra: Record<string, unknown> = {}) => ({ ok: false, body: { code, message, ...extra } });
const errorOf = (result: { status: number; body: Json }): [number, unknown] => [result.status, result.body.error?.code];

describe("bibliothèque", () => {
	test("GET /scripts : scripts utilisateur et intégrés, en-têtes lus, tri par catégorie puis nom", async () => {
		const h = await ghidra({
			scripts: { "RenameMain.java": fixture("RenameMain.java"), "Quiet.java": fixture("Quiet.java"), "alpha.java": "//@category Ultraviolet.Examples\n//@description a\nclass alpha {}\n" },
			builtin: {
				"Base/ListFunctions.java": "//@category Functions\n//@description Lists   the\n//  functions.\nclass X {}\n",
				"Base/Deep/Nested.java": "// no header at all\nclass Nested {}\n",
			},
		});
		const response = await h.get("/api/uv/scripts");
		expect(response.status).toBe(200);
		expect(response.body.scripts).toEqual([
			{ id: "ghidra_scripts/Base/ListFunctions.java", name: "ListFunctions.java", path: "ghidra_scripts/Base/ListFunctions.java", category: "Functions", origin: "builtin", description: "Lists the", readOnly: true },
			{ id: "scripts/Quiet.java", name: "Quiet.java", path: "scripts/Quiet.java", category: "Ultraviolet", origin: "user", description: "Prints one line and changes nothing.", readOnly: false },
			{ id: "scripts/RenameMain.java", name: "RenameMain.java", path: "scripts/RenameMain.java", category: "Ultraviolet", origin: "user", description: "Renames the function main to entry_main (or to the first argument).", readOnly: false },
			{ id: "scripts/alpha.java", name: "alpha.java", path: "scripts/alpha.java", category: "Ultraviolet.Examples", origin: "user", description: "a", readOnly: false },
			{ id: "ghidra_scripts/Base/Deep/Nested.java", name: "Nested.java", path: "ghidra_scripts/Base/Deep/Nested.java", category: "Uncategorized", origin: "builtin", description: "no header at all", readOnly: true },
		]);
	});

	test("répertoires absents → bibliothèque vide ; servi sans projet ouvert", async () => {
		const h = await ghidra({ open: false, noUserDir: true });
		expect(await h.get("/api/uv/scripts")).toEqual({ status: 200, body: { scripts: [] } });
	});

	test("un lien symbolique hors de la racine et les fichiers illisibles sont ignorés ; traversée refusée", async () => {
		const h = await ghidra({ scripts: { "Good.java": "//@description ok\n" } });
		const outside = join(h.dir, "outside.java");
		writeFileSync(outside, "//@category Evil\nclass Outside {}\n");
		symlinkSync(outside, join(h.userDir, "Evil.java"));
		symlinkSync(join(h.userDir, "Good.java"), join(h.userDir, "Inside.java"));
		const list = (await h.get("/api/uv/scripts")).body.scripts.map((entry: Json) => entry.name);
		expect(list).toContain("Good.java");
		expect(list).toContain("Inside.java");
		expect(list).not.toContain("Evil.java");
		expect(errorOf(await h.get("/api/uv/scripts/source?path=scripts/Evil.java"))).toEqual([400, "invalid-path"]);
		for (const path of ["scripts/../outside.java", "../outside.java", "scripts/sub/../Good.java", "/etc/passwd", "scripts//Good.java", "scripts/Good.txt", "other/Good.java", "ghidra_scripts/Base/../../../x.java", ""]) {
			expect(errorOf(await h.get(`/api/uv/scripts/source?path=${encodeURIComponent(path)}`)), path).toEqual([400, "invalid-path"]);
		}
		expect(errorOf(await h.send("POST", "/api/uv/scripts/run", { path: "scripts/Evil.java" }))).toEqual([400, "invalid-path"]);
		expect(h.calls("scripts.run")).toEqual([]);
	});
});

describe("source", () => {
	test("GET /scripts/source : source et readOnly (utilisateur / intégré)", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") }, builtin: { "Base/Hello.java": "class Hello {}\n" } });
		expect((await h.get("/api/uv/scripts/source?path=scripts/Quiet.java")).body).toEqual({ path: "scripts/Quiet.java", source: fixture("Quiet.java"), readOnly: false });
		expect((await h.get("/api/uv/scripts/source?path=ghidra_scripts/Base/Hello.java")).body).toEqual({ path: "ghidra_scripts/Base/Hello.java", source: "class Hello {}\n", readOnly: true });
	});

	test("introuvable → 404 script-not-found ; sans paramètre → 400 invalid-path", async () => {
		const h = await ghidra();
		expect(errorOf(await h.get("/api/uv/scripts/source?path=scripts/Nope.java"))).toEqual([404, "script-not-found"]);
		expect(errorOf(await h.get("/api/uv/scripts/source?path=ghidra_scripts/Base/Nope.java"))).toEqual([404, "script-not-found"]);
		expect(errorOf(await h.get("/api/uv/scripts/source"))).toEqual([400, "invalid-path"]);
	});

	test("un fichier de plus de 512 Ko n'est pas rendu", async () => {
		const h = await ghidra({ scripts: { "Big.java": "x".repeat(512 * 1024 + 1) } });
		expect(errorOf(await h.get("/api/uv/scripts/source?path=scripts/Big.java"))).toEqual([413, "source-too-large"]);
	});
});

describe("écriture", () => {
	test("PUT : crée (dossier absent créé), puis met à jour ; la réponse est un ScriptInfo sans source", async () => {
		const h = await ghidra({ noUserDir: true });
		const created = await h.send("PUT", "/api/uv/scripts", { path: "scripts/Hello.java", source: "//@category Mine\n//@description Says hi\nclass Hello {}\n" });
		expect(created.status).toBe(200);
		expect(created.body).toEqual({ id: "scripts/Hello.java", name: "Hello.java", path: "scripts/Hello.java", category: "Mine", origin: "user", description: "Says hi", readOnly: false });
		expect(readFileSync(join(h.userDir, "Hello.java"), "utf8")).toContain("class Hello");
		const updated = await h.send("PUT", "/api/uv/scripts", { path: "scripts/Hello.java", source: "class Hello2 {}\n" });
		expect(updated.status).toBe(200);
		expect(updated.body.category).toBe("User");
		expect(readFileSync(join(h.userDir, "Hello.java"), "utf8")).toBe("class Hello2 {}\n");
		expect((await h.get("/api/uv/scripts/source?path=scripts/Hello.java")).body.source).toBe("class Hello2 {}\n");
		// pas de fichier temporaire laissé
		expect((await h.get("/api/uv/scripts")).body.scripts).toHaveLength(1);
	});

	test("PUT : intégré → 403 read-only-script ; chemin ou nom invalide → 400 invalid-path ; corps invalide → 400", async () => {
		const h = await ghidra({ builtin: { "Base/Hello.java": "class Hello {}\n" } });
		expect(errorOf(await h.send("PUT", "/api/uv/scripts", { path: "ghidra_scripts/Base/Hello.java", source: "x" }))).toEqual([403, "read-only-script"]);
		expect(readFileSync(join(h.home, "Ghidra", "Features", "Base", "ghidra_scripts", "Hello.java"), "utf8")).toBe("class Hello {}\n");
		for (const path of ["scripts/1Bad.java", "scripts/Bad-Name.java", "scripts/sub/Name.java", "scripts/../Name.java", "scripts/.java", `scripts/${"A".repeat(65)}.java`, "Name.java", "/abs/Name.java", "scripts/Name.txt"]) {
			expect(errorOf(await h.send("PUT", "/api/uv/scripts", { path, source: "x" })), path).toEqual([400, "invalid-path"]);
		}
		expect(errorOf(await h.send("PUT", "/api/uv/scripts", { path: "scripts/Name.java", source: 12 }))).toEqual([400, "invalid-source"]);
		expect(errorOf(await h.send("PUT", "/api/uv/scripts", []))).toEqual([400, "invalid-request"]);
		expect(existsSync(join(h.userDir, "Name.java"))).toBe(false);
		// un nom de 64 caractères est accepté
		expect((await h.send("PUT", "/api/uv/scripts", { path: `scripts/${"A".repeat(64)}.java`, source: "x" })).status).toBe(200);
	});

	test("PUT : plus de 512 Ko → 413 source-too-large, rien d'écrit ; exactement 512 Ko accepté", async () => {
		const h = await ghidra();
		expect(errorOf(await h.send("PUT", "/api/uv/scripts", { path: "scripts/Big.java", source: "x".repeat(512 * 1024 + 1) }))).toEqual([413, "source-too-large"]);
		expect(existsSync(join(h.userDir, "Big.java"))).toBe(false);
		expect((await h.send("PUT", "/api/uv/scripts", { path: "scripts/Big.java", source: "x".repeat(512 * 1024) })).status).toBe(200);
	});

	test("PUT : ne suit pas un lien symbolique vers l'extérieur ; script en cours → 409 script-running", async () => {
		const h = await ghidra({ scripts: { "LongRunning.java": fixture("LongRunning.java") } });
		const outside = join(h.dir, "outside.java");
		writeFileSync(outside, "keep");
		symlinkSync(outside, join(h.userDir, "Link.java"));
		expect(errorOf(await h.send("PUT", "/api/uv/scripts", { path: "scripts/Link.java", source: "changed" }))).toEqual([400, "invalid-path"]);
		expect(readFileSync(outside, "utf8")).toBe("keep");
		await h.run("LongRunning.java");
		expect(errorOf(await h.send("PUT", "/api/uv/scripts", { path: "scripts/LongRunning.java", source: "changed" }))).toEqual([409, "script-running"]);
		expect((await h.send("PUT", "/api/uv/scripts", { path: "scripts/Other.java", source: "x" })).status).toBe(200);
	});
});

describe("run", () => {
	test("POST /scripts/run : 202 {runId, startedAt} ; la session reçoit le chemin absolu et les arguments découpés", async () => {
		const h = await ghidra({ scripts: { "RenameMain.java": fixture("RenameMain.java") } });
		const response = await h.send("POST", "/api/uv/scripts/run", { path: "scripts/RenameMain.java", args: `main "entry point" 'a b' c\\ d` });
		expect(response.status).toBe(202);
		expect(response.body.runId).toMatch(/^[0-9a-f]{12}$/);
		expect(Number.isNaN(Date.parse(response.body.startedAt))).toBe(false);
		const [call] = h.calls("scripts.run");
		expect(call).toEqual({ op: "scripts.run", runId: response.body.runId, file: join(h.userDir, "RenameMain.java"), args: ["main", "entry point", "a b", "c d"] });
		// tableau : tel quel
		h.output([{ chunks: [], state: "done", exitCode: 0, durationMs: 1, programModified: false }]);
		await h.finished(response.body.runId);
		const again = await h.send("POST", "/api/uv/scripts/run", { path: "scripts/RenameMain.java", args: ["x y", "z"] });
		expect(again.status).toBe(202);
		expect(h.calls("scripts.run").at(-1)?.args).toEqual(["x y", "z"]);
	});

	test("un script intégré est lancé avec son chemin absolu sous la racine de Ghidra", async () => {
		const h = await ghidra({ builtin: { "Base/Hello.java": "class Hello {}\n" } });
		const response = await h.send("POST", "/api/uv/scripts/run", { path: "ghidra_scripts/Base/Hello.java" });
		expect(response.status).toBe(202);
		expect(h.calls("scripts.run")[0]?.file).toBe(join(h.home, "Ghidra", "Features", "Base", "ghidra_scripts", "Hello.java"));
		expect(h.calls("scripts.run")[0]?.args).toEqual([]);
	});

	test("erreurs : 404 script-not-found, 400 invalid-request / invalid-path / invalid-args, rien n'atteint la session", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		expect(errorOf(await h.send("POST", "/api/uv/scripts/run", { path: "scripts/Nope.java" }))).toEqual([404, "script-not-found"]);
		expect(errorOf(await h.send("POST", "/api/uv/scripts/run", { path: "ghidra_scripts/Base/Nope.java" }))).toEqual([404, "script-not-found"]);
		expect(errorOf(await h.send("POST", "/api/uv/scripts/run", {}))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.send("POST", "/api/uv/scripts/run", []))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.send("POST", "/api/uv/scripts/run", { path: "scripts/../x.java" }))).toEqual([400, "invalid-path"]);
		const tooMany = Array.from({ length: 33 }, (_, index) => String(index));
		for (const args of [tooMany, "x ".repeat(33), "a".repeat(4097), ["a".repeat(4097)], "\"unclosed", [1], { a: 1 }, 5]) {
			expect(errorOf(await h.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java", args })), JSON.stringify(args).slice(0, 30)).toEqual([400, "invalid-args"]);
		}
		expect((await h.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java", args: Array.from({ length: 32 }, () => "a") })).status).toBe(202);
		expect(h.calls("scripts.run")).toHaveLength(1);
	});

	test("sans projet ouvert → 409 no-active-project ; un run actif → 409 script-running ; une analyse active → 409 analysis-running", async () => {
		const closed = await ghidra({ open: false, scripts: { "Quiet.java": fixture("Quiet.java") } });
		expect(errorOf(await closed.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java" }))).toEqual([409, "no-active-project"]);
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		await h.run("Quiet.java");
		expect(errorOf(await h.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java" }))).toEqual([409, "script-running"]);
		expect(h.calls("scripts.run")).toHaveLength(1);
		const busy = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		busy.status([{ state: "running", message: "busy" }]);
		expect((await busy.send("POST", "/api/uv/analysis/run")).status).toBe(202);
		expect(errorOf(await busy.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java" }))).toEqual([409, "analysis-running"]);
		expect(busy.calls("scripts.run")).toEqual([]);
	});

	test("un refus de la session (scripts.run) lève la garde et garde son code", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		h.script({ "scripts.run": err("script-running", "A script is running; try again when it has finished.") });
		expect(errorOf(await h.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java" }))).toEqual([409, "script-running"]);
		h.script({});
		const retry = await h.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java" });
		expect(retry.status).toBe(202);
	});
});

describe("sortie", () => {
	test("la première ligne est « Started <Nom>.java » (seq 0, fd 1) ; les chunks de la session suivent, filtrés par after", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		h.output([{ chunks: [], state: "running" }]);
		const runId = await h.run("Quiet.java");
		const first = (await h.get(`/api/uv/scripts/run/${runId}/output`)).body;
		expect(first.state).toBe("running");
		expect(first.done).toBe(false);
		expect(first.chunks).toEqual([{ seq: 0, fd: 1, b64: b64("Started Quiet.java\n") }]);
		expect(first.exitCode).toBeUndefined();
		h.output([{ chunks: [{ seq: 0, fd: 1, b64: b64("tick 0\n") }, { seq: 1, fd: 2, b64: b64("warn\n") }], state: "running" }]);
		await waitFor(async () => (await h.get(`/api/uv/scripts/run/${runId}/output`)).body.chunks.length === 3);
		const all = (await h.get(`/api/uv/scripts/run/${runId}/output`)).body.chunks;
		expect(all.map((entry: Json) => [entry.seq, entry.fd])).toEqual([[0, 1], [1, 1], [2, 2]]);
		expect(text(all)).toBe("Started Quiet.java\ntick 0\nwarn\n");
		const after = (await h.get(`/api/uv/scripts/run/${runId}/output?after=1`)).body;
		expect(after.chunks.map((entry: Json) => entry.seq)).toEqual([2]);
		expect((await h.get(`/api/uv/scripts/run/${runId}/output?after=2`)).body.chunks).toEqual([]);
		// la session est interrogée avec le dernier seq déjà reçu
		await waitFor(() => h.calls("scripts.output").some((call) => call.after === 1));
	});

	test("run inconnu → 404 run-not-found ; after invalide → 400", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		expect(errorOf(await h.get("/api/uv/scripts/run/unknown/output"))).toEqual([404, "run-not-found"]);
		expect(errorOf(await h.send("POST", "/api/uv/scripts/run/unknown/stop"))).toEqual([404, "run-not-found"]);
		const runId = await h.run("Quiet.java");
		expect(errorOf(await h.get(`/api/uv/scripts/run/${runId}/output?after=abc`))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.get(`/api/uv/scripts/run/${runId}/output?after=-5`))).toEqual([400, "invalid-request"]);
	});

	test("méthodes : GET sur output, POST sur stop et run, GET / PUT sur la bibliothèque", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		const runId = await h.run("Quiet.java");
		for (const [method, path] of [
			["POST", `/api/uv/scripts/run/${runId}/output`],
			["GET", `/api/uv/scripts/run/${runId}/stop`],
			["GET", "/api/uv/scripts/run"],
			["POST", "/api/uv/scripts"],
			["POST", "/api/uv/scripts/source"],
		] as const) {
			expect(errorOf(await h.send(method, path)), `${method} ${path}`).toEqual([405, "method-not-allowed"]);
		}
	});

	test("seuls les 10 derniers runs sont gardés (le plus ancien → 404)", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		h.output([{ chunks: [], state: "done", exitCode: 0, durationMs: 1, programModified: false }]);
		const ids: string[] = [];
		for (let index = 0; index < MAX_RUNS + 2; index += 1) {
			const runId = await h.run("Quiet.java");
			await h.finished(runId);
			ids.push(runId);
		}
		expect((await h.get(`/api/uv/scripts/run/${ids[0]}/output`)).status).toBe(404);
		expect((await h.get(`/api/uv/scripts/run/${ids[1]}/output`)).status).toBe(404);
		expect((await h.get(`/api/uv/scripts/run/${ids.at(-1)}/output`)).status).toBe(200);
	});
});

describe("fin du flux", () => {
	test("modifié : réexport, une entrée de journal script-run, epoch +1 — et seulement alors done:true", async () => {
		const h = await ghidra({ scripts: { "RenameMain.java": fixture("RenameMain.java") } });
		h.saveDelay(300);
		h.output([{ chunks: [chunk(0, 1, "Renamed to main\n")], state: "done", exitCode: 0, durationMs: 42, programModified: true }]);
		const epoch = await h.epoch();
		const runId = await h.run("RenameMain.java", "main");
		// pendant la sauvegarde : le flux n'est pas fini et la garde tient
		await waitFor(() => h.calls("save").length > 0);
		const during = (await h.get(`/api/uv/scripts/run/${runId}/output`)).body;
		expect(during.done).toBe(false);
		expect(during.state).toBe("running");
		expect(errorOf(await h.send("POST", "/api/uv/edits", { action: "rename", target: "/function/0x406e80:ram", value: "renamed" }))).toEqual([409, "script-running"]);
		const final = await h.finished(runId);
		h.saveDelay(0);
		expect(final).toMatchObject({ state: "done", done: true, exitCode: 0, durationMs: 42, programModified: true, undoable: true, epoch: epoch + 1 });
		expect(text(final.chunks)).toBe("Started RenameMain.java\nRenamed to main\n");
		expect(await h.epoch()).toBe(epoch + 1);
		const journal = await h.journal();
		expect(journal.undo).toHaveLength(1);
		expect(journal.undo[0]).toMatchObject({ action: "script-run", target: `/script/${runId}`, label: "Ran RenameMain.java", before: `script:${runId}`, after: `script:${runId}` });
		expect(journal.redo).toEqual([]);
		// la garde est levée
		expect(errorOf(await h.send("POST", "/api/uv/edits", { action: "rename", target: "/function/0x406e80:ram", value: "renamed" }))[1]).not.toBe("script-running");
	});

	test("sans modification : pas d'entrée de journal, epoch inchangé, undoable faux", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		h.output([{ chunks: [chunk(0, 1, "quiet\n")], state: "done", exitCode: 0, durationMs: 3, programModified: false }]);
		const epoch = await h.epoch();
		const final = await h.finished(await h.run("Quiet.java"));
		expect(final).toMatchObject({ state: "done", exitCode: 0, programModified: false, undoable: false, epoch });
		expect((await h.journal()).undo).toEqual([]);
		expect(await h.epoch()).toBe(epoch);
		expect(h.calls("save")).toEqual([]);
	});

	test("échec : state failed, exitCode 1, error et trace fd 2 ; garde levée ; un run qui a modifié avant d'échouer est journalisé", async () => {
		const h = await ghidra({ scripts: { "Failing.java": fixture("Failing.java") } });
		h.output([{ chunks: [chunk(0, 2, "java.lang.RuntimeException: boom\n")], state: "failed", exitCode: 1, durationMs: 5, programModified: false, error: "boom" }]);
		const final = await h.finished(await h.run("Failing.java"));
		expect(final).toMatchObject({ state: "failed", done: true, exitCode: 1, error: "boom", programModified: false, undoable: false });
		expect(final.chunks.at(-1)).toEqual({ seq: 1, fd: 2, b64: b64("java.lang.RuntimeException: boom\n") });
		expect((await h.journal()).undo).toEqual([]);
		h.output([{ chunks: [], state: "failed", exitCode: 1, programModified: true, error: "boom after changes" }]);
		const partial = await h.finished(await h.run("Failing.java"));
		expect(partial).toMatchObject({ state: "failed", programModified: true, undoable: true, error: "boom after changes" });
		expect((await h.journal()).undo).toHaveLength(1);
	});

	test("échec du ré-export : failed « The model could not be updated after the script: … », garde levée, pas de journal", async () => {
		let unlocked = 0;
		let journaled = 0;
		const host: ScriptTaskHost = {
			call: async () => ({ chunks: [], state: "done", exitCode: 0, programModified: true }),
			exportModel: async () => {
				throw new Error("disk full");
			},
			journal: () => {
				journaled += 1;
			},
			bump: () => undefined,
			epoch: () => 3,
			unlock: () => {
				unlocked += 1;
			},
		};
		const task = new ScriptTask(host, { runId: "x1", name: "RenameMain.java", path: "scripts/RenameMain.java", projectId: "p1" }, 5);
		task.begin();
		await waitFor(() => task.output(null).done);
		expect(task.output(null)).toMatchObject({ state: "failed", done: true, error: "The model could not be updated after the script: disk full" });
		expect(unlocked).toBe(1);
		expect(journaled).toBe(0);
	});

	test("session muette : failed « The script session stopped answering. », garde levée", async () => {
		const state = { unlocked: 0, locked: 1 };
		const host: ScriptTaskHost = {
			call: async () => {
				throw new Error("no session");
			},
			exportModel: async () => undefined,
			journal: () => undefined,
			bump: () => undefined,
			epoch: () => 7,
			unlock: () => {
				state.unlocked += 1;
			},
		};
		const task = new ScriptTask(host, { runId: "abc", name: "Quiet.java", path: "scripts/Quiet.java", projectId: "p1" }, 5);
		task.begin();
		await waitFor(() => task.state === "failed");
		expect(task.output(null)).toMatchObject({ state: "failed", done: true, exitCode: 1, error: "The script session stopped answering.", epoch: 7 });
		expect(state.unlocked).toBe(state.locked);
	});

	test("la fermeture du projet pendant un run le fait échouer et lève la garde", async () => {
		const h = await ghidra({ scripts: { "LongRunning.java": fixture("LongRunning.java") } });
		const runId = await h.run("LongRunning.java");
		await h.service.closeProjectEngine("p1");
		await h.service.open("p1");
		const output = (await h.get(`/api/uv/scripts/run/${runId}/output`)).body;
		expect(output).toMatchObject({ state: "failed", done: true });
		expect(output.error).toContain("project was closed");
		expect(errorOf(await h.send("POST", "/api/uv/edits", { action: "rename", target: "/function/0x406e80:ram", value: "renamed" }))[1]).not.toBe("script-running");
	});

	test("sortie tronquée à 1 Mo : « Output truncated. » en fd 2", () => {
		const task = new ScriptTask(
			{
				call: async () => ({ chunks: [{ seq: 0, fd: 1, b64: Buffer.alloc(MAX_OUTPUT_BYTES, 97).toString("base64") }, { seq: 1, fd: 1, b64: b64("more\n") }], state: "done", exitCode: 0, programModified: false }),
				exportModel: async () => undefined,
				journal: () => undefined,
				bump: () => undefined,
				epoch: () => 0,
				unlock: () => undefined,
			},
			{ runId: "big", name: "Big.java", path: "scripts/Big.java", projectId: "p1" },
			1,
		);
		task.begin();
		return waitFor(() => task.state === "done").then(() => {
			const chunks = task.output(null).chunks;
			expect(chunks.at(-1)?.fd).toBe(2);
			expect(text([chunks.at(-1)!])).toContain("Output truncated.");
			const bytes = chunks.slice(0, -1).reduce((total, entry) => total + Buffer.from(entry.b64, "base64").length, 0);
			expect(bytes).toBeLessThanOrEqual(MAX_OUTPUT_BYTES);
			expect(text(chunks)).not.toContain("more");
		});
	});
});

describe("stop", () => {
	test("POST /stop pendant un run → {stopped:true} ; état final stopped, exitCode 130, changements gardés et annulables", async () => {
		const h = await ghidra({ scripts: { "LongRunning.java": fixture("LongRunning.java") } });
		h.output([{ chunks: [chunk(0, 1, "tick 0\n")], state: "running" }]);
		const runId = await h.run("LongRunning.java");
		expect(await h.send("POST", `/api/uv/scripts/run/${runId}/stop`)).toEqual({ status: 200, body: { stopped: true } });
		expect(h.calls("scripts.stop")).toEqual([{ op: "scripts.stop", runId }]);
		h.output([{ chunks: [chunk(1, 1, "tick 1\n")], state: "stopped", exitCode: 130, durationMs: 250, programModified: true }]);
		const final = await h.finished(runId);
		expect(final).toMatchObject({ state: "stopped", done: true, exitCode: 130, programModified: true, undoable: true });
		expect(final.error).toBeUndefined();
		expect((await h.journal()).undo).toHaveLength(1);
	});

	test("stop d'un run déjà fini → {stopped:false}, la session n'est pas appelée ; refus de la session → {stopped:false}", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		h.output([{ chunks: [], state: "done", exitCode: 0, programModified: false }]);
		const runId = await h.run("Quiet.java");
		await h.finished(runId);
		expect(await h.send("POST", `/api/uv/scripts/run/${runId}/stop`)).toEqual({ status: 200, body: { stopped: false } });
		expect(h.calls("scripts.stop")).toEqual([]);
		h.output([{ chunks: [], state: "running" }]);
		h.script({ "scripts.stop": ok({ stopped: false }) });
		const second = await h.run("Quiet.java");
		expect((await h.send("POST", `/api/uv/scripts/run/${second}/stop`)).body).toEqual({ stopped: false });
	});
});

describe("annuler / rétablir", () => {
	async function modifiedRun(h: Awaited<ReturnType<typeof ghidra>>) {
		h.output([{ chunks: [], state: "done", exitCode: 0, durationMs: 4, programModified: true }]);
		const runId = await h.run("RenameMain.java", "main");
		await h.finished(runId);
		return runId;
	}

	test("undo : le projet est échangé avec la copie prise avant le run, réexport, epoch +1, l'entrée passe dans la pile redo ; redo l'inverse", async () => {
		const h = await ghidra({ scripts: { "RenameMain.java": fixture("RenameMain.java") } });
		const gpr = join(h.dir, "projects", "p1", "ghidra", "ghidra-gpr", "uv.gpr");
		writeFileSync(gpr, "before");
		const runId = await modifiedRun(h);
		writeFileSync(gpr, "after"); // ce que le script a laissé sur disque
		const epoch = await h.epoch();
		const undone = await h.send("POST", "/api/uv/edits/undo");
		expect(undone.status).toBe(200);
		expect(undone.body).toMatchObject({ action: "script-run", target: `/script/${runId}`, engine: "ghidra" });
		expect(readFileSync(gpr, "utf8")).toBe("before");
		expect(await h.epoch()).toBe(epoch + 1);
		let journal = await h.journal();
		expect(journal.undo).toEqual([]);
		expect(journal.redo.map((entry: Json) => entry.action)).toEqual(["script-run"]);
		const redone = await h.send("POST", "/api/uv/edits/redo");
		expect(redone.status).toBe(200);
		expect(readFileSync(gpr, "utf8")).toBe("after");
		expect(await h.epoch()).toBe(epoch + 2);
		journal = await h.journal();
		expect(journal.undo.map((entry: Json) => entry.action)).toEqual(["script-run"]);
		expect(journal.redo).toEqual([]);
	});

	test("copie absente → 409 history-conflict, journal, projet et epoch inchangés", async () => {
		const h = await ghidra({ scripts: { "RenameMain.java": fixture("RenameMain.java") } });
		const runId = await modifiedRun(h);
		const gpr = join(h.dir, "projects", "p1", "ghidra", "ghidra-gpr", "uv.gpr");
		writeFileSync(gpr, "after");
		rmSync(join(h.dir, "projects", "p1", "ghidra", "script-snapshots", runId), { recursive: true, force: true });
		const epoch = await h.epoch();
		const refused = await h.send("POST", "/api/uv/edits/undo");
		expect(errorOf(refused)).toEqual([409, "history-conflict"]);
		expect(await h.epoch()).toBe(epoch);
		expect(readFileSync(gpr, "utf8")).toBe("after");
		expect((await h.journal()).undo).toHaveLength(1);
		expect((await h.journal()).redo).toEqual([]);
	});

	test("run sans modification : la copie est jetée ; avec modification : elle reste", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java"), "RenameMain.java": fixture("RenameMain.java") } });
		const root = join(h.dir, "projects", "p1", "ghidra", "script-snapshots");
		h.output([{ chunks: [], state: "done", exitCode: 0, durationMs: 4, programModified: false }]);
		await h.finished(await h.run("Quiet.java"));
		expect(existsSync(root) ? readdirSync(root) : []).toEqual([]);
		const runId = await modifiedRun(h);
		expect(readdirSync(root)).toEqual([runId]);
	});

	test("undo pendant un run → 409 script-running, la session n'est pas appelée", async () => {
		const h = await ghidra({ scripts: { "RenameMain.java": fixture("RenameMain.java"), "LongRunning.java": fixture("LongRunning.java") } });
		await modifiedRun(h);
		await h.run("LongRunning.java");
		expect(errorOf(await h.send("POST", "/api/uv/edits/undo"))).toEqual([409, "script-running"]);
		expect(h.calls("scripts.undo")).toEqual([]);
	});
});

describe("garde d'écriture pendant un run", () => {
	test("écritures → 409 script-running (édition, signet, options d'analyse, analysis.run), lectures OK ; levée à la fin", async () => {
		const h = await ghidra({ scripts: { "LongRunning.java": fixture("LongRunning.java") } });
		const runId = await h.run("LongRunning.java");
		const epoch = await h.epoch();
		expect(errorOf(await h.send("POST", "/api/uv/edits", { action: "rename", target: "/function/0x406e80:ram", value: "renamed" }))).toEqual([409, "script-running"]);
		expect(errorOf(await h.send("POST", "/api/uv/bookmarks", { address: "0x406e84", type: "Note", comment: "x" }))).toEqual([409, "script-running"]);
		expect(errorOf(await h.send("PUT", "/api/uv/analysis/options", { analyzers: { Stack: true } }))).toEqual([409, "script-running"]);
		const analysis = await h.send("POST", "/api/uv/analysis/run");
		expect(errorOf(analysis)).toEqual([409, "script-running"]);
		expect(analysis.body.error.message).toBe("A script is running; try again when it has finished.");
		expect(h.calls("analysis.run")).toEqual([]);
		expect(h.calls("analysis.setOptions")).toEqual([]);
		expect(h.calls("symbols.bookmarkAdd")).toEqual([]);
		expect(await h.epoch()).toBe(epoch);
		// lectures
		expect((await h.get("/api/uv/bookmarks")).status).toBe(200);
		expect((await h.get("/api/uv/analysis/log")).status).toBe(200);
		expect((await h.get("/api/uv/scripts")).status).toBe(200);
		expect((await h.get(`/api/uv/scripts/run/${runId}/output`)).status).toBe(200);
		// fin du run : la garde tombe
		h.output([{ chunks: [], state: "done", exitCode: 0, programModified: false }]);
		await h.finished(runId);
		const after = await h.send("POST", "/api/uv/bookmarks", { address: "0x406e84", type: "Note", comment: "x" });
		expect(after.body.error?.code).not.toBe("script-running");
	});

	test("régression G11 : une analyse en cours garde le code analysis-running et son texte", async () => {
		const h = await ghidra();
		h.status([{ state: "running", message: "busy" }]);
		expect((await h.send("POST", "/api/uv/analysis/run")).status).toBe(202);
		const refused = await h.send("POST", "/api/uv/edits", { action: "rename", target: "/function/0x406e80:ram", value: "renamed" });
		expect(errorOf(refused)).toEqual([409, "analysis-running"]);
		expect(refused.body.error.message).toBe("An analysis is running; try again when it has finished.");
	});

	test("la fin d'une analyse ne lève pas la garde d'un script (et inversement)", async () => {
		const h = await ghidra({ scripts: { "LongRunning.java": fixture("LongRunning.java") } });
		const runId = await h.run("LongRunning.java");
		h.output([{ chunks: [], state: "done", exitCode: 0, programModified: false }]);
		await h.finished(runId);
		h.status([{ state: "running", message: "busy" }]);
		expect((await h.send("POST", "/api/uv/analysis/run")).status).toBe(202);
		expect(errorOf(await h.send("POST", "/api/uv/bookmarks", { address: "0x406e84", type: "Note" }))).toEqual([409, "analysis-running"]);
	});
});

describe("capacités, rizin", () => {
	test("CAPABILITIES : famille scripts (5 actions) pour ghidra, vide pour rizin ; la route la publie", async () => {
		const actions = ["list", "read", "write", "run", "stop"];
		expect(CAPABILITIES.ghidra.scripts).toEqual(actions);
		expect(CAPABILITIES.rizin.scripts).toEqual([]);
		const h = await ghidra();
		expect((await h.get("/api/uv/capabilities")).body.actions.scripts).toEqual(actions);
	});

	test("projet rizin : toutes les routes → 422 unsupported-for-engine", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		await harness.service.shutdown();
		const dir = mkdtempSync(join(tmpdir(), "uv-scripts-rizin-"));
		process.env.UV_SCRIPTS_DIR = join(dir, "scripts");
		process.env.UV_GHIDRA_HOME = join(dir, "home");
		const service = new UltravioletService({
			rizinBin: writeFakeRizinStateful(dir, [{ offset: 0x404870, name: "strlen_2", size: 0x1d0 }]),
			analysisTimeoutMs: 5_000,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
		});
		closers.push(async () => {
			await service.shutdown();
			rmSync(harness.dir, { recursive: true, force: true });
			rmSync(dir, { recursive: true, force: true });
		});
		const app = createApp(service, `${harness.dir}/web`);
		const { id } = (await (await service.create(uploadRequest(new Uint8Array([4, 5, 6]), "an", "rizin"))).json()) as { id: string };
		await waitFor(async () => JSON.parse(await (await service.get(id)).text()).status === "ready");
		await service.open(id);
		const call = async (method: string, path: string, body?: unknown) => {
			const response = await app.fetch(new Request(`http://127.0.0.1:7777${path}`, { method, headers: { "content-type": "application/json" }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }));
			return { status: response.status, body: (await response.json()) as Json };
		};
		for (const [method, path, body] of [
			["GET", "/api/uv/scripts"],
			["GET", "/api/uv/scripts/source?path=scripts/A.java"],
			["PUT", "/api/uv/scripts", { path: "scripts/A.java", source: "x" }],
			["POST", "/api/uv/scripts/run", { path: "scripts/A.java" }],
			["GET", "/api/uv/scripts/run/abc/output"],
			["POST", "/api/uv/scripts/run/abc/stop", {}],
			["POST", "/api/uv/command", { line: "script A" }],
		] as Array<[string, string, unknown?]>) {
			expect(errorOf(await call(method, path, body)), `${method} ${path}`).toEqual([422, "unsupported-for-engine"]);
		}
		expect(existsSync(join(dir, "scripts"))).toBe(false);
	});
});

describe("commande script", () => {
	test("script <nom> [args] : lance le script, répond {ok, command:\"script\", output, runId, effects}", async () => {
		const h = await ghidra({ scripts: { "RenameMain.java": fixture("RenameMain.java") }, builtin: { "Base/Hello.java": "class Hello {}\n" } });
		const response = await h.send("POST", "/api/uv/command", { line: 'script RenameMain main "entry point"' });
		expect(response.status).toBe(200);
		expect(response.body).toEqual({
			ok: true,
			command: "script",
			output: "Started RenameMain.java",
			runId: expect.stringMatching(/^[0-9a-f]{12}$/),
			effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null },
		});
		expect(h.calls("scripts.run")[0]).toMatchObject({ runId: response.body.runId, file: join(h.userDir, "RenameMain.java"), args: ["main", "entry point"] });
		// même tâche que la route : sortie lisible
		h.output([{ chunks: [chunk(0, 1, "Renamed to main\n")], state: "done", exitCode: 0, programModified: false }]);
		const final = await h.finished(response.body.runId);
		expect(text(final.chunks)).toBe("Started RenameMain.java\nRenamed to main\n");
		// avec l'extension et pour un script intégré
		const second = await h.send("POST", "/api/uv/command", { line: "script Hello.java" });
		expect(second.body.output).toBe("Started Hello.java");
		expect(h.calls("scripts.run").at(-1)?.file).toBe(join(h.home, "Ghidra", "Features", "Base", "ghidra_scripts", "Hello.java"));
	});

	test("erreurs : sans nom (usage), script inconnu 404, run déjà actif 409, sans projet 409", async () => {
		const h = await ghidra({ scripts: { "Quiet.java": fixture("Quiet.java") } });
		expect((await h.send("POST", "/api/uv/command", { line: "script" })).status).toBe(400);
		expect(errorOf(await h.send("POST", "/api/uv/command", { line: "script Nope" }))).toEqual([404, "script-not-found"]);
		expect((await h.send("POST", "/api/uv/command", { line: "script Quiet" })).status).toBe(200);
		expect(errorOf(await h.send("POST", "/api/uv/command", { line: "script Quiet" }))).toEqual([409, "script-running"]);
		const closed = await ghidra({ open: false, scripts: { "Quiet.java": fixture("Quiet.java") } });
		expect(errorOf(await closed.send("POST", "/api/uv/command", { line: "script Quiet" }))).toEqual([409, "no-active-project"]);
	});

	test("complétion : GET /command/complete?line=script%20Re → noms de scripts, sans doublons, 20 au plus", async () => {
		const many = Object.fromEntries(Array.from({ length: 25 }, (_, index) => [`Re${String(index).padStart(2, "0")}.java`, "//@description d\n"]));
		const h = await ghidra({ scripts: { "RenameMain.java": fixture("RenameMain.java"), "Quiet.java": fixture("Quiet.java"), ...many }, builtin: { "Base/RenameMain.java": "class X {}\n", "Base/ReadMe.java": "class Y {}\n" } });
		const found = (await h.get("/api/uv/command/complete?line=script%20Re")).body.items as Json[];
		expect(found.length).toBe(20);
		const names = found.map((item) => String(item.insert).trim());
		expect(new Set(names).size).toBe(names.length);
		expect(names.every((name) => name.toLowerCase().startsWith("re"))).toBe(true);
		const exact = (await h.get("/api/uv/command/complete?line=script%20RenameM")).body.items as Json[];
		expect(exact.map((item) => String(item.insert).trim())).toEqual(["RenameMain.java"]);
		const all = (await h.get("/api/uv/command/complete?line=script%20")).body.items as Json[];
		expect(all.length).toBe(20);
		expect((await h.get("/api/uv/command/complete?line=script%20Zzz")).body.items).toEqual([]);
	});

	test("aide : script est listé, Ghidra seulement ; parse conserve les guillemets des arguments", () => {
		const entry = commandHelp().find((command) => command.name === "script");
		expect(entry).toMatchObject({ name: "script", usage: "script <name> [args]", engines: ["ghidra"] });
		expect(entry?.description.length).toBeGreaterThan(0);
		expect(parseCommand('script RenameMain main "entry point"', "uv")).toEqual({ ok: true, command: { kind: "script", name: "RenameMain", args: 'main "entry point"' } });
		expect(parseCommand("script Quiet", "uv")).toEqual({ ok: true, command: { kind: "script", name: "Quiet", args: "" } });
		expect(parseCommand("script", "uv").ok).toBe(false);
	});
});

describe("unitaires", () => {
	test("parseHeader : @category, @description, premières lignes libres, arrêt à la première ligne de code, 400 caractères", () => {
		expect(parseHeader("//@category A.B\n//@description Does things\nclass X {}\n//@category Late\n")).toEqual({ category: "A.B", description: "Does things" });
		expect(parseHeader("// @category   Spaced \n//@description   one\n//   two  \nclass X {}")).toEqual({ category: "Spaced", description: "one" });
		expect(parseHeader("//free text\n//more\n\n// ignored\nclass X {}")).toEqual({ category: null, description: "free text more" });
		expect(parseHeader("/* license\n * text */\n//@category C\nclass X {}")).toEqual({ category: "C", description: "" });
		expect(parseHeader("class X {}\n//@category Late")).toEqual({ category: null, description: "" });
		expect(parseHeader(`//@description ${"x".repeat(500)}\n`).description).toHaveLength(400);
		expect(parseHeader("")).toEqual({ category: null, description: "" });
	});

	test("splitArgs / parseArgs", () => {
		expect(splitArgs("")).toEqual([]);
		expect(splitArgs("  a   b ")).toEqual(["a", "b"]);
		expect(splitArgs(`a "b c" 'd e' f\\ g ""`)).toEqual(["a", "b c", "d e", "f g", ""]);
		expect(splitArgs(`x"y z"w`)).toEqual(["xy zw"]);
		expect(splitArgs(`"open`)).toBeNull();
		expect(parseArgs(undefined)).toEqual({ ok: true, args: [] });
		expect(parseArgs(["a b", "c"])).toEqual({ ok: true, args: ["a b", "c"] });
		expect(parseArgs("a b")).toEqual({ ok: true, args: ["a", "b"] });
		expect(parseArgs("a".repeat(4096))).toEqual({ ok: true, args: ["a".repeat(4096)] });
		expect(parseArgs("a".repeat(4097))).toMatchObject({ ok: false, code: "invalid-args" });
		expect(parseArgs(Array.from({ length: 33 }, () => "x"))).toMatchObject({ ok: false, code: "invalid-args" });
		expect(parseArgs(["a\0b"])).toMatchObject({ ok: false, code: "invalid-args" });
	});

	test("resolveScript / scanLibrary : racines et refus", () => {
		const dir = mkdtempSync(join(tmpdir(), "uv-scripts-unit-"));
		cleanup.push(dir);
		const roots = { userDir: join(dir, "scripts"), ghidraHome: join(dir, "home") };
		mkdirSync(roots.userDir, { recursive: true });
		writeFileSync(join(roots.userDir, "A.java"), "//@category Z\n");
		const resolved = resolveScript("scripts/A.java", roots);
		expect(resolved).toMatchObject({ ok: true, origin: "user", name: "A.java", file: join(roots.userDir, "A.java"), exists: true });
		expect(resolveScript("scripts/B.java", roots)).toMatchObject({ ok: true, exists: false });
		expect(resolveScript("scripts/../A.java", roots)).toMatchObject({ ok: false, code: "invalid-path", status: 400 });
		expect(resolveScript(42, roots)).toMatchObject({ ok: false, code: "invalid-path" });
		expect(scanLibrary(roots).map((entry) => entry.path)).toEqual(["scripts/A.java"]);
		expect(scanLibrary({ userDir: join(dir, "none"), ghidraHome: join(dir, "none") })).toEqual([]);
	});

	test("ScriptRuns : au plus 10 runs, un run actif n'est jamais évincé", () => {
		const host = (): ScriptTaskHost => ({ call: async () => null, exportModel: async () => undefined, journal: () => undefined, bump: () => undefined, epoch: () => 0, unlock: () => undefined });
		const runs = new ScriptRuns();
		const first = new ScriptTask(host(), { runId: "first", name: "A.java", path: "scripts/A.java", projectId: "p1" }, 60_000);
		first.begin();
		runs.add(first);
		for (let index = 0; index < 15; index += 1) {
			const task = new ScriptTask(host(), { runId: `r${index}`, name: "A.java", path: "scripts/A.java", projectId: "p1" }, 60_000);
			task.abandon();
			runs.add(task);
		}
		expect(runs.size).toBeLessThanOrEqual(MAX_RUNS);
		expect(runs.get("first")).toBe(first);
		first.abandon();
	});

	test("completeScripts / scriptWord", () => {
		expect(scriptWord("script Re")).toBe("Re");
		expect(scriptWord("script ")).toBe("");
		expect(scriptWord("script A b")).toBeNull();
		expect(scriptWord("scrip")).toBeNull();
		expect(scriptWord("goto 0x10")).toBeNull();
		const items = completeScripts("q", [
			{ name: "Quiet.java", description: "d", category: "User" },
			{ name: "Quiet.java", description: "dup", category: "X" },
			{ name: "Other.java", description: "", category: "User" },
		]);
		expect(items.map((item) => item.insert)).toEqual(["Quiet.java "]);
	});
});
