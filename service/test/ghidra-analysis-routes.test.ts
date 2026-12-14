/**
 * Contrôle de l'analyse (bloc G11) : routes `/api/uv/analysis/*`, `POST /api/uv/projects/:id/debug-info`, champ `analyzers`
 * à l'import, `analysis` dans `GET /index/status`, garde d'écriture pendant un run.
 *
 * Contrat : `docs/CONTRACT-analysis.md` (G11). Session simulée : un script qui parle le protocole de la session
 * (`analysis.*`, `fid.*`, `debuginfo.*`, `symbols.bookmarks`) d'après des fichiers d'état écrits par le test ; le reste
 * (réexport) passe par le faux standard `fake-ghidra-session.ts`.
 *
 * | route / sujet                                     | session                              | test                      |
 * | ------------------------------------------------- | ------------------------------------ | ------------------------- |
 * | GET /analysis/options (programme, catalogue)       | analysis.options                     | « options »               |
 * | PUT /analysis/options                              | analysis.setOptions                  | « options »               |
 * | POST /analysis/run, /cancel, GET /index/status     | analysis.run / status / cancel / log | « run »                   |
 * | garde d'écriture 409                               | (moteur)                             | « garde »                 |
 * | POST /analysis/fid, /fid/populate                  | fid.apply / fid.populate             | « fid »                   |
 * | POST /projects/:id/debug-info                      | debuginfo.dwarf                      | « debug-info »            |
 * | GET /analysis/log                                  | analysis.log, symbols.bookmarks      | « journal »               |
 * | POST /projects (analyzers), analysisArgs           | —                                    | « import »                |
 * | capacités, rizin                                   | —                                    | « capacités, rizin »      |
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { CAPABILITIES } from "../src/capabilities";
import {
	AnalysisTask,
	LONG_SESSION_TIMEOUT_MS,
	MAX_DEBUG_INFO_BYTES,
	detectDebugKind,
	mergeLog,
	parseAnalyzeLog,
	parseAnalyzersField,
	parseRunBody,
	readCatalog,
	type AnalysisJournalEntry,
} from "../src/engines/ghidra-analysis";
import { ANALYZER_OPTIONS_SCRIPT, FULL_ANALYSIS_SCRIPT, GhidraEngine } from "../src/engines/ghidra-engine";
import { UltravioletService } from "../src/service";
import { fakeRizinWiring, makeHarness, uploadRequest, waitFor, writeFakeRizinStateful } from "./helpers";

type Json = Record<string, any>;

const cleanup: string[] = [];
const closers: Array<() => Promise<void>> = [];
const savedEnv = {
	session: process.env.UV_GHIDRA_SESSION,
	analyze: process.env.UV_GHIDRA_ANALYZE,
	prewarm: process.env.UV_GHIDRA_PREWARM,
	poll: process.env.UV_ANALYSIS_POLL_MS,
};

beforeEach(() => {
	process.env.UV_GHIDRA_SESSION = "1";
	process.env.UV_GHIDRA_PREWARM = "0";
	process.env.UV_ANALYSIS_POLL_MS = "20";
});
afterEach(async () => {
	for (const close of closers.splice(0)) await close();
	for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true });
	for (const [key, value] of [
		["UV_GHIDRA_SESSION", savedEnv.session],
		["UV_GHIDRA_ANALYZE", savedEnv.analyze],
		["UV_GHIDRA_PREWARM", savedEnv.prewarm],
		["UV_ANALYSIS_POLL_MS", savedEnv.poll],
	] as const) {
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	}
});

/** Deux fonctions ; adresse du service `0x406e80` = Ghidra `0x106e80`. */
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
 * Session simulée. `analysis.status` : file `status-queue.json` (une réponse consommée par appel, la dernière se répète) ;
 * `save` attend `save-delay` ms s'il existe (pour observer `exporting`) ; les autres ops `analysis.` / `fid.` /
 * `debuginfo.` / `symbols.bookmarks` : `script.json` (`{ok, body}`) ou `{}`. Tout appel (sauf ping) est noté dans `calls.log`.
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
			if (request.op === "ping") reply(true, { pong: true });
			else if (request.op === "save") {
				const delay = readJson("save-delay.json", 0);
				setTimeout(() => reply(true, { saved: true }), delay);
			} else if (request.op === "quit") { reply(true, { bye: true }); process.exit(0); }
			else if (request.op === "analysis.status") {
				const queue = readJson("status-queue.json", [{ state: "idle" }]);
				const first = queue[0];
				if (queue.length > 1) writeFileSync(join(stateDir, "status-queue.json"), JSON.stringify(queue.slice(1)));
				reply(true, first);
			} else if (/^(analysis|fid|debuginfo)\\./.test(request.op) || request.op === "symbols.bookmarks") {
				const entry = readJson("script.json", {})[request.op] ?? { ok: true, body: request.op === "symbols.bookmarks" ? { bookmarks: [] } : {} };
				reply(entry.ok, entry.body);
			} else reply(false, { code: "unknown-op", message: request.op });
		}
	});
	process.stdin.on("end", () => process.exit(0));
}
`;

const dwarfElf = (sections: string[]): Uint8Array => {
	// ELF64 little-endian minimal : en-tête, `.shstrtab`, table des sections (nulle, une par nom, `.shstrtab`).
	const names = ["", ...sections, ".shstrtab"];
	const strtab = Buffer.from(`\0${names.slice(1).join("\0")}\0`, "latin1");
	const offsets: number[] = [0];
	let at = 1;
	for (const name of names.slice(1)) {
		offsets.push(at);
		at += name.length + 1;
	}
	const shoff = 64 + strtab.length;
	const file = Buffer.alloc(shoff + names.length * 64);
	file.write("\x7fELF", 0, "latin1");
	file[4] = 2;
	file[5] = 1;
	file.writeBigUInt64LE(BigInt(shoff), 0x28);
	file.writeUInt16LE(64, 0x3a);
	file.writeUInt16LE(names.length, 0x3c);
	file.writeUInt16LE(names.length - 1, 0x3e);
	strtab.copy(file, 64);
	names.forEach((_, index) => {
		if (index === 0) return;
		const header = shoff + index * 64;
		file.writeUInt32LE(offsets[index]!, header);
		file.writeUInt32LE(index === names.length - 1 ? 3 : 1, header + 4);
		if (index === names.length - 1) {
			file.writeBigUInt64LE(64n, header + 0x18);
			file.writeBigUInt64LE(BigInt(strtab.length), header + 0x20);
		}
	});
	return new Uint8Array(file);
};
const DWARF = dwarfElf([".debug_info", ".debug_abbrev"]);
const PLAIN_ELF = dwarfElf([".text"]);
const PDB = new Uint8Array([...Buffer.from("Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0", "latin1"), 1, 2, 3, 4]);

/** Service + application sur un projet ghidra `p1` servi par la session simulée (et `p2`, encore en file). */
async function ghidra(options: { open?: boolean } = {}) {
	const dir = mkdtempSync(join(tmpdir(), "uv-analysis-svc-"));
	cleanup.push(dir);
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr", "uv.gpr"), "");
	writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
	const fixture = JSON.stringify(model());
	writeFileSync(join(projectsDir, "p1", "ghidra", "model.json"), fixture);
	writeFileSync(join(dir, "model-fixture.json"), fixture);
	const base = { size: 151336, sha256: "0".repeat(64), createdAt: new Date().toISOString(), timeoutMs: 1800000, engine: "ghidra", analysis: "default" };
	writeFileSync(
		join(dir, "state.json"),
		JSON.stringify({
			version: 1,
			projects: [
				{ id: "p1", name: "ls", status: "ready", ...base },
				{ id: "p2", name: "later", status: "queued", ...base },
			],
		}),
	);
	const sessionFile = join(dir, "analysis-session.ts");
	writeFileSync(sessionFile, SESSION_SCRIPT(join(import.meta.dir, "fake-ghidra-session.ts")));
	const script = join(dir, "fake-analyze.sh");
	writeFileSync(script, `#!/bin/sh\nexec bun ${JSON.stringify(sessionFile)} ${JSON.stringify(dir)} "$@"\n`);
	chmodSync(script, 0o755);
	process.env.UV_GHIDRA_ANALYZE = script;
	const service = new UltravioletService({ ...fakeRizinWiring(), projectsDir, cacheDir: join(dir, "cache"), stateFile: join(dir, "state.json") });
	closers.push(() => service.shutdown());
	if (options.open !== false) expect((await service.open("p1")).status).toBe(200);
	const app = createApp(service, join(dir, "web"));
	const request = async (method: string, path: string, init: { body?: FormData; json?: unknown } = {}) => {
		const response = await app.fetch(
			new Request(`http://127.0.0.1:7777${path}`, {
				method,
				...(init.json !== undefined ? { headers: { "content-type": "application/json" }, body: JSON.stringify(init.json) } : init.body !== undefined ? { body: init.body } : {}),
			}),
		);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const send = (method: string, path: string, body?: unknown) => request(method, path, body === undefined ? {} : { json: body });
	const write = (name: string, value: unknown) => writeFileSync(join(dir, name), JSON.stringify(value));
	const calls = (op?: string): Json[] =>
		(existsSync(join(dir, "calls.log")) ? readFileSync(join(dir, "calls.log"), "utf8").split("\n") : [])
			.filter((line) => line.length > 0 && (op === undefined || line.startsWith(`${op} `)))
			.map((line) => ({ op: line.slice(0, line.indexOf(" ")), ...JSON.parse(line.slice(line.indexOf(" ") + 1)) }));
	const multipart = (path: string, fields: Record<string, string | { bytes: Uint8Array; name: string }>) => {
		const form = new FormData();
		for (const [key, value] of Object.entries(fields)) {
			form.set(key, typeof value === "string" ? value : new File([value.bytes], value.name, { type: "application/octet-stream" }));
		}
		return request("POST", path, { body: form });
	};
	return {
		service,
		dir,
		projectsDir,
		send,
		get: (path: string) => send("GET", path),
		/** Réponses de la session pour les ops `analysis.` / `fid.` / `debuginfo.` / `symbols.bookmarks`. */
		script: (entries: Record<string, unknown>) => write("script.json", entries),
		status: (queue: unknown[]) => write("status-queue.json", queue),
		saveDelay: (ms: number) => write("save-delay.json", ms),
		calls,
		multipart,
		epoch: async () => (await send("GET", "/api/uv/edits")).body.epoch as number,
		indexStatus: async () => (await send("GET", "/api/uv/index/status")).body,
	};
}

const ok = (body: unknown) => ({ ok: true, body });
const err = (code: string, message: string, extra: Record<string, unknown> = {}) => ({ ok: false, body: { code, message, ...extra } });
const errorOf = (result: { status: number; body: Json }): [number, unknown] => [result.status, result.body.error?.code];

const PROGRAM_ANALYZERS = [
	{ name: "Stack", enabled: true, defaultEnabled: true, description: "Creates stack variables" },
	{ name: "ASCII Strings", enabled: false, defaultEnabled: true, description: "Finds strings" },
	{ name: "Decompiler Parameter ID", enabled: false, defaultEnabled: false, description: "Parameter recovery" },
];

describe("options", () => {
	test("GET : liste du programme (session), triée par nom, enabled / defaultEnabled conservés", async () => {
		const h = await ghidra();
		h.script({ "analysis.options": ok({ analyzers: PROGRAM_ANALYZERS }) });
		const response = await h.get("/api/uv/analysis/options");
		expect(response.status).toBe(200);
		expect(response.body).toEqual({
			engine: "ghidra",
			source: "program",
			analyzers: [
				{ name: "ASCII Strings", enabled: false, defaultEnabled: true, description: "Finds strings" },
				{ name: "Decompiler Parameter ID", enabled: false, defaultEnabled: false, description: "Parameter recovery" },
				{ name: "Stack", enabled: true, defaultEnabled: true, description: "Creates stack variables" },
			],
		});
		expect(h.calls("analysis.options")).toHaveLength(1);
	});

	test("GET ?scope=catalog : le catalogue embarqué, sans appeler la session ; enabled = defaultEnabled", async () => {
		const h = await ghidra();
		const response = await h.get("/api/uv/analysis/options?scope=catalog");
		expect(response.status).toBe(200);
		expect(response.body.source).toBe("catalog");
		expect(response.body.engine).toBe("ghidra");
		expect(response.body.analyzers.length).toBeGreaterThan(0);
		for (const analyzer of response.body.analyzers) expect(analyzer.enabled).toBe(analyzer.defaultEnabled);
		expect(h.calls("analysis.options")).toEqual([]);
		expect(readCatalog()?.analyzers.length).toBe(response.body.analyzers.length);
	});

	test("GET : scope inconnu → 400 invalid-request ; sans projet ouvert → 409 no-active-project", async () => {
		const h = await ghidra();
		expect(errorOf(await h.get("/api/uv/analysis/options?scope=bogus"))).toEqual([400, "invalid-request"]);
		const closed = await ghidra({ open: false });
		expect(errorOf(await closed.get("/api/uv/analysis/options"))).toEqual([409, "no-active-project"]);
	});

	test("PUT : écrit les options (session analysis.setOptions) et renvoie la liste à jour, sans epoch ni journal", async () => {
		const h = await ghidra();
		h.script({ "analysis.setOptions": ok({ analyzers: PROGRAM_ANALYZERS }) });
		const epoch = await h.epoch();
		const response = await h.send("PUT", "/api/uv/analysis/options", { analyzers: { "ASCII Strings": false, Stack: true } });
		expect(response.status).toBe(200);
		expect(response.body.analyzers.map((analyzer: Json) => analyzer.name)).toEqual(["ASCII Strings", "Decompiler Parameter ID", "Stack"]);
		expect(h.calls("analysis.setOptions")).toEqual([{ op: "analysis.setOptions", analyzers: { "ASCII Strings": false, Stack: true } }]);
		expect(await h.epoch()).toBe(epoch);
		// objet vide = no-op accepté
		expect((await h.send("PUT", "/api/uv/analysis/options", { analyzers: {} })).status).toBe(200);
	});

	test("PUT : corps invalide → 400 invalid-options ; analyseur inconnu → 422 unknown-analyzer {names}", async () => {
		const h = await ghidra();
		for (const body of [{ analyzers: { Stack: "yes" } }, { analyzers: ["Stack"] }, {}, [], "text"]) {
			expect(errorOf(await h.send("PUT", "/api/uv/analysis/options", body)), JSON.stringify(body)).toEqual([400, "invalid-options"]);
		}
		const tooMany = Object.fromEntries(Array.from({ length: 401 }, (_, index) => [`A${index}`, true]));
		expect(errorOf(await h.send("PUT", "/api/uv/analysis/options", { analyzers: tooMany }))).toEqual([400, "invalid-options"]);
		expect(h.calls("analysis.setOptions")).toEqual([]);
		h.script({ "analysis.setOptions": err("unknown-analyzer", "Unknown analyzer", { names: ["Nope", "Nada"] }) });
		const unknown = await h.send("PUT", "/api/uv/analysis/options", { analyzers: { Nope: true, Nada: false } });
		expect(errorOf(unknown)).toEqual([422, "unknown-analyzer"]);
		expect(unknown.body.error.names).toEqual(["Nope", "Nada"]);
	});

	test("méthodes : PUT / GET seulement sur options, POST seulement sur run / cancel / fid, GET sur log", async () => {
		const h = await ghidra();
		expect(errorOf(await h.send("DELETE", "/api/uv/analysis/options"))).toEqual([405, "method-not-allowed"]);
		expect(errorOf(await h.send("GET", "/api/uv/analysis/run"))).toEqual([405, "method-not-allowed"]);
		expect(errorOf(await h.send("GET", "/api/uv/analysis/cancel"))).toEqual([405, "method-not-allowed"]);
		expect(errorOf(await h.send("GET", "/api/uv/analysis/fid"))).toEqual([405, "method-not-allowed"]);
		expect(errorOf(await h.send("GET", "/api/uv/analysis/fid/populate"))).toEqual([405, "method-not-allowed"]);
		expect(errorOf(await h.send("POST", "/api/uv/analysis/log", {}))).toEqual([405, "method-not-allowed"]);
		expect(errorOf(await h.send("GET", "/api/uv/projects/p1/debug-info"))).toEqual([405, "method-not-allowed"]);
	});
});

describe("run", () => {
	test("idle → running → exporting → done : 202, garde posée, epoch +1 à la fin, résultat avant / après", async () => {
		const h = await ghidra();
		expect((await h.indexStatus()).analysis).toMatchObject({ state: "idle", elapsedMs: 0 });
		const epoch = await h.epoch();
		h.status([{ state: "running", message: "Decoding", task: "Stack" }]);
		h.saveDelay(300);
		h.script({ "analysis.log": ok({ entries: [{ level: "warning", message: "Slow function at 00106e80", time: "2026-12-14T10:00:00.000Z" }] }) });
		const started = await h.send("POST", "/api/uv/analysis/run");
		expect(started.status).toBe(202);
		expect(started.body.state).toBe("running");
		expect(typeof started.body.startedAt).toBe("string");
		await waitFor(async () => (await h.indexStatus()).analysis.message === "Decoding");
		expect((await h.indexStatus()).analysis).toMatchObject({ state: "running", task: "Stack" });
		// l'epoch n'a pas bougé pendant le run
		expect(await h.epoch()).toBe(epoch);
		h.status([{ state: "done", functions: 5 }]);
		const seen: string[] = [];
		await waitFor(async () => {
			const state = (await h.indexStatus()).analysis.state as string;
			if (seen[seen.length - 1] !== state) seen.push(state);
			return state === "done";
		});
		expect(seen).toEqual(["running", "exporting", "done"]);
		const done = await h.indexStatus();
		expect(done.analysis.result).toEqual({ functionsBefore: 2, functionsAfter: 5 });
		expect(done.analysis.message).toBe("Analysis complete");
		expect(done.epoch).toBe(epoch + 1);
		expect(await h.epoch()).toBe(epoch + 1);
		// sauvegarde puis ré-export : la session a reçu `save`, et les messages de la session sont gardés
		expect(h.calls("save").length).toBeGreaterThanOrEqual(1);
		expect(h.calls("analysis.log")).toHaveLength(1);
		const events = readFileSync(join(h.projectsDir, "p1", "analysis-events.jsonl"), "utf8");
		expect(events).toContain("Analysis started");
		expect(events).toContain("Analysis finished: 5 functions (2 before)");
		expect(events).toContain("Slow function");
	});

	test("run : analyseurs et plage (adresses du service) → adresses Ghidra ; corps vide = tout", async () => {
		const h = await ghidra();
		h.status([{ state: "done", functions: 2 }]);
		expect((await h.send("POST", "/api/uv/analysis/run", { analyzers: ["Stack", "Stack", "ASCII Strings"], range: { start: "0x406e80", end: "0x406eff" } })).status).toBe(202);
		const [call] = h.calls("analysis.run");
		expect(call).toMatchObject({ analyzers: ["Stack", "ASCII Strings"] });
		expect(call!.start.toLowerCase()).toMatch(/106e80$/);
		expect(call!.end.toLowerCase()).toMatch(/106eff$/);
		await waitFor(async () => (await h.indexStatus()).analysis.state === "done");
		expect((await h.send("POST", "/api/uv/analysis/run")).status).toBe(202);
		expect(h.calls("analysis.run")[1]).toEqual({ op: "analysis.run" });
	});

	test("run : erreurs du contrat (invalid-range 400, address-not-mapped 422, unknown-analyzer 422 {names}, corps invalide 400)", async () => {
		const h = await ghidra();
		for (const range of [{ start: "zz", end: "0x10" }, { start: "0x20", end: "0x10" }, { start: "0x10" }, "0x10-0x20"]) {
			expect(errorOf(await h.send("POST", "/api/uv/analysis/run", { range })), JSON.stringify(range)).toEqual([400, "invalid-range"]);
		}
		expect(errorOf(await h.send("POST", "/api/uv/analysis/run", { analyzers: "Stack" }))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.send("POST", "/api/uv/analysis/run", [1]))).toEqual([400, "invalid-request"]);
		expect(h.calls("analysis.run")).toEqual([]);
		h.script({ "analysis.run": err("address-not-mapped", "range is outside the program memory") });
		expect(errorOf(await h.send("POST", "/api/uv/analysis/run", { range: { start: "0x900000", end: "0x900010" } }))).toEqual([422, "address-not-mapped"]);
		h.script({ "analysis.run": err("unknown-analyzer", "Unknown analyzer", { names: ["Nope"] }) });
		const unknown = await h.send("POST", "/api/uv/analysis/run", { analyzers: ["Nope"] });
		expect(errorOf(unknown)).toEqual([422, "unknown-analyzer"]);
		expect(unknown.body.error.names).toEqual(["Nope"]);
		// un run refusé ne pose pas la garde
		expect((await h.indexStatus()).analysis.state).toBe("idle");
	});

	test("run : sans projet ouvert 409 no-active-project ; un run déjà actif → 409 analysis-running", async () => {
		const closed = await ghidra({ open: false });
		expect(errorOf(await closed.send("POST", "/api/uv/analysis/run"))).toEqual([409, "no-active-project"]);
		const h = await ghidra();
		h.status([{ state: "running", message: "busy" }]);
		expect((await h.send("POST", "/api/uv/analysis/run")).status).toBe(202);
		expect(errorOf(await h.send("POST", "/api/uv/analysis/run"))).toEqual([409, "analysis-running"]);
		expect(h.calls("analysis.run")).toHaveLength(1);
	});

	test("annulation : cancel pendant un run → {cancelled:true}, état final cancelled (modèle ré-exporté, epoch +1) ; sans run → {cancelled:false}", async () => {
		const h = await ghidra();
		expect(await h.send("POST", "/api/uv/analysis/cancel")).toEqual({ status: 200, body: { cancelled: false } });
		const epoch = await h.epoch();
		h.status([{ state: "running", message: "busy" }]);
		h.script({ "analysis.cancel": ok({ cancelled: true }) });
		await h.send("POST", "/api/uv/analysis/run");
		expect(await h.send("POST", "/api/uv/analysis/cancel")).toEqual({ status: 200, body: { cancelled: true } });
		expect(h.calls("analysis.cancel")).toHaveLength(1);
		h.status([{ state: "cancelled", functions: 3 }]);
		await waitFor(async () => (await h.indexStatus()).analysis.state === "cancelled");
		const final = await h.indexStatus();
		expect(final.analysis.result).toEqual({ functionsBefore: 2, functionsAfter: 3 });
		expect(final.analysis.message).toBe("Analysis cancelled");
		expect(final.epoch).toBe(epoch + 1);
		// plus rien à annuler
		expect(await h.send("POST", "/api/uv/analysis/cancel")).toEqual({ status: 200, body: { cancelled: false } });
	});

	test("échec : état failed avec error, garde levée ; un nouveau run est possible", async () => {
		const h = await ghidra();
		h.status([{ state: "failed", error: "Out of memory" }]);
		await h.send("POST", "/api/uv/analysis/run");
		await waitFor(async () => (await h.indexStatus()).analysis.state === "failed");
		const failed = (await h.indexStatus()).analysis;
		expect(failed.error).toBe("Out of memory");
		expect(failed.message).toBe("Analysis failed");
		h.status([{ state: "done", functions: 2 }]);
		expect((await h.send("POST", "/api/uv/analysis/run")).status).toBe(202);
		await waitFor(async () => (await h.indexStatus()).analysis.state === "done");
	});

	test("session muette : après 3 interrogations sans réponse le run échoue et la garde est levée (unitaire)", async () => {
		const events: AnalysisJournalEntry[] = [];
		let locked = 0;
		const task = new AnalysisTask(
			{
				call: async () => null,
				exportModel: async () => undefined,
				bump: () => undefined,
				lock: () => void (locked += 1),
				unlock: () => void (locked -= 1),
				collectLog: async () => [],
				event: (entry) => void events.push(entry),
			},
			5,
		);
		task.begin(7);
		expect(task.active).toBe(true);
		expect(locked).toBe(1);
		await waitFor(() => !task.active);
		expect(task.status()).toMatchObject({ state: "failed", error: "The analysis session stopped answering." });
		expect(locked).toBe(0);
		expect(events.at(-1)?.level).toBe("error");
	});
});

describe("garde d'écriture pendant un run", () => {
	test("écritures → 409 analysis-running (édition, signet, options, FID, debug-info), lecture OK ; levée à la fin", async () => {
		const h = await ghidra();
		h.status([{ state: "running", message: "busy" }]);
		await h.send("POST", "/api/uv/analysis/run");
		const epoch = await h.epoch();
		const edit = await h.send("POST", "/api/uv/edits", { action: "rename", target: "/function/0x406e80:ram", value: "renamed" });
		expect(errorOf(edit)).toEqual([409, "analysis-running"]);
		expect(errorOf(await h.send("POST", "/api/uv/bookmarks", { address: "0x406e84", type: "Note", comment: "x" }))).toEqual([409, "analysis-running"]);
		expect(errorOf(await h.send("PUT", "/api/uv/analysis/options", { analyzers: { Stack: true } }))).toEqual([409, "analysis-running"]);
		expect(errorOf(await h.send("POST", "/api/uv/analysis/fid", {}))).toEqual([409, "analysis-running"]);
		expect(errorOf(await h.send("POST", "/api/uv/analysis/fid/populate", { name: "libc" }))).toEqual([409, "analysis-running"]);
		const debug = await h.multipart("/api/uv/projects/p1/debug-info", { file: { bytes: DWARF, name: "ls.debug" } });
		expect(errorOf(debug)).toEqual([409, "analysis-running"]);
		// aucune de ces écritures n'a atteint la session, et l'epoch n'a pas bougé
		expect(h.calls("analysis.setOptions")).toEqual([]);
		expect(h.calls("fid.apply")).toEqual([]);
		expect(h.calls("fid.populate")).toEqual([]);
		expect(h.calls("debuginfo.dwarf")).toEqual([]);
		expect(h.calls("symbols.bookmarkAdd")).toEqual([]);
		expect(await h.epoch()).toBe(epoch);
		// lectures : passent pendant le run
		expect((await h.get("/api/uv/bookmarks")).status).toBe(200);
		expect((await h.get("/api/uv/analysis/log")).status).toBe(200);
		expect((await h.indexStatus()).analysis.state).toBe("running");
		// fin du run : la garde tombe
		h.status([{ state: "done", functions: 2 }]);
		await waitFor(async () => (await h.indexStatus()).analysis.state === "done");
		const after = await h.send("POST", "/api/uv/bookmarks", { address: "0x406e84", type: "Note", comment: "x" });
		expect(after.body.error?.code).not.toBe("analysis-running");
	});

	test("garde posée aussi pendant exporting ; la fermeture du projet pendant un run la lève (failed)", async () => {
		const h = await ghidra();
		h.saveDelay(400);
		h.status([{ state: "done", functions: 2 }]);
		await h.send("POST", "/api/uv/analysis/run");
		await waitFor(async () => (await h.indexStatus()).analysis.state === "exporting");
		expect(errorOf(await h.send("PUT", "/api/uv/analysis/options", { analyzers: { Stack: true } }))).toEqual([409, "analysis-running"]);
		await waitFor(async () => (await h.indexStatus()).analysis.state === "done");
		h.saveDelay(0);
		h.status([{ state: "running", message: "busy" }]);
		await h.send("POST", "/api/uv/analysis/run");
		await h.service.closeProjectEngine("p1");
		await h.service.open("p1");
		const status = (await h.indexStatus()).analysis;
		expect(status.state).toBe("failed");
		expect(status.error).toContain("project was closed");
		expect(errorOf(await h.send("POST", "/api/uv/bookmarks", { address: "0x406e84", type: "Note" })).at(1)).not.toBe("analysis-running");
	});
});

describe("index/status", () => {
	test("analysis (idle par défaut) et epoch réel, identique à GET /edits", async () => {
		const h = await ghidra();
		const status = await h.indexStatus();
		expect(status).toMatchObject({ state: "ready", analysis: { state: "idle", message: "No analysis is running", elapsedMs: 0 } });
		expect(status.epoch).toBe(await h.epoch());
	});
});

describe("fid", () => {
	const RESULT = {
		renamed: 2,
		scanned: 40,
		databases: [{ name: "libc6", source: "shipped", matches: 2 }],
		functions: [
			{ address: "0x106e80", before: "FUN_00106e80", after: "strlen" },
			{ address: "0x107000", before: "FUN_00107000", after: "memcpy" },
		],
	};

	test("renamed > 0 : adresses du service, epoch +1, modèle ré-exporté, entrée de journal ; bases transmises", async () => {
		const h = await ghidra();
		h.script({ "fid.apply": ok(RESULT) });
		const epoch = await h.epoch();
		const response = await h.send("POST", "/api/uv/analysis/fid", { databases: ["libc6", "libc6"] });
		expect(response.status).toBe(200);
		expect(response.body).toEqual({
			renamed: 2,
			scanned: 40,
			databases: [{ name: "libc6", source: "shipped", matches: 2 }],
			functions: [
				{ address: "0x406e80", before: "FUN_00106e80", after: "strlen" },
				{ address: "0x407000", before: "FUN_00107000", after: "memcpy" },
			],
		});
		expect(h.calls("fid.apply")).toEqual([{ op: "fid.apply", databases: ["libc6"] }]);
		expect(await h.epoch()).toBe(epoch + 1);
		expect(h.calls("save").length).toBeGreaterThanOrEqual(1);
		const log = await h.get("/api/uv/analysis/log?source=fid");
		expect(log.body.entries.map((entry: Json) => entry.message)).toEqual(["Function ID: 2 of 40 functions renamed"]);
	});

	test("renamed = 0 : pas d'epoch, message « aucune base » quand rien ne s'applique ; sans corps = toutes les bases", async () => {
		const h = await ghidra();
		h.script({ "fid.apply": ok({ renamed: 0, scanned: 40, databases: [], functions: [] }) });
		const epoch = await h.epoch();
		const response = await h.send("POST", "/api/uv/analysis/fid");
		expect(response.status).toBe(200);
		expect(response.body).toEqual({ renamed: 0, scanned: 40, databases: [], functions: [], message: "No function ID database applies to this program" });
		expect(h.calls("fid.apply")).toEqual([{ op: "fid.apply" }]);
		expect(await h.epoch()).toBe(epoch);
	});

	test("fid : corps invalide → 400 invalid-request ; réponse de session illisible → 502", async () => {
		const h = await ghidra();
		expect(errorOf(await h.send("POST", "/api/uv/analysis/fid", { databases: "libc" }))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.send("POST", "/api/uv/analysis/fid", [1]))).toEqual([400, "invalid-request"]);
		h.script({ "fid.apply": ok({ nothing: true }) });
		expect(errorOf(await h.send("POST", "/api/uv/analysis/fid", {}))).toEqual([502, "invalid-response"]);
	});

	test("populate : {name, path, functions} ; nom invalide → 400 invalid-name (service, puis session)", async () => {
		const h = await ghidra();
		h.script({ "fid.populate": ok({ name: "mylibc", path: "/data/fid/mylibc.fidb", functions: 321 }) });
		const response = await h.send("POST", "/api/uv/analysis/fid/populate", { name: "mylibc", library: "libc", version: "2.39" });
		expect(response.status).toBe(200);
		expect(response.body).toEqual({ name: "mylibc", path: "/data/fid/mylibc.fidb", functions: 321 });
		expect(h.calls("fid.populate")).toEqual([{ op: "fid.populate", name: "mylibc", library: "libc", version: "2.39" }]);
		for (const name of ["", "has space", "a/b", "x".repeat(65), 5, undefined]) {
			expect(errorOf(await h.send("POST", "/api/uv/analysis/fid/populate", { name })), String(name)).toEqual([400, "invalid-name"]);
		}
		h.script({ "fid.populate": err("invalid-name", "Reserved name") });
		expect(errorOf(await h.send("POST", "/api/uv/analysis/fid/populate", { name: "ok" }))).toEqual([400, "invalid-name"]);
		expect(errorOf(await h.send("POST", "/api/uv/analysis/fid/populate", { name: "ok", version: 3 }))).toEqual([400, "invalid-request"]);
	});

	test("délai de session : fid.* et debuginfo.dwarf = 10 minutes", () => {
		expect(LONG_SESSION_TIMEOUT_MS).toBe(600_000);
		expect(MAX_DEBUG_INFO_BYTES).toBe(256 * 1024 * 1024);
	});
});

describe("debug-info", () => {
	const upload = (h: Awaited<ReturnType<typeof ghidra>>, bytes: Uint8Array, name = "ls.debug", extra: Record<string, string> = {}) =>
		h.multipart("/api/uv/projects/p1/debug-info", { file: { bytes, name }, ...extra });

	test("DWARF : fichier copié sous <projet>/debug/, session debuginfo.dwarf, epoch +1, {kind, applied}", async () => {
		const h = await ghidra();
		h.script({ "debuginfo.dwarf": ok({ functions: 12, types: 30 }) });
		const epoch = await h.epoch();
		const response = await upload(h, DWARF, "../evil name.debug");
		expect(response.status).toBe(200);
		expect(response.body).toEqual({ kind: "dwarf", applied: { functions: 12, types: 30 } });
		const [call] = h.calls("debuginfo.dwarf");
		expect(call!.path).toBe(join(h.projectsDir, "p1", "debug", "evil_name.debug"));
		expect(readFileSync(call!.path)).toEqual(Buffer.from(DWARF));
		expect(await h.epoch()).toBe(epoch + 1);
		const log = await h.get("/api/uv/analysis/log?source=debug-info");
		expect(log.body.entries.map((entry: Json) => entry.message)).toEqual(["DWARF applied: 12 functions, 30 types"]);
		// `kind` explicite cohérent
		expect((await upload(h, DWARF, "again.debug", { kind: "dwarf" })).status).toBe(200);
	});

	test("PDB → 422 debug-format-not-implemented ; ELF sans DWARF ou format inconnu → 415 ; kind contradictoire → 415 ; kind inconnu → 400", async () => {
		const h = await ghidra();
		const pdb = await upload(h, PDB, "ls.pdb");
		expect(errorOf(pdb)).toEqual([422, "debug-format-not-implemented"]);
		expect(pdb.body.error.message).toBe("PDB debug information is not supported yet");
		expect(errorOf(await upload(h, PLAIN_ELF))).toEqual([415, "unsupported-debug-format"]);
		expect(errorOf(await upload(h, new Uint8Array([1, 2, 3, 4, 5])))).toEqual([415, "unsupported-debug-format"]);
		expect(errorOf(await upload(h, DWARF, "ls.debug", { kind: "pdb" }))).toEqual([415, "unsupported-debug-format"]);
		expect(errorOf(await upload(h, DWARF, "ls.debug", { kind: "stabs" }))).toEqual([400, "invalid-request"]);
		expect(h.calls("debuginfo.dwarf")).toEqual([]);
		// les fichiers refusés ne restent pas sur le volume
		expect(existsSync(join(h.projectsDir, "p1", "debug", "ls.pdb"))).toBe(false);
		expect(existsSync(join(h.projectsDir, "p1", "debug", "ls.debug"))).toBe(false);
	});

	test("sans fichier 400 missing-file ; fichier vide 400 ; projet inconnu 404 ; pas prêt 409 project-not-ready ; autre projet que l'ouvert 409", async () => {
		const h = await ghidra();
		expect(errorOf(await h.multipart("/api/uv/projects/p1/debug-info", { kind: "dwarf" }))).toEqual([400, "missing-file"]);
		expect(errorOf(await h.send("POST", "/api/uv/projects/p1/debug-info", { not: "multipart" }))).toEqual([400, "missing-file"]);
		expect(errorOf(await upload(h, new Uint8Array(0)))).toEqual([400, "empty-file"]);
		expect(errorOf(await h.multipart("/api/uv/projects/nope/debug-info", { file: { bytes: DWARF, name: "x" } }))).toEqual([404, "project-not-found"]);
		expect(errorOf(await h.multipart("/api/uv/projects/p2/debug-info", { file: { bytes: DWARF, name: "x" } }))).toEqual([409, "project-not-ready"]);
		const closed = await ghidra({ open: false });
		expect(errorOf(await closed.multipart("/api/uv/projects/p1/debug-info", { file: { bytes: DWARF, name: "x" } }))).toEqual([409, "project-not-ready"]);
	});

	test("> 256 Mo → 413 file-too-large (sans lire le fichier) ; debug-info-mismatch → 422, fichier retiré, pas d'epoch", async () => {
		const h = await ghidra();
		const big = { get: (key: string) => (key === "file" ? { size: MAX_DEBUG_INFO_BYTES + 1, name: "huge.debug", arrayBuffer: async () => new ArrayBuffer(0) } : null) };
		const response = await h.service.debugInfo("p1", { formData: async () => big } as unknown as Request);
		expect(response.status).toBe(413);
		expect(((await response.json()) as Json).error.code).toBe("file-too-large");
		h.script({ "debuginfo.dwarf": err("debug-info-mismatch", "No section of the DWARF file matches the program") });
		const epoch = await h.epoch();
		const mismatch = await upload(h, DWARF, "other.debug");
		expect(errorOf(mismatch)).toEqual([422, "debug-info-mismatch"]);
		expect(existsSync(join(h.projectsDir, "p1", "debug", "other.debug"))).toBe(false);
		expect(await h.epoch()).toBe(epoch);
	});
});

describe("journal", () => {
	const writeImportLog = (h: Awaited<ReturnType<typeof ghidra>>) =>
		writeFileSync(
			join(h.projectsDir, "p1", "ghidra", "analyze.log"),
			[
				"INFO  IMPORTING: /data/p1/ls (Loader)",
				"INFO  ANALYZING all memory and code: /ls (AutoAnalysisManager)",
				"WARN  Decompiler Parameter ID: unable to resolve call at 00106e90 (DecompilerParameterIdAnalyzer)",
				"ERROR Disassembly failed at 00107000 (X)",
				"SetAnalyzerOptions: ABSENT Nope",
				"something unrelated",
				"INFO  REPORT: Analysis succeeded for file: /ls (HeadlessAnalyzer)",
			].join("\n"),
		);

	test("fusion : import (analyze.log) + événements + signets Error/Warning ; compteurs sur la liste complète", async () => {
		const h = await ghidra();
		writeImportLog(h);
		h.script({
			"symbols.bookmarks": ok({
				bookmarks: [
					{ id: "b1", type: "Error", category: "Bad Instruction", address: "0x107010", comment: "Bad instruction" },
					{ id: "b2", type: "Warning", category: "Analysis", address: "0x106e84", comment: "Careful" },
					{ id: "b3", type: "Note", category: "Note", address: "0x106e88", comment: "just a note" },
					{ id: "b4", type: "Info", category: "Analysis", address: "0x106e8c", comment: "info only" },
				],
			}),
			"analysis.log": ok({ entries: [] }),
		});
		h.status([{ state: "done", functions: 2 }]);
		await h.send("POST", "/api/uv/analysis/run");
		await waitFor(async () => (await h.indexStatus()).analysis.state === "done");
		const response = await h.get("/api/uv/analysis/log");
		expect(response.status).toBe(200);
		const entries = response.body.entries as Json[];
		const messages = entries.map((entry) => `${entry.source}/${entry.level}: ${entry.message}`);
		// l'import d'abord (ordre du fichier), puis les événements, puis les signets par adresse
		// lignes d'infrastructure (scripts, chemins) écartées : la première entrée est le premier avertissement
		expect(messages[0]).toBe("analysis/warning: Decompiler Parameter ID: unable to resolve call at 00106e90");
		expect(messages).toContain("analysis/info: Analysis succeeded");
		expect(messages.some((line) => /REPORT|file:|\.java|HeadlessAnalyzer/.test(line))).toBe(false);
		expect(messages).toContain("analysis/warning: Decompiler Parameter ID: unable to resolve call at 00106e90");
		expect(messages).toContain("analysis/error: Disassembly failed at 00107000");
		expect(messages).toContain("analysis/warning: SetAnalyzerOptions: ABSENT Nope");
		expect(messages.some((line) => line.includes("something unrelated"))).toBe(false);
		const started = messages.indexOf("analysis/info: Analysis started");
		expect(started).toBeGreaterThan(messages.indexOf("analysis/error: Disassembly failed at 00107000"));
		expect(messages.slice(-2)).toEqual(["bookmark/warning: Careful", "bookmark/error: Bad instruction"]);
		expect(entries.find((entry) => entry.message === "Careful")?.address).toBe("0x406e84");
		expect(entries.find((entry) => entry.message.startsWith("Decompiler Parameter ID"))?.address).toBe("0x406e90");
		expect(response.body.counts).toEqual({
			total: entries.length,
			warnings: entries.filter((entry) => entry.level === "warning").length,
			errors: entries.filter((entry) => entry.level === "error").length,
		});
		expect(response.body.counts.warnings).toBe(3);
		expect(response.body.counts.errors).toBe(2);
		expect(response.body.truncated).toBe(false);
	});

	test("filtres source / level / limit : counts non filtrés, truncated quand la limite coupe", async () => {
		const h = await ghidra();
		writeImportLog(h);
		h.script({ "symbols.bookmarks": ok({ bookmarks: [{ id: "b1", type: "Error", category: "Bad", address: "0x107010", comment: "Bad instruction" }] }) });
		const all = (await h.get("/api/uv/analysis/log")).body;
		const errors = await h.get("/api/uv/analysis/log?level=error");
		expect(errors.body.entries.every((entry: Json) => entry.level === "error")).toBe(true);
		expect(errors.body.entries).toHaveLength(2);
		expect(errors.body.counts).toEqual(all.counts);
		const bookmarks = await h.get("/api/uv/analysis/log?source=bookmark");
		expect(bookmarks.body.entries).toEqual([{ source: "bookmark", level: "error", message: "Bad instruction", address: "0x407010" }]);
		const limited = await h.get("/api/uv/analysis/log?limit=2");
		expect(limited.body.entries).toHaveLength(2);
		expect(limited.body.truncated).toBe(true);
		expect(limited.body.counts.total).toBe(all.counts.total);
		expect(errorOf(await h.get("/api/uv/analysis/log?source=bogus"))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.get("/api/uv/analysis/log?level=fatal"))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.get("/api/uv/analysis/log?limit=0"))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.get("/api/uv/analysis/log?limit=abc"))).toEqual([400, "invalid-request"]);
	});

	test("import sans log lisible : au moins une ligne info de résumé ; sans projet → 409", async () => {
		const h = await ghidra();
		const response = await h.get("/api/uv/analysis/log");
		expect(response.status).toBe(200);
		expect(response.body.entries[0]).toEqual({ source: "analysis", level: "info", message: "Analysis complete: 2 functions" });
		const closed = await ghidra({ open: false });
		expect(errorOf(await closed.get("/api/uv/analysis/log"))).toEqual([409, "no-active-project"]);
	});

	test("unitaires : parseAnalyzeLog (niveaux, adresses) et mergeLog (ordre, filtres)", () => {
		const parsed = parseAnalyzeLog("ERROR Boom at 0x00101000 (X)\nWARN  careful\ndebug noise\nINFO  Total Time 12s", (address) => `S${address}`);
		expect(parsed).toEqual([
			{ source: "analysis", level: "error", message: "Boom at 0x00101000", address: "S0x00101000" },
			{ source: "analysis", level: "warning", message: "careful" },
			{ source: "analysis", level: "info", message: "Total Time 12s" },
		]);
		const merged = mergeLog(
			{
				imported: [{ source: "analysis", level: "info", message: "i" }],
				events: [
					{ source: "fid", level: "info", message: "late", time: "2026-01-02T00:00:00Z" },
					{ source: "fid", level: "info", message: "early", time: "2026-01-01T00:00:00Z" },
				],
				bookmarks: [
					{ source: "bookmark", level: "error", message: "hi", address: "0x20" },
					{ source: "bookmark", level: "warning", message: "lo", address: "0x10" },
				],
			},
			{ limit: 10 },
		);
		expect(merged.entries.map((entry) => entry.message)).toEqual(["i", "early", "late", "lo", "hi"]);
		expect(merged.counts).toEqual({ total: 5, warnings: 1, errors: 1 });
		expect(mergeLog({ imported: [], events: merged.entries, bookmarks: [] }, { source: "fid", limit: 1 })).toMatchObject({ truncated: true });
	});
});

describe("import", () => {
	const harnesses: Array<ReturnType<typeof makeHarness>> = [];
	afterEach(async () => {
		for (const harness of harnesses.splice(0)) {
			await harness.service.shutdown();
			rmSync(harness.dir, { recursive: true, force: true });
		}
	});
	const create = async (engine: string, fields: Record<string, string>) => {
		const harness = makeHarness({ fake: "sleeping", analysisTimeoutMs: 60_000 });
		harnesses.push(harness);
		const form = new FormData();
		form.set("file", new File([new Uint8Array([1, 2, 3])], "ls"));
		form.set("engine", engine);
		for (const [key, value] of Object.entries(fields)) form.set(key, value);
		const response = await harness.service.create(new Request("http://127.0.0.1:7777/api/uv/projects", { method: "POST", body: form }));
		return { harness, response, body: (await response.json()) as Json };
	};

	test("analyzers valide : 201, persisté dans le projet, exposé par GET /projects/:id, écrit dans analyzers.json", async () => {
		const { harness, response, body } = await create("ghidra", { analyzers: JSON.stringify({ "Stack": false, "Decompiler Parameter ID": true }) });
		expect(response.status).toBe(201);
		expect(body.analyzers).toEqual({ Stack: false, "Decompiler Parameter ID": true });
		const file = join(harness.projectsDir, body.id, "analyzers.json");
		expect(JSON.parse(readFileSync(file, "utf8"))).toEqual({ Stack: false, "Decompiler Parameter ID": true });
		const stored = (await (await harness.service.get(body.id)).json()) as Json;
		expect(stored.analyzers).toEqual({ Stack: false, "Decompiler Parameter ID": true });
		const list = (await (await harness.service.list()).json()) as Json;
		expect((list.projects ?? list).find((project: Json) => project.id === body.id).analyzers).toEqual({ Stack: false, "Decompiler Parameter ID": true });
	});

	test("sans analyzers : {} et pas de analyzers.json ; champ vide accepté", async () => {
		for (const fields of [{}, { analyzers: "" }, { analyzers: "{}" }] as Array<Record<string, string>>) {
			const { harness, body } = await create("ghidra", fields);
			expect(body.analyzers).toEqual({});
			expect(existsSync(join(harness.projectsDir, body.id, "analyzers.json"))).toBe(false);
		}
	});

	test("analyzers invalide → 400 invalid-analyzers, quel que soit le moteur (aucun projet créé)", async () => {
		const tooMany = JSON.stringify(Object.fromEntries(Array.from({ length: 401 }, (_, index) => [`A${index}`, true])));
		for (const engine of ["ghidra", "rizin"]) {
			for (const analyzers of ["not json", "[true]", '"Stack"', '{"Stack":"yes"}', '{"Stack":1}', "null", tooMany]) {
				const { response, body } = await create(engine, { analyzers });
				expect([engine, analyzers.slice(0, 20), response.status, body.error.code]).toEqual([engine, analyzers.slice(0, 20), 400, "invalid-analyzers"]);
			}
		}
		expect(parseAnalyzersField("{}")).toEqual({ ok: true, analyzers: {} });
	});

	test("rizin : analyzers valide ignoré (projet sans analyzers, pas de fichier)", async () => {
		const { harness, response, body } = await create("rizin", { analyzers: '{"Stack":false}' });
		expect(response.status).toBe(201);
		expect(body.analyzers).toEqual({});
		expect(existsSync(join(harness.projectsDir, body.id, "analyzers.json"))).toBe(false);
	});

	test("analysisArgs : -preScript SetAnalyzerOptions.java <fichier> après le préréglage full, avant -import ; absent sans surcharges ; jamais à la réouverture", () => {
		const engine = new GhidraEngine({ analyze: "/ghidra/support/analyzeHeadless", scripts: "/app/ghidra-scripts" });
		const args = engine.analysisArgs("/data/p/ls", "/data/p/ghidra/model.json", "full", undefined, "/data/p/analyzers.json");
		const full = args.indexOf(FULL_ANALYSIS_SCRIPT);
		const overrides = args.indexOf(ANALYZER_OPTIONS_SCRIPT);
		expect(ANALYZER_OPTIONS_SCRIPT).toBe("SetAnalyzerOptions.java");
		expect(args[overrides - 1]).toBe("-preScript");
		expect(args[overrides + 1]).toBe("/data/p/analyzers.json");
		expect(full).toBeGreaterThan(-1);
		expect(overrides).toBeGreaterThan(full);
		expect(overrides).toBeLessThan(args.indexOf("-import"));
		expect(args.indexOf("-scriptPath")).toBeLessThan(full);
		const plain = engine.analysisArgs("/data/p/ls", "/data/p/ghidra/model.json", "default");
		expect(plain).not.toContain(ANALYZER_OPTIONS_SCRIPT);
		expect(engine.reopenArgs("/data/p/ls", "/data/p/ghidra/model.json")).not.toContain("-preScript");
	});
});

describe("capacités, rizin", () => {
	test("CAPABILITIES : famille analysis (8 actions) pour ghidra, vide pour rizin ; la route la publie", async () => {
		const actions = ["options", "set-options", "run", "cancel", "fid", "fid-populate", "debug-info", "log"];
		expect(CAPABILITIES.ghidra.analysis).toEqual(actions);
		expect(CAPABILITIES.rizin.analysis).toEqual([]);
		const h = await ghidra();
		expect((await h.get("/api/uv/capabilities")).body.actions.analysis).toEqual(actions);
	});

	test("projet rizin : toutes les routes → 422 unsupported-for-engine", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		await harness.service.shutdown();
		const service = new UltravioletService({
			rizinBin: writeFakeRizinStateful(mkdtempSync(join(tmpdir(), "uv-analysis-rizin-")), [{ offset: 0x404870, name: "strlen_2", size: 0x1d0 }]),
			analysisTimeoutMs: 5_000,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
		});
		closers.push(async () => {
			await service.shutdown();
			rmSync(harness.dir, { recursive: true, force: true });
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
			["GET", "/api/uv/analysis/options"],
			["GET", "/api/uv/analysis/options?scope=catalog"],
			["PUT", "/api/uv/analysis/options", { analyzers: {} }],
			["POST", "/api/uv/analysis/run", {}],
			["POST", "/api/uv/analysis/cancel", {}],
			["POST", "/api/uv/analysis/fid", {}],
			["POST", "/api/uv/analysis/fid/populate", { name: "x" }],
			["GET", "/api/uv/analysis/log"],
		] as Array<[string, string, unknown?]>) {
			expect(errorOf(await call(method, path, body)), `${method} ${path}`).toEqual([422, "unsupported-for-engine"]);
		}
		const form = new FormData();
		form.set("file", new File([DWARF], "x.debug"));
		const debug = await app.fetch(new Request(`http://127.0.0.1:7777/api/uv/projects/${id}/debug-info`, { method: "POST", body: form }));
		expect([debug.status, ((await debug.json()) as Json).error.code]).toEqual([422, "unsupported-for-engine"]);
	});
});

describe("unitaires", () => {
	test("parseRunBody : plage hexadécimale, analyseurs dédoublonnés", () => {
		expect(parseRunBody({})).toEqual({ ok: true, request: {} });
		expect(parseRunBody({ analyzers: ["a", "a", "b"], range: { start: "0x10", end: "0x20" } })).toEqual({
			ok: true,
			request: { analyzers: ["a", "b"], range: { start: 16, end: 32 } },
		});
		expect(parseRunBody({ range: { start: "0x20", end: "0x10" } })).toMatchObject({ ok: false, code: "invalid-range", status: 400 });
	});

	test("detectDebugKind : lit les octets (DWARF dans un ELF, PDB), pas l'extension", () => {
		const dir = mkdtempSync(join(tmpdir(), "uv-analysis-kind-"));
		cleanup.push(dir);
		const files: Array<[string, Uint8Array, string | null]> = [
			["a.txt", DWARF, "dwarf"],
			["b.dwarf", PLAIN_ELF, null],
			["c.pdb", PDB, "pdb"],
			["d.bin", new Uint8Array(40), null],
			["e.debug", new Uint8Array(), null],
		];
		for (const [name, bytes, kind] of files) {
			writeFileSync(join(dir, name), bytes);
			expect(detectDebugKind(join(dir, name)), name).toBe(kind as "dwarf" | "pdb" | null);
		}
		expect(detectDebugKind(join(dir, "missing"))).toBeNull();
	});
});
