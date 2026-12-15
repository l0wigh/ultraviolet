/**
 * Diff de versions (bloc G14) : comparaison de deux projets Ghidra, détail d'une fonction, transfert d'annotations.
 *
 * Contrat : `docs/CONTRACT-diff.md`. Session simulée : un script qui parle le protocole de la session (`save`,
 * `interop.exportGzf`, `diff.read`, `diff.apply`, …) ; le reste (réexport) passe par le faux standard
 * `fake-ghidra-session.ts`. Le faux `analyzeHeadless` reconnaît `UvVersionDiff.java` : il écrit les lignes
 * `UV-DIFF-STEP` de `diff-script.json`, attend (ou non) le fichier `release`, puis écrit `result.json`.
 *
 * | route / sujet                                          | code                         | test                                   |
 * | ------------------------------------------------------ | ---------------------------- | -------------------------------------- |
 * | POST /diff → 202, 400, 404, 409, 422, 503              | service.ts diffStart         | « POST /diff : lignes d'erreur »       |
 * | POST /diff → garde analyse / script / diff-running     | service.ts #diffBusy         | « gardes 409 »                         |
 * | GET /diff/<id> : progression, résultat, adresses       | ghidra-diff.ts DiffTask      | « comparaison », « conversion »        |
 * | GET /diff/<id> : export-failed, diff-failed, incompat. | ghidra-diff.ts DiffTask.run  | « échecs »                             |
 * | POST /diff/<id>/cancel                                 | service.ts diffCancel        | « annulation »                         |
 * | dossier <volume>/diff/<id>, reliquats, 10 derniers     | DiffTask.run, cleanDiffDir   | « ménage », « 10 derniers runs »       |
 * | GET /diff/function                                     | service.ts diffFunction      | « GET /diff/function »                 |
 * | POST /diff/apply + undo / redo                         | service.ts diffApply         | « apply », « undo »                    |
 * | Rizin                                                  | capabilities.ts supports     | « Rizin → 422 »                        |
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { buildAddressMap } from "../src/engines/address-map";
import {
	MAX_DIFF_RUNS,
	applyLabel,
	convertDiffResult,
	parseApplyBody,
	parseDiffBody,
	parseStepLine,
	readableStep,
} from "../src/engines/ghidra-diff";
import { ghidraToService } from "../src/engines/ghidra-types";
import { UltravioletService } from "../src/service";
import { fakeRizinWiring, waitFor } from "./helpers";

type Json = Record<string, any>;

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

/** Source : base 0x100000 ; destination : base 0x200000 (deux cartes d'adresses différentes). */
const SOURCE_BASE = 0x100000;
const DESTINATION_BASE = 0x200000;

const model = (base: number, entries: string[]) => ({
	modelVersion: 11,
	program: "ls",
	imageBase: `0x${base.toString(16)}`,
	decompileOnDemand: true,
	functions: entries.map((entry, index) => ({
		entry,
		name: index === 0 ? "second" : "FUN_" + entry,
		size: 0x20,
		c: index === 2 ? "" : `int f${index}(void)\n{\n  return ${index};\n}`,
		signature: "int f(void)",
		returnType: "int",
		comment: "",
		params: [],
		locals: [],
		highvars: [],
		tokens: [],
		warnings: [],
		decompiled: index !== 2,
	})),
	imports: [],
	exports: [],
	segments: [{ name: ".text", start: (base + 0x1000).toString(16).padStart(8, "0"), end: (base + 0x10000).toString(16).padStart(8, "0"), size: 0xf000, r: true, w: false, x: true }],
	names: [],
	globals: [],
	strings: [],
	xrefs: [],
});

const GZF_BYTES = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x47, 0x5a, 0x46, 0x00, 0xff]);

/**
 * Session simulée + faux `UvVersionDiff.java`. `script.json` (`{op: {ok, body}}`) remplace la réponse d'une op ;
 * `read-result.json` / `apply-result.json` : réponses de `diff.read` / `diff.apply` ; `diff.apply` écrit `applied.marker`
 * dans le dossier du `.gpr` (l'undo par copie doit le faire disparaître).
 */
const SESSION_SCRIPT = (fake: string) => `
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const [stateDir, ...args] = process.argv.slice(2);
const readJson = (name, fallback) => (existsSync(join(stateDir, name)) ? JSON.parse(readFileSync(join(stateDir, name), "utf8")) : fallback);
if (args.includes("UvVersionDiff.java")) {
	const cfg = readJson("diff-script.json", {});
	const resultFile = args[args.length - 1];
	appendFileSync(join(stateDir, "diff-runs.log"), JSON.stringify({ args, source: existsSync(args[3]), destination: existsSync(args[4]), pid: process.pid }) + "\\n");
	writeFileSync(join(stateDir, "diff.pid"), String(process.pid));
	for (const line of cfg.lines ?? []) process.stdout.write(line + "\\n");
	if (cfg.hold) while (!existsSync(join(stateDir, "release"))) await new Promise((resolve) => setTimeout(resolve, 20));
	if (cfg.result !== undefined) writeFileSync(resultFile, JSON.stringify(cfg.result));
	process.exit(cfg.exit ?? 0);
} else if (!args.includes("UvServer.java")) {
	await import(${JSON.stringify(fake)});
} else {
	process.stdout.write('UVRPC {"id":null,"ok":true,"body":{"ready":true}}\\n');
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
			if (request.op === "ping") reply(true, { pong: true });
			else if (request.op === "quit") { reply(true, { bye: true }); process.exit(0); }
			else if (override) reply(override.ok, override.body);
			else if (request.op === "save") reply(true, { saved: true });
			else if (request.op === "interop.exportGzf") { writeFileSync(request.path, Buffer.from(${JSON.stringify(GZF_BYTES.toString("hex"))}, "hex")); reply(true, { path: request.path, bytes: ${GZF_BYTES.length} }); }
			else if (request.op === "diff.read") reply(true, readJson("read-result.json", { items: [] }));
			else if (request.op === "diff.apply") {
				writeFileSync(join(args[0], "applied.marker"), JSON.stringify(request));
				reply(true, readJson("apply-result.json", { applied: { names: 1, signatures: 0, comments: 0, types: 0 }, skipped: [] }));
			}
			else reply(true, {});
		}
	});
	process.stdin.on("end", () => process.exit(0));
}
`;

const QUIET_SCRIPT = "//@category Ultraviolet\n//@description Does nothing.\nclass Quiet {}\n";

/** Projets : p1 ghidra (source), p4 ghidra (destination), p2 rizin, p3 pas prêt, p5 ghidra sans `.gpr`. */
async function env(options: { open?: string | null; diffRoot?: (dir: string) => void } = {}) {
	const dir = mkdtempSync(join(tmpdir(), "uv-diff-svc-"));
	cleanup.push(dir);
	const userDir = join(dir, "data", "scripts");
	mkdirSync(userDir, { recursive: true });
	writeFileSync(join(userDir, "Quiet.java"), QUIET_SCRIPT);
	process.env.UV_SCRIPTS_DIR = userDir;
	process.env.UV_GHIDRA_HOME = join(dir, "ghidra-home");
	const projectsDir = join(dir, "projects");
	const names: Record<string, string> = { p1: "ls", p4: "ls-new", p2: "ls", p3: "ls", p5: "ls" };
	for (const id of Object.keys(names)) {
		mkdirSync(join(projectsDir, id, "ghidra", "ghidra-gpr"), { recursive: true });
		writeFileSync(join(projectsDir, id, names[id]!), readFileSync("/bin/ls"));
	}
	rmSync(join(projectsDir, "p5", "ghidra"), { recursive: true, force: true });
	rmSync(join(projectsDir, "p2", "ghidra"), { recursive: true, force: true });
	rmSync(join(projectsDir, "p3", "ghidra"), { recursive: true, force: true });
	for (const id of ["p1", "p4"]) writeFileSync(join(projectsDir, id, "ghidra", "ghidra-gpr", "uv.gpr"), "");
	const sourceModel = model(SOURCE_BASE, ["00107000", "00106e80", "00107200"]);
	writeFileSync(join(projectsDir, "p1", "ghidra", "model.json"), JSON.stringify(sourceModel));
	writeFileSync(join(projectsDir, "p4", "ghidra", "model.json"), JSON.stringify(model(DESTINATION_BASE, ["00208000", "00207e80", "00208200"])));
	writeFileSync(join(dir, "model-fixture.json"), JSON.stringify(sourceModel));
	const base = { size: 151336, sha256: "0".repeat(64), createdAt: new Date().toISOString(), timeoutMs: 1800000 };
	writeFileSync(
		join(dir, "state.json"),
		JSON.stringify({
			version: 1,
			projects: [
				{ id: "p1", name: "ls", status: "ready", engine: "ghidra", analysis: "default", ...base },
				{ id: "p4", name: "ls-new", status: "ready", engine: "ghidra", analysis: "default", ...base },
				{ id: "p2", name: "ls", status: "ready", engine: "rizin", ...base },
				{ id: "p3", name: "ls", status: "analyzing", engine: "ghidra", analysis: "default", ...base },
				{ id: "p5", name: "ls", status: "ready", engine: "ghidra", analysis: "default", ...base },
			],
		}),
	);
	const sessionFile = join(dir, "diff-session.ts");
	writeFileSync(sessionFile, SESSION_SCRIPT(join(import.meta.dir, "fake-ghidra-session.ts")));
	const script = join(dir, "fake-analyze.sh");
	writeFileSync(script, `#!/bin/sh\nexec bun ${JSON.stringify(sessionFile)} ${JSON.stringify(dir)} "$@"\n`);
	chmodSync(script, 0o755);
	process.env.UV_GHIDRA_ANALYZE = script;
	options.diffRoot?.(join(dir, "diff"));
	const service = new UltravioletService({ ...fakeRizinWiring(), projectsDir, cacheDir: join(dir, "cache"), stateFile: join(dir, "state.json"), diffDir: join(dir, "diff") });
	closers.push(() => service.shutdown());
	const active = options.open === undefined ? "p4" : options.open;
	if (active) expect((await service.open(active)).status).toBe(200);
	const app = createApp(service, join(dir, "web"));
	const send = async (method: string, path: string, body?: unknown) => {
		const response = await app.fetch(
			new Request(`http://127.0.0.1:7777${path}`, {
				method,
				...(body === undefined ? {} : { body: typeof body === "string" ? body : JSON.stringify(body), headers: { "content-type": "application/json" } }),
			}),
		);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const write = (file: string, value: unknown) => writeFileSync(join(dir, file), JSON.stringify(value));
	const lines = (file: string): string[] => (existsSync(join(dir, file)) ? readFileSync(join(dir, file), "utf8").split("\n").filter((line) => line.length > 0) : []);
	const mapBase = buildAddressMap(readFileSync("/bin/ls")).base;
	const h = {
		service,
		dir,
		projectsDir,
		send,
		get: (path: string) => send("GET", path),
		start: (body: unknown = { source: "p1", destination: "p4" }) => send("POST", "/api/uv/diff", body),
		apply: (body: unknown) => send("POST", "/api/uv/diff/apply", body),
		script: (entries: Record<string, unknown>) => write("script.json", entries),
		diffScript: (value: unknown) => write("diff-script.json", value),
		readResult: (value: unknown) => write("read-result.json", value),
		applyResult: (value: unknown) => write("apply-result.json", value),
		release: () => writeFileSync(join(dir, "release"), ""),
		calls: (op: string): Json[] =>
			lines("calls.log")
				.filter((line) => line.startsWith(`${op} `))
				.map((line) => {
					const { op: _op, ...rest } = JSON.parse(line.slice(line.indexOf(" ") + 1));
					return rest;
				}),
		diffRuns: (): Json[] => lines("diff-runs.log").map((line) => JSON.parse(line)),
		diffDirEntries: (): string[] => (existsSync(join(dir, "diff")) ? readdirSync(join(dir, "diff")) : []),
		journal: async () => (await send("GET", "/api/uv/edits")).body,
		marker: (id: string) => existsSync(join(projectsDir, id, "ghidra", "ghidra-gpr", "applied.marker")),
		/** Adresse Ghidra → adresse du service de la source / de la destination. */
		src: (ghidra: string) => ghidraToService(ghidra, SOURCE_BASE, mapBase),
		dst: (ghidra: string) => ghidraToService(ghidra, DESTINATION_BASE, mapBase),
		finished: async (diffId: string): Promise<Json> => {
			let last: Json = {};
			await waitFor(async () => {
				last = (await send("GET", `/api/uv/diff/${diffId}`)).body;
				return last.status !== "running";
			}, 15_000);
			return last;
		},
	};
	return h;
}

const errorOf = (result: { status: number; body: Json }): [number, unknown] => [result.status, result.body.error?.code];

const RESULT = {
	matches: [
		{ sourceFunction: "second", sourceAddress: "0x107000", destinationFunction: "second", destinationAddress: "0x208000", score: 0.83, status: "changed" },
		{ sourceFunction: "FUN_00106e80", sourceAddress: "0x106e80", destinationFunction: "FUN_00207e80", destinationAddress: "0x207e80", score: 1.0, status: "identical" },
	],
	unmatched: [
		{ side: "destination", function: "newfn", address: "0x208100" },
		{ side: "source", function: "oldfn", address: "0x107100" },
	],
	correlators: [
		{ name: "Exact Function Bytes", status: "ran", matches: 1 },
		{ name: "BSim", status: "skipped", reason: "No BSim database is available." },
	],
};

const STEP_LINES = [
	"UV-DIFF-STEP 1/5 Exact Function Bytes",
	"some Ghidra noise that is not a step",
	"UV-DIFF-STEP 2/5 Exact Function Instructions",
];

describe("ghidra-diff.ts : fonctions pures", () => {
	test("parseDiffBody : source et destination, différents", () => {
		expect(parseDiffBody({ source: "a", destination: "b" })).toEqual({ ok: true, source: "a", destination: "b" });
		expect(parseDiffBody(null)).toMatchObject({ ok: false, code: "invalid-request", status: 400 });
		expect(parseDiffBody([])).toMatchObject({ ok: false, code: "invalid-request" });
		expect(parseDiffBody({ destination: "b" })).toMatchObject({ ok: false, code: "invalid-request" });
		expect(parseDiffBody({ source: "a", destination: 3 })).toMatchObject({ ok: false, code: "invalid-request" });
		expect(parseDiffBody({ source: "a", destination: "a" })).toMatchObject({ ok: false, code: "same-project", status: 400, message: "Pick two different projects." });
	});

	test("parseApplyBody : matches (1 à 5000), what (non vide, sans doublon), adresses normalisées", () => {
		const match = { sourceAddress: "0x40113A", destinationAddress: "401200" };
		expect(parseApplyBody({ source: "a", destination: "b", matches: [match], what: ["names", "types"] })).toEqual({
			ok: true,
			source: "a",
			destination: "b",
			matches: [{ sourceAddress: "0x40113a", destinationAddress: "0x401200" }],
			what: ["names", "types"],
		});
		const bad = (patch: Json) => parseApplyBody({ source: "a", destination: "b", matches: [match], what: ["names"], ...patch });
		expect(bad({ matches: [] })).toMatchObject({ ok: false, code: "invalid-request" });
		expect(bad({ matches: "x" })).toMatchObject({ ok: false, code: "invalid-request" });
		expect(bad({ matches: Array.from({ length: 5001 }, () => match) })).toMatchObject({ ok: false, code: "invalid-request" });
		expect(bad({ matches: Array.from({ length: 5000 }, () => match) })).toMatchObject({ ok: true });
		expect(bad({ matches: [{ sourceAddress: "zz", destinationAddress: "0x1" }] })).toMatchObject({ ok: false, code: "invalid-request" });
		expect(bad({ matches: [{ sourceAddress: "0x1" }] })).toMatchObject({ ok: false, code: "invalid-request" });
		expect(bad({ what: [] })).toMatchObject({ ok: false, code: "invalid-what", status: 400 });
		expect(bad({ what: ["names", "names"] })).toMatchObject({ ok: false, code: "invalid-what" });
		expect(bad({ what: ["colors"] })).toMatchObject({ ok: false, code: "invalid-what" });
		expect(bad({ what: undefined })).toMatchObject({ ok: false, code: "invalid-request" });
		expect(bad({ destination: "a" })).toMatchObject({ ok: false, code: "invalid-request" });
	});

	test("applyLabel : ordre canonique, virgules et « and » avant le dernier", () => {
		expect(applyLabel(["names"], "ls")).toBe("Applied names from ls");
		expect(applyLabel(["comments", "names"], "ls")).toBe("Applied names and comments from ls");
		expect(applyLabel(["types", "comments", "names"], "v1")).toBe("Applied names, comments and types from v1");
		expect(applyLabel(["types", "signatures", "comments", "names"], "v1")).toBe("Applied names, signatures, comments and types from v1");
	});

	test("parseStepLine / readableStep : libellé sans nom interne", () => {
		expect(parseStepLine("UV-DIFF-STEP 2/5 Exact Function Instructions")).toEqual({ index: 2, steps: 5, label: "Exact Function Instructions" });
		expect(parseStepLine("UV-DIFF-STEP 1/4 Exact Function Bytes Match")).toEqual({ index: 1, steps: 4, label: "Exact Function Bytes" });
		expect(parseStepLine("UV-DIFF-STEP 5/5 BSim Function Matching")).toMatchObject({ label: "BSim" });
		expect(parseStepLine("UV-DIFF-STEP 0/5 x")).toBeNull();
		expect(parseStepLine("UV-DIFF-STEP 6/5 x")).toBeNull();
		expect(parseStepLine("INFO  UV-DIFF-STEP 1/5 x")).toBeNull();
		expect(parseStepLine("hello")).toBeNull();
		expect(readableStep("Symbol Name Match")).toBe("Symbol Name");
	});

	test("convertDiffResult : une carte par côté, tri par adresse source, unmatched source puis destination, compteurs", () => {
		const out = convertDiffResult(
			RESULT,
			{ source: (a) => ghidraToService(a, 0x100000, 0x400000), destination: (a) => ghidraToService(a, 0x200000, 0x500000) },
			{ source: "ls", destination: "ls-new" },
		);
		expect(out).toMatchObject({ ok: true });
		if (!out || !out.ok) throw new Error("unreachable");
		expect(out.result.matches.map((m) => [m.sourceAddress, m.destinationAddress])).toEqual([
			["0x406e80", "0x507e80"],
			["0x407000", "0x508000"],
		]);
		expect(out.result.unmatched).toEqual([
			{ side: "source", function: "oldfn", address: "0x407100" },
			{ side: "destination", function: "newfn", address: "0x508100" },
		]);
		expect(out.result.counts).toEqual({ identical: 1, changed: 1, unmatched: 2 });
		expect(out.result.correlators[1]).toEqual({ name: "BSim", status: "skipped", reason: "No BSim database is available." });
		const incompatible = convertDiffResult({ error: { code: "incompatible-programs" } }, { source: (a) => a, destination: (a) => a }, { source: "ls", destination: "ls-new" });
		expect(incompatible).toEqual({ ok: false, code: "incompatible-programs", message: "Comparison failed: incompatible architectures between ls and ls-new." });
		expect(convertDiffResult({ nope: 1 }, { source: (a) => a, destination: (a) => a }, { source: "a", destination: "b" })).toBeNull();
		expect(convertDiffResult("x", { source: (a) => a, destination: (a) => a }, { source: "a", destination: "b" })).toBeNull();
	});
});

describe("POST /api/uv/diff : lignes d'erreur", () => {
	test("400 invalid-request, 400 same-project, 404 project-not-found, 409 project-not-ready, 405", async () => {
		const h = await env();
		expect(errorOf(await h.start("{not json"))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.start([]))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.start({ source: "p1" }))).toEqual([400, "invalid-request"]);
		const same = await h.start({ source: "p1", destination: "p1" });
		expect(errorOf(same)).toEqual([400, "same-project"]);
		expect(same.body.error.message).toBe("Pick two different projects.");
		expect(errorOf(await h.start({ source: "nope", destination: "p4" }))).toEqual([404, "project-not-found"]);
		expect(errorOf(await h.start({ source: "p1", destination: "nope" }))).toEqual([404, "project-not-found"]);
		expect(errorOf(await h.start({ source: "p3", destination: "p4" }))).toEqual([409, "project-not-ready"]);
		expect(errorOf(await h.start({ source: "p1", destination: "p3" }))).toEqual([409, "project-not-ready"]);
		expect((await h.get("/api/uv/diff")).status).toBe(405);
		expect(h.diffRuns()).toEqual([]);
	});

	test("Rizin → 422 unsupported-for-engine (source ou destination), message du contrat ; rien n'est lancé", async () => {
		const h = await env();
		for (const body of [
			{ source: "p2", destination: "p4" },
			{ source: "p1", destination: "p2" },
		]) {
			const result = await h.start(body);
			expect(errorOf(result)).toEqual([422, "unsupported-for-engine"]);
			expect(result.body.error.message).toBe("Version diff needs the Ghidra engine.");
		}
		expect(errorOf(await h.apply({ source: "p2", destination: "p4", matches: [{ sourceAddress: "0x1", destinationAddress: "0x1" }], what: ["names"] }))).toEqual([422, "unsupported-for-engine"]);
		expect(errorOf(await h.get("/api/uv/diff/function?project=p2&address=0x1000"))).toEqual([422, "unsupported-for-engine"]);
		expect(h.diffRuns()).toEqual([]);
		expect(h.diffDirEntries()).toEqual([]);
	});

	test("503 session-unavailable : pas de session pour un des deux projets (pas de .gpr) ; rien n'est créé", async () => {
		const h = await env();
		expect(errorOf(await h.start({ source: "p5", destination: "p4" }))).toEqual([503, "session-unavailable"]);
		expect(errorOf(await h.start({ source: "p1", destination: "p5" }))).toEqual([503, "session-unavailable"]);
		expect(h.diffRuns()).toEqual([]);
		expect(h.diffDirEntries()).toEqual([]);
	});

	test("gardes 409 : script-running / analysis-running sur l'un ou l'autre projet, diff-running pendant une comparaison", async () => {
		const scripts = await env({ open: "p1" });
		expect((await scripts.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java" })).status).toBe(202);
		expect(errorOf(await scripts.start({ source: "p1", destination: "p4" }))).toEqual([409, "script-running"]);
		expect(errorOf(await scripts.start({ source: "p4", destination: "p1" }))).toEqual([409, "script-running"]);
		expect(scripts.diffRuns()).toEqual([]);

		const busy = await env({ open: "p1" });
		writeFileSync(join(busy.dir, "status-queue.json"), JSON.stringify([{ state: "running", message: "busy" }]));
		expect((await busy.send("POST", "/api/uv/analysis/run")).status).toBe(202);
		expect(errorOf(await busy.start({ source: "p1", destination: "p4" }))).toEqual([409, "analysis-running"]);
		expect(errorOf(await busy.start({ source: "p4", destination: "p1" }))).toEqual([409, "analysis-running"]);
		expect(errorOf(await busy.apply({ source: "p4", destination: "p1", matches: [{ sourceAddress: "0x1", destinationAddress: "0x1" }], what: ["names"] }))).toEqual([409, "analysis-running"]);
		expect(busy.diffRuns()).toEqual([]);
		expect(busy.calls("diff.read")).toEqual([]);

		const h = await env();
		h.diffScript({ lines: STEP_LINES, hold: true, result: RESULT });
		const started = await h.start();
		expect(started.status).toBe(202);
		await waitFor(() => h.diffRuns().length === 1);
		const second = await h.start({ source: "p4", destination: "p1" });
		expect(errorOf(second)).toEqual([409, "diff-running"]);
		expect(second.body.error.message).toBe("A comparison is already running.");
		expect(errorOf(await h.apply({ source: "p1", destination: "p4", matches: [{ sourceAddress: "0x1", destinationAddress: "0x1" }], what: ["names"] }))).toEqual([409, "diff-running"]);
		h.release();
		expect((await h.finished(started.body.diffId)).status).toBe("done");
		// la garde est levée à la fin
		h.diffScript({ result: RESULT });
		expect((await h.start()).status).toBe(202);
	});
});

describe("comparaison", () => {
	test("202 {diffId, status, startedAt} puis progression (Preparing…, UV-DIFF-STEP), résultat converti, dossier supprimé", async () => {
		const h = await env();
		h.diffScript({ lines: STEP_LINES, hold: true, result: RESULT });
		const started = await h.start();
		expect(started.status).toBe(202);
		expect(started.body).toMatchObject({ status: "running" });
		expect(started.body.diffId).toMatch(/^[0-9a-f]{12}$/);
		expect(Number.isNaN(Date.parse(started.body.startedAt))).toBe(false);
		const diffId = started.body.diffId as string;

		// pas du script : 2 exports + i ; total = 2 + n + « Collecting results »
		await waitFor(async () => (await h.get(`/api/uv/diff/${diffId}`)).body.step === "Exact Function Instructions");
		const during = (await h.get(`/api/uv/diff/${diffId}`)).body;
		expect(during).toMatchObject({ diffId, source: "p1", destination: "p4", status: "running", step: "Exact Function Instructions", stepIndex: 4, steps: 8 });
		expect(during.finishedAt).toBeUndefined();
		expect(during.result).toBeUndefined();
		expect(h.diffDirEntries()).toEqual([diffId]);
		// les deux .gzf existaient au lancement, arguments du contrat §1
		const [run] = h.diffRuns();
		expect(run).toMatchObject({ source: true, destination: true });
		const dir = join(h.dir, "diff", diffId);
		expect(run!.args).toEqual([
			join(dir, "proj"),
			"diff",
			"-import",
			join(dir, "source.gzf"),
			join(dir, "destination.gzf"),
			"-noanalysis",
			"-scriptPath",
			expect.any(String),
			"-postScript",
			"UvVersionDiff.java",
			join(dir, "result.json"),
		]);
		// exports : save puis interop.exportGzf, sur chaque projet
		expect(h.calls("interop.exportGzf").map((call) => call.path)).toEqual([join(dir, "source.gzf"), join(dir, "destination.gzf")]);
		expect(h.calls("save").length).toBeGreaterThanOrEqual(2);

		h.release();
		const done = await h.finished(diffId);
		expect(done).toMatchObject({ status: "done", step: "Collecting results", stepIndex: 8, steps: 8 });
		expect(Number.isNaN(Date.parse(done.finishedAt))).toBe(false);
		expect(done.error).toBeUndefined();
		expect(done.result.counts).toEqual({ identical: 1, changed: 1, unmatched: 2 });
		expect(done.result.correlators).toEqual(RESULT.correlators);
		await waitFor(() => h.diffDirEntries().length === 0);
		// toujours lisible après la suppression du dossier (résultat en mémoire)
		expect((await h.get(`/api/uv/diff/${diffId}`)).body.status).toBe("done");
	});

	test("conversion des adresses : chaque côté avec la carte de SON projet, tri par adresse source, unmatched source puis destination", async () => {
		const h = await env();
		h.diffScript({ result: RESULT });
		const done = await h.finished((await h.start()).body.diffId);
		expect(done.status).toBe("done");
		expect(done.result.matches).toEqual([
			{ sourceFunction: "FUN_00106e80", sourceAddress: h.src("0x106e80"), destinationFunction: "FUN_00207e80", destinationAddress: h.dst("0x207e80"), score: 1, status: "identical" },
			{ sourceFunction: "second", sourceAddress: h.src("0x107000"), destinationFunction: "second", destinationAddress: h.dst("0x208000"), score: 0.83, status: "changed" },
		]);
		expect(done.result.unmatched).toEqual([
			{ side: "source", function: "oldfn", address: h.src("0x107100") },
			{ side: "destination", function: "newfn", address: h.dst("0x208100") },
		]);
		// les deux bases diffèrent : une seule carte pour les deux côtés donnerait 0x…108000 côté destination
		expect(h.src("0x107000")).not.toBe(h.dst("0x208000"));
		expect(done.result.matches[1].destinationAddress).toBe(h.dst("0x208000"));
		expect(done.result.matches[1].destinationAddress).not.toBe(h.src("0x208000"));
		for (const match of done.result.matches) expect(match.sourceAddress).toMatch(/^0x[0-9a-f]+$/);
	});

	test("échecs : export-failed, diff-failed (code ≠ 0, pas de result.json), incompatible-programs ; dossier supprimé", async () => {
		const h = await env();
		h.script({ "interop.exportGzf": { ok: false, body: { code: "export-failed", message: "disk full" } } });
		const exportFailed = await h.finished((await h.start()).body.diffId);
		expect(exportFailed).toMatchObject({ status: "failed", error: { code: "export-failed" } });
		expect(exportFailed.error.message).toContain("could not be exported");
		expect(exportFailed.result).toBeUndefined();
		expect(Number.isNaN(Date.parse(exportFailed.finishedAt))).toBe(false);
		expect(h.diffRuns()).toEqual([]);
		h.script({});

		h.diffScript({ exit: 3, result: RESULT });
		expect((await h.finished((await h.start()).body.diffId)).error.code).toBe("diff-failed");
		h.diffScript({ exit: 0 });
		const noResult = await h.finished((await h.start()).body.diffId);
		expect(noResult).toMatchObject({ status: "failed", error: { code: "diff-failed" } });
		h.diffScript({ result: "garbage" });
		expect((await h.finished((await h.start()).body.diffId)).error.code).toBe("diff-failed");

		h.diffScript({ result: { error: { code: "incompatible-programs" } } });
		const incompatible = await h.finished((await h.start()).body.diffId);
		expect(incompatible).toMatchObject({
			status: "failed",
			error: { code: "incompatible-programs", message: "Comparison failed: incompatible architectures between ls and ls-new." },
		});
		await waitFor(() => h.diffDirEntries().length === 0);
	});

	test("404 diff-not-found ; méthodes", async () => {
		const h = await env();
		expect(errorOf(await h.get("/api/uv/diff/nope"))).toEqual([404, "diff-not-found"]);
		expect(errorOf(await h.send("POST", "/api/uv/diff/nope/cancel"))).toEqual([404, "diff-not-found"]);
		expect((await h.get("/api/uv/diff/nope/cancel")).status).toBe(405);
		expect((await h.send("POST", "/api/uv/diff/nope")).status).toBe(405);
	});
});

describe("annulation", () => {
	test("cancel : {cancelled: true}, le processus est tué, statut cancelled, dossier supprimé ; deuxième appel {cancelled: false}", async () => {
		const h = await env();
		h.diffScript({ lines: STEP_LINES, hold: true, result: RESULT });
		const started = await h.start();
		const diffId = started.body.diffId as string;
		await waitFor(() => existsSync(join(h.dir, "diff.pid")));
		const pid = Number(readFileSync(join(h.dir, "diff.pid"), "utf8"));
		expect(() => process.kill(pid, 0)).not.toThrow();

		const cancelled = await h.send("POST", `/api/uv/diff/${diffId}/cancel`);
		expect(cancelled).toEqual({ status: 200, body: { cancelled: true } });
		await waitFor(() => {
			try {
				process.kill(pid, 0);
				return false;
			} catch {
				return true;
			}
		});
		const state = (await h.get(`/api/uv/diff/${diffId}`)).body;
		expect(state.status).toBe("cancelled");
		expect(state.result).toBeUndefined();
		expect(Number.isNaN(Date.parse(state.finishedAt))).toBe(false);
		await waitFor(() => h.diffDirEntries().length === 0);
		expect((await h.send("POST", `/api/uv/diff/${diffId}/cancel`)).body).toEqual({ cancelled: false });

		// une nouvelle comparaison est de nouveau acceptée
		h.diffScript({ result: RESULT });
		const next = await h.start();
		expect(next.status).toBe(202);
		expect((await h.finished(next.body.diffId)).status).toBe("done");
	});

	test("cancel d'une comparaison terminée : {cancelled: false}, le statut reste", async () => {
		const h = await env();
		h.diffScript({ result: RESULT });
		const diffId = (await h.start()).body.diffId as string;
		await h.finished(diffId);
		expect((await h.send("POST", `/api/uv/diff/${diffId}/cancel`)).body).toEqual({ cancelled: false });
		expect((await h.get(`/api/uv/diff/${diffId}`)).body.status).toBe("done");
	});
});

describe("ménage", () => {
	test("au démarrage du service : les dossiers <volume>/diff/<id> laissés par un arrêt brutal sont supprimés", async () => {
		const h = await env({
			diffRoot: (root) => {
				mkdirSync(join(root, "deadbeef0000", "proj"), { recursive: true });
				writeFileSync(join(root, "deadbeef0000", "source.gzf"), "x");
				mkdirSync(join(root, "cafe00000000"), { recursive: true });
			},
		});
		expect(h.diffDirEntries()).toEqual([]);
	});

	test("arrêt du service pendant une comparaison : processus tué, dossier supprimé", async () => {
		const h = await env();
		h.diffScript({ lines: STEP_LINES, hold: true, result: RESULT });
		await h.start();
		await waitFor(() => existsSync(join(h.dir, "diff.pid")));
		const pid = Number(readFileSync(join(h.dir, "diff.pid"), "utf8"));
		await h.service.shutdown();
		await waitFor(() => {
			try {
				process.kill(pid, 0);
				return false;
			} catch {
				return true;
			}
		});
		expect(h.diffDirEntries()).toEqual([]);
	});

	test(`les ${MAX_DIFF_RUNS} derniers runs sont gardés en mémoire`, async () => {
		const h = await env();
		h.diffScript({ result: RESULT });
		const ids: string[] = [];
		for (let index = 0; index < MAX_DIFF_RUNS + 1; index += 1) {
			const id = (await h.start()).body.diffId as string;
			await h.finished(id);
			await waitFor(() => h.diffDirEntries().length === 0);
			ids.push(id);
		}
		expect(errorOf(await h.get(`/api/uv/diff/${ids[0]}`))).toEqual([404, "diff-not-found"]);
		expect((await h.get(`/api/uv/diff/${ids[1]}`)).status).toBe(200);
		expect((await h.get(`/api/uv/diff/${ids.at(-1)}`)).status).toBe(200);
	}, 60_000);
});

describe("GET /api/uv/diff/function", () => {
	test("200 {project, name, address, c} : C brut du modèle du projet demandé, adresse du service", async () => {
		const h = await env();
		const source = await h.get(`/api/uv/diff/function?project=p1&address=${h.src("0x107000")}`);
		expect(source).toEqual({ status: 200, body: { project: "p1", name: "second", address: h.src("0x107000"), c: "int f0(void)\n{\n  return 0;\n}" } });
		const destination = await h.get(`/api/uv/diff/function?project=p4&address=${h.dst("0x207e80")}`);
		expect(destination.status).toBe(200);
		expect(destination.body).toMatchObject({ project: "p4", name: "FUN_00207e80", address: h.dst("0x207e80"), c: "int f1(void)\n{\n  return 1;\n}" });
		expect(typeof destination.body.c).toBe("string");
		expect(h.calls("decompile")).toEqual([]);
	});

	test("décompilation à la demande par la session (op decompile) : le C du snapshot est rendu en texte", async () => {
		const h = await env();
		h.script({
			decompile: {
				ok: true,
				body: { name: "third", c: "void third(void)\n{\n}", params: [], locals: [], highvars: [], tokens: [], warnings: [], returnType: "void", comment: "", signature: "void third(void)", decompiled: true },
			},
		});
		const result = await h.get(`/api/uv/diff/function?project=p1&address=${h.src("0x107200")}`);
		expect(result.status).toBe(200);
		expect(result.body).toMatchObject({ project: "p1", name: "third", c: "void third(void)\n{\n}" });
		expect(h.calls("decompile")).toEqual([{ address: "00107200" }]);
	});

	test("400 invalid-request, 404 project-not-found, 404 function-not-found, 409 project-not-ready, 422 Rizin", async () => {
		const h = await env();
		expect(errorOf(await h.get("/api/uv/diff/function?address=0x1000"))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.get("/api/uv/diff/function?project=p1"))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.get("/api/uv/diff/function?project=p1&address=zz"))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.get(`/api/uv/diff/function?project=nope&address=${h.src("0x107000")}`))).toEqual([404, "project-not-found"]);
		expect(errorOf(await h.get("/api/uv/diff/function?project=p1&address=0x9999"))).toEqual([404, "function-not-found"]);
		expect(errorOf(await h.get(`/api/uv/diff/function?project=p3&address=${h.src("0x107000")}`))).toEqual([409, "project-not-ready"]);
		const rizin = await h.get("/api/uv/diff/function?project=p2&address=0x1000");
		expect(errorOf(rizin)).toEqual([422, "unsupported-for-engine"]);
		expect(rizin.body.error.message).toBe("Version diff needs the Ghidra engine.");
		expect((await h.send("POST", "/api/uv/diff/function")).status).toBe(405);
	});
});

describe("POST /api/uv/diff/apply", () => {
	const SOURCE_FN = "0x107000";
	const SOURCE_FN_2 = "0x106e80";
	const DEST_FN = "0x208000";
	const DEST_FN_2 = "0x207e80";
	const requestOf = (h: Awaited<ReturnType<typeof env>>, what: string[], pairs: Array<[string, string]> = [[SOURCE_FN, DEST_FN]]) => ({
		source: "p1",
		destination: "p4",
		matches: pairs.map(([s, d]) => ({ sourceAddress: h.src(s), destinationAddress: h.dst(d) })),
		what,
	});
	const READ = {
		items: [
			{ address: SOURCE_FN, found: true, name: "second", signature: "int second(int x)", convention: "__cdecl", comments: [{ kind: "plate", offset: 0, text: "hello" }], types: [{ name: "pt", category: "/", c: "struct pt { int x; };" }] },
			{ address: SOURCE_FN_2, found: false },
		],
	};

	test("400 invalid-request / invalid-what, 404, 409 project-not-ready, 422 : lignes d'erreur du contrat", async () => {
		const h = await env();
		const body = requestOf(h, ["names"]);
		expect(errorOf(await h.apply("{nope"))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.apply({ ...body, matches: [] }))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.apply({ ...body, source: "p4" }))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.apply({ ...body, what: [] }))).toEqual([400, "invalid-what"]);
		expect(errorOf(await h.apply({ ...body, what: ["names", "names"] }))).toEqual([400, "invalid-what"]);
		expect(errorOf(await h.apply({ ...body, what: ["nope"] }))).toEqual([400, "invalid-what"]);
		expect(errorOf(await h.apply({ ...body, source: "nope" }))).toEqual([404, "project-not-found"]);
		expect(errorOf(await h.apply({ ...body, destination: "nope" }))).toEqual([404, "project-not-found"]);
		expect(errorOf(await h.apply({ ...body, destination: "p3" }))).toEqual([409, "project-not-ready"]);
		expect((await h.get("/api/uv/diff/apply")).status).toBe(405);
		expect(h.calls("diff.read")).toEqual([]);
		expect(h.calls("diff.apply")).toEqual([]);
	});

	test("503 session-unavailable : pas de session ; l'écriture n'a pas lieu", async () => {
		const h = await env();
		const body = { ...requestOf(h, ["names"]), destination: "p5" };
		// p5 : modèle absent → pas de carte d'adresses
		expect(errorOf(await h.apply(body))).toEqual([503, "session-unavailable"]);
		expect(h.calls("diff.apply")).toEqual([]);
	});

	test("200 : diff.read sur la source (adresses Ghidra source), diff.apply sur la destination (adresses Ghidra destination), counts, libellé de journal, époque +1", async () => {
		const h = await env();
		h.readResult(READ);
		h.applyResult({ applied: { names: 1, signatures: 0, comments: 1, types: 0 }, skipped: [] });
		const epoch = (await h.journal()).epoch as number;
		const result = await h.apply(requestOf(h, ["comments", "names"], [[SOURCE_FN, DEST_FN], [SOURCE_FN_2, DEST_FN_2]]));
		expect(result.status).toBe(200);
		expect(result.body.applied).toBe(1);
		expect(result.body.counts).toEqual({ names: 1, signatures: 0, comments: 1, types: 0 });
		expect(result.body.skipped).toEqual([{ address: h.dst(DEST_FN_2), reason: "Source function not found." }]);
		expect(result.body.runId).toMatch(/^[0-9a-f]{12}$/);

		expect(h.calls("diff.read")).toEqual([{ addresses: [SOURCE_FN, SOURCE_FN_2], what: ["comments", "names"] }]);
		const applied = h.calls("diff.apply");
		expect(applied).toHaveLength(1);
		expect(applied[0]).toEqual({ runId: result.body.runId, items: [{ address: DEST_FN, name: "second", comments: [{ kind: "plate", offset: 0, text: "hello" }] }] });
		expect(h.marker("p4")).toBe(true);

		const journal = await h.journal();
		expect(journal.epoch).toBe(epoch + 1);
		expect(journal.undo).toHaveLength(1);
		expect(journal.undo[0]).toMatchObject({
			action: "script-run",
			target: `/script/${result.body.runId}`,
			label: "Applied names and comments from ls",
			before: `script:${result.body.runId}`,
			after: `script:${result.body.runId}`,
		});
	});

	test("what filtre ce qui est envoyé : signatures et types portent leur convention / définitions, rien d'autre", async () => {
		const h = await env();
		h.readResult(READ);
		h.applyResult({ applied: { names: 0, signatures: 1, comments: 0, types: 1 }, skipped: [] });
		const result = await h.apply(requestOf(h, ["signatures", "types"]));
		expect(result.status).toBe(200);
		expect(result.body.counts).toEqual({ names: 0, signatures: 1, comments: 0, types: 1 });
		expect(h.calls("diff.apply")[0]!.items).toEqual([
			{ address: DEST_FN, signature: "int second(int x)", convention: "__cdecl", types: [{ name: "pt", category: "/", c: "struct pt { int x; };" }] },
		]);
		expect((await h.journal()).undo[0].label).toBe("Applied signatures and types from ls");
	});

	test("skipped de diff.apply : adresse destination convertie vers l'adresse du service", async () => {
		const h = await env();
		h.readResult(READ);
		h.applyResult({ applied: { names: 1, signatures: 0, comments: 0, types: 0 }, skipped: [{ address: "0x208040", reason: "Name already used." }] });
		const result = await h.apply(requestOf(h, ["names"]));
		expect(result.status).toBe(200);
		expect(result.body.skipped).toEqual([{ address: h.dst("0x208040"), reason: "Name already used." }]);
		expect(result.body.applied).toBe(1);
	});

	test("rien d'écrit : pas d'entrée de journal, époque inchangée, copie jetée, verrou levé", async () => {
		const h = await env();
		h.readResult(READ);
		h.applyResult({ applied: { names: 0, signatures: 0, comments: 0, types: 0 }, skipped: [{ address: DEST_FN, reason: "Name already used." }] });
		const epoch = (await h.journal()).epoch as number;
		const result = await h.apply(requestOf(h, ["names"]));
		expect(result.status).toBe(200);
		expect(result.body.applied).toBe(0);
		expect(result.body.counts).toEqual({ names: 0, signatures: 0, comments: 0, types: 0 });
		const journal = await h.journal();
		expect(journal.undo).toEqual([]);
		expect(journal.epoch).toBe(epoch);
		expect(existsSync(join(h.projectsDir, "p4", "ghidra", "script-snapshots", result.body.runId))).toBe(false);
		// le verrou est levé : une écriture ordinaire passe de nouveau
		expect(errorOf(await h.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java" }))).not.toEqual([409, "script-running"]);
	});

	test("aucune fonction source trouvée : pas de snapshot, pas de diff.apply, applied 0", async () => {
		const h = await env();
		h.readResult({ items: [{ address: SOURCE_FN, found: false }] });
		const result = await h.apply(requestOf(h, ["names"]));
		expect(result.status).toBe(200);
		expect(result.body).toMatchObject({ applied: 0, counts: { names: 0, signatures: 0, comments: 0, types: 0 }, skipped: [{ address: h.dst(DEST_FN), reason: "Source function not found." }] });
		expect(h.calls("diff.apply")).toEqual([]);
		expect(existsSync(join(h.projectsDir, "p4", "ghidra", "script-snapshots"))).toBe(false);
		expect((await h.journal()).undo).toEqual([]);
	});

	test("erreurs de la session : apply-failed → 500 (copie jetée, pas de journal), analysis-running → 409", async () => {
		const h = await env();
		h.readResult(READ);
		h.script({ "diff.apply": { ok: false, body: { code: "apply-failed", message: "The transfer failed." } } });
		const failed = await h.apply(requestOf(h, ["names"]));
		expect(errorOf(failed)).toEqual([500, "apply-failed"]);
		expect(failed.body.error.message).toBe("The transfer failed.");
		expect((await h.journal()).undo).toEqual([]);
		expect(h.marker("p4")).toBe(false);
		h.script({ "diff.apply": { ok: false, body: { code: "analysis-running", message: "An analysis is running; try again when it has finished." } } });
		expect(errorOf(await h.apply(requestOf(h, ["names"])))).toEqual([409, "analysis-running"]);
		h.script({ "diff.read": { ok: false, body: { code: "apply-failed", message: "read failed" } } });
		expect(errorOf(await h.apply(requestOf(h, ["names"])))).toEqual([500, "apply-failed"]);
		expect((await h.journal()).undo).toEqual([]);
	});

	test("garde 409 script-running sur la destination (le journal et la session ne sont pas touchés)", async () => {
		const h = await env({ open: "p4" });
		expect((await h.send("POST", "/api/uv/scripts/run", { path: "scripts/Quiet.java" })).status).toBe(202);
		expect(errorOf(await h.apply(requestOf(h, ["names"])))).toEqual([409, "script-running"]);
		expect(h.calls("diff.apply")).toEqual([]);
	});

	test("undo / redo : POST /api/uv/edits/undo défait un apply (copie échangée), redo le rétablit", async () => {
		const h = await env();
		h.readResult(READ);
		const first = await h.apply(requestOf(h, ["names"]));
		expect(first.status).toBe(200);
		expect(h.marker("p4")).toBe(true);
		const afterApply = (await h.journal()).epoch as number;

		const undone = await h.send("POST", "/api/uv/edits/undo");
		expect(undone.status).toBe(200);
		expect(undone.body).toMatchObject({ action: "script-run", target: `/script/${first.body.runId}`, engine: "ghidra" });
		expect(h.marker("p4")).toBe(false);
		let journal = await h.journal();
		expect(journal.undo).toEqual([]);
		expect(journal.redo.map((entry: Json) => entry.label)).toEqual(["Applied names from ls"]);
		expect(journal.epoch).toBe(afterApply + 1);

		const redone = await h.send("POST", "/api/uv/edits/redo");
		expect(redone.status).toBe(200);
		expect(h.marker("p4")).toBe(true);
		journal = await h.journal();
		expect(journal.undo.map((entry: Json) => entry.label)).toEqual(["Applied names from ls"]);
		expect(journal.redo).toEqual([]);
		expect(journal.epoch).toBe(afterApply + 2);
	});
});
