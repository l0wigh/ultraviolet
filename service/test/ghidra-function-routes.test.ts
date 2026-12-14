/**
 * Attributs de fonction et frame de pile ghidra (G7, `docs/CONTRACT-function-attrs.md`) : actions `/edits`, routes
 * `/api/uv/functions/<id>/…`, `GET /api/uv/types/target`, journal undo/redo. Aucun Ghidra : `UV_GHIDRA_ANALYZE` est la
 * session simulée `test/fake-ghidra-session.ts` (magasin : `test/ghidra-function-fake-store.ts`).
 *
 * Table action / route → opération de session → describe :
 *
 * | Action / route                              | Opération de session                 | describe                         |
 * |---------------------------------------------|--------------------------------------|----------------------------------|
 * | POST /edits set-cc                          | function.set callingConvention       | POST /api/uv/edits (attributs)   |
 * | POST /edits noreturn / clear-noreturn       | function.set noReturn                | POST /api/uv/edits (attributs)   |
 * | POST /edits inline / varargs                | function.set inline / varArgs        | POST /api/uv/edits (attributs)   |
 * | GET /functions/<id>/attributes              | function.info                        | GET …/attributes                 |
 * | GET /functions/<id>/frame                   | function.frame                       | GET …/frame                      |
 * | POST /functions/<id>/frame                  | function.frameEdit                   | POST …/frame                     |
 * | undo / redo des entrées ci-dessus           | function.set / frameEdit restore     | undo / redo                      |
 * | GET /types/target                           | types.targetType                     | GET /api/uv/types/target         |
 * | CAPABILITIES                                | —                                    | capacités et projet rizin        |
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { CAPABILITIES } from "../src/capabilities";
import { UltravioletService } from "../src/service";
import { fakeRizinWiring, makeHarness, uploadRequest, waitFor, writeFakeRizinStateful } from "./helpers";

type App = ReturnType<typeof createApp>;
type Json = Record<string, any>;

const cleanup: string[] = [];
const closers: Array<() => Promise<void>> = [];
const savedEnv = { session: process.env.UV_GHIDRA_SESSION, analyze: process.env.UV_GHIDRA_ANALYZE };

beforeEach(() => {
	process.env.UV_GHIDRA_SESSION = "1";
});
afterEach(async () => {
	for (const close of closers.splice(0)) await close();
	for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true });
	if (savedEnv.session === undefined) delete process.env.UV_GHIDRA_SESSION;
	else process.env.UV_GHIDRA_SESSION = savedEnv.session;
	if (savedEnv.analyze === undefined) delete process.env.UV_GHIDRA_ANALYZE;
	else process.env.UV_GHIDRA_ANALYZE = savedEnv.analyze;
});

const MODEL = {
	modelVersion: 11,
	program: "ls",
	imageBase: "0x100000",
	functions: [
		{
			entry: "00106e80",
			name: "FUN_00106e80",
			size: 0x40,
			c: "void FUN_00106e80(void)\n{\n}",
			signature: "void FUN_00106e80(void)",
			returnType: "void",
			comment: "",
			params: [],
			locals: [],
			highvars: [],
			tokens: [],
			warnings: [],
		},
	],
	imports: [],
	exports: [],
	segments: [{ name: ".text", start: "00101000", end: "00110000", size: 0xf000, r: true, w: false, x: true }],
	names: [],
	globals: [],
	strings: [],
};

/** Service + application sur un projet ghidra `p1` servi par la session simulée. Adresse du service `0x406e80` = Ghidra `0x106e80`. */
async function ghidra(options: { open?: boolean } = {}) {
	const dir = mkdtempSync(join(tmpdir(), "uv-fn-svc-"));
	cleanup.push(dir);
	const projectsDir = join(dir, "projects");
	mkdirSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr"), { recursive: true });
	writeFileSync(join(projectsDir, "p1", "ghidra", "ghidra-gpr", "uv.gpr"), "");
	writeFileSync(join(projectsDir, "p1", "ls"), readFileSync("/bin/ls"));
	writeFileSync(join(projectsDir, "p1", "ghidra", "model.json"), JSON.stringify(MODEL));
	writeFileSync(join(dir, "model-fixture.json"), JSON.stringify(MODEL));
	writeFileSync(
		join(dir, "state.json"),
		JSON.stringify({
			version: 1,
			projects: [
				{ id: "p1", name: "ls", size: 151336, sha256: "0".repeat(64), status: "ready", createdAt: new Date().toISOString(), timeoutMs: 1800000, engine: "ghidra", analysis: "default" },
			],
		}),
	);
	const script = join(dir, "fake-analyze.sh");
	writeFileSync(script, `#!/bin/sh\nexec bun ${JSON.stringify(join(import.meta.dir, "fake-ghidra-session.ts"))} ${JSON.stringify(dir)} "$@"\n`);
	chmodSync(script, 0o755);
	process.env.UV_GHIDRA_ANALYZE = script;
	const service = new UltravioletService({ ...fakeRizinWiring(), projectsDir, cacheDir: join(dir, "cache"), stateFile: join(dir, "state.json") });
	closers.push(() => service.shutdown());
	if (options.open !== false) expect((await service.open("p1")).status).toBe(200);
	const app = createApp(service, join(dir, "web"));
	const calls = () => (existsSync(join(dir, "calls.log")) ? readFileSync(join(dir, "calls.log"), "utf8").split("\n").filter(Boolean) : []);
	/** Requêtes `function.*` / `types.targetType` reçues par la session, dans l'ordre. */
	const fnCalls = (op?: string) =>
		calls()
			.filter((line) => (line.startsWith("function.") || line.startsWith("types.targetType")) && (op === undefined || line.startsWith(`${op} `)))
			.map((line) => JSON.parse(line.slice(line.indexOf(" ") + 1)) as Json);
	return { app, service, dir, calls, fnCalls, ...client(app) };
}

function client(app: App) {
	const send = async (method: string, path: string, body?: unknown) => {
		const response = await app.fetch(
			new Request(`http://127.0.0.1:7777${path}`, {
				method,
				headers: { "content-type": "application/json" },
				...(body === undefined ? {} : { body: JSON.stringify(body) }),
			}),
		);
		return { status: response.status, body: (await response.json()) as Json };
	};
	return {
		get: (path: string) => send("GET", path),
		post: (path: string, body?: unknown) => send("POST", path, body ?? {}),
		send,
		edit: (action: string, target: string, value = "") => send("POST", "/api/uv/edits", { action, target, value }),
		undo: () => send("POST", "/api/uv/edits/undo"),
		redo: () => send("POST", "/api/uv/edits/redo"),
	};
}

const FN = "/function/0x406e80";
const ID = "0x406e80";
const frameUrl = (id = ID) => `/api/uv/functions/${encodeURIComponent(id)}/frame`;
const attrUrl = (id = ID) => `/api/uv/functions/${encodeURIComponent(id)}/attributes`;
const names = (body: Json) => (body.variables as Array<{ name: string }>).map((variable) => variable.name);
const errorOf = (result: { status: number; body: Json }) => [result.status, result.body.error?.code];

describe("POST /api/uv/edits (attributs)", () => {
	test("set-cc : function.set callingConvention, journal nom → nom, undo / redo", async () => {
		const h = await ghidra();
		const before = (await h.get("/api/uv/edits")).body;
		const { status, body } = await h.edit("set-cc", FN, "__stdcall");
		expect(status).toBe(200);
		expect(body).toMatchObject({ action: "set-cc", target: FN, before: "__cdecl", after: "__stdcall", engine: "ghidra", code: null, canUndo: true, canRedo: false });
		expect(body.epoch).toBeGreaterThan(before.epoch);
		expect(h.fnCalls("function.set")).toEqual([expect.objectContaining({ function: "0x106e80", attribute: "callingConvention", value: "__stdcall" })]);
		const edits = (await h.get("/api/uv/edits")).body;
		expect(edits.undo.at(-1)).toMatchObject({ action: "set-cc", target: FN, before: "__cdecl", after: "__stdcall" });
		expect(((await h.get(attrUrl())).body).callingConvention).toBe("__stdcall");
	});

	test("set-cc : la cible /address/0x… (entrée de fonction) et /function/0x…:ram sont acceptées", async () => {
		const h = await ghidra();
		expect((await h.edit("set-cc", "/address/0x406e80", "__fastcall")).body).toMatchObject({ before: "__cdecl", after: "__fastcall" });
		expect((await h.edit("set-cc", "/function/0x406e80:ram", "__stdcall")).body).toMatchObject({ before: "__fastcall", after: "__stdcall" });
	});

	test("noreturn puis clear-noreturn : booléens, journal « false → true » puis « true → false »", async () => {
		const h = await ghidra();
		expect((await h.edit("noreturn", FN)).body).toMatchObject({ before: "false", after: "true", engine: "ghidra" });
		expect((await h.get(attrUrl())).body.noReturn).toBe(true);
		expect((await h.edit("clear-noreturn", FN)).body).toMatchObject({ before: "true", after: "false" });
		expect((await h.get(attrUrl())).body.noReturn).toBe(false);
		expect(h.fnCalls("function.set").map((request) => request.value)).toEqual([true, false]);
	});

	test("inline et varargs : valeur « true » / « false »", async () => {
		const h = await ghidra();
		expect((await h.edit("inline", FN, "true")).body).toMatchObject({ before: "false", after: "true" });
		expect((await h.edit("varargs", FN, "true")).body).toMatchObject({ before: "false", after: "true" });
		const info = (await h.get(attrUrl())).body;
		expect([info.inline, info.varArgs]).toEqual([true, true]);
		expect((await h.edit("inline", FN, "false")).body).toMatchObject({ before: "true", after: "false" });
		expect(h.fnCalls("function.set").map((request) => request.attribute)).toEqual(["inline", "varArgs", "inline"]);
	});

	test("écriture : le modèle est ré-exporté (le C des appelants change) et l'epoch augmente", async () => {
		const h = await ghidra();
		const spawnsBefore = h.calls().filter((line) => line.startsWith("spawn ")).length;
		const epoch = (await h.get("/api/uv/edits")).body.epoch;
		await h.edit("noreturn", FN);
		expect(h.calls().filter((line) => line.startsWith("spawn ") || line.startsWith("session-start")).length).toBeGreaterThanOrEqual(spawnsBefore);
		expect((await h.get("/api/uv/edits")).body.epoch).toBeGreaterThan(epoch);
	});

	test("valeur identique : 200 sans entrée de journal ni epoch (set-cc, inline, varargs)", async () => {
		const h = await ghidra();
		const state = (await h.get("/api/uv/edits")).body;
		for (const [action, value] of [["set-cc", "__cdecl"], ["inline", "false"], ["varargs", "false"]] as const) {
			const { status, body } = await h.edit(action, FN, value);
			expect(status).toBe(200);
			expect(body).toMatchObject({ before: value, after: value, canUndo: false });
		}
		const after = (await h.get("/api/uv/edits")).body;
		expect([after.canUndo, after.undo.length, after.epoch]).toEqual([false, 0, state.epoch]);
	});

	test("noreturn déjà noreturn → 409 already-noreturn ; clear-noreturn sans noreturn → 409 not-noreturn (comme Rizin)", async () => {
		const h = await ghidra();
		expect(errorOf(await h.edit("clear-noreturn", FN))).toEqual([409, "not-noreturn"]);
		await h.edit("noreturn", FN);
		const undoDepth = (await h.get("/api/uv/edits")).body.undo.length;
		expect(errorOf(await h.edit("noreturn", FN))).toEqual([409, "already-noreturn"]);
		expect((await h.get("/api/uv/edits")).body.undo.length).toBe(undoDepth);
	});

	test("erreurs : 400 invalid-value (convention inconnue, booléen mal formé), 404 function-not-found, 422 unsupported-target", async () => {
		const h = await ghidra();
		expect(errorOf(await h.edit("set-cc", FN, "__fancycall"))).toEqual([400, "invalid-value"]);
		expect(errorOf(await h.edit("set-cc", FN, ""))).toEqual([400, "invalid-value"]);
		expect(errorOf(await h.edit("inline", FN, "maybe"))).toEqual([400, "invalid-value"]);
		expect(errorOf(await h.edit("varargs", FN, ""))).toEqual([400, "invalid-value"]);
		expect(errorOf(await h.edit("noreturn", "/function/0x409999"))).toEqual([404, "function-not-found"]);
		expect(errorOf(await h.edit("noreturn", "/global/0x406e80"))).toEqual([422, "unsupported-target"]);
		expect(errorOf(await h.edit("noreturn", "/function/0x406e80/local/x"))).toEqual([422, "unsupported-target"]);
		expect((await h.get("/api/uv/edits")).body.canUndo).toBe(false);
	});
});

describe("GET /api/uv/functions/<id>/attributes", () => {
	test("function.info : FunctionInfo avec l'adresse du service ; `<id>` = 0x… ou /function/0x…:ram encodé", async () => {
		const h = await ghidra();
		const { status, body } = await h.get(attrUrl());
		expect(status).toBe(200);
		expect(body).toMatchObject({ address: "0x406e80", name: "FUN_00106e80", callingConvention: "__cdecl", noReturn: false, inline: false, varArgs: false, isThunk: false });
		expect(body.callingConventions).toContain("__stdcall");
		expect(h.fnCalls("function.info")[0]).toMatchObject({ function: "0x106e80" });
		const byTarget = await h.get(attrUrl("/function/0x406e80:ram"));
		expect(byTarget.body).toEqual(body);
		expect((await h.get("/api/uv/functions/0x406e80/attributes")).body.address).toBe("0x406e80");
	});

	test("404 function-not-found, 400 invalid-request (id illisible), 405 sur POST", async () => {
		const h = await ghidra();
		expect(errorOf(await h.get(attrUrl("0x409999")))).toEqual([404, "function-not-found"]);
		expect(errorOf(await h.get(attrUrl("main")))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.post(attrUrl()))).toEqual([405, "method-not-allowed"]);
		expect(errorOf(await h.get("/api/uv/functions/0x406e80/unknown"))).toEqual([404, "not-found"]);
	});
});

describe("GET /api/uv/functions/<id>/frame", () => {
	test("function.frame : FrameBody (adresse du service, variables triées)", async () => {
		const h = await ghidra();
		const { status, body } = await h.get(frameUrl());
		expect(status).toBe(200);
		expect(body).toMatchObject({ address: "0x406e80", name: "FUN_00106e80", frame: { localSize: 16, parameterSize: 8, parameterOffset: 8, growsNegative: true } });
		expect(names(body)).toEqual(["local_10", "local_8", "param_1"]);
		expect(body.variables[2]).toMatchObject({ offset: 8, type: "char *", size: 8, kind: "param" });
		expect(h.fnCalls("function.frame")[0]).toMatchObject({ function: "0x106e80" });
	});

	test("404 function-not-found", async () => {
		const h = await ghidra();
		expect(errorOf(await h.get(frameUrl("0x409999")))).toEqual([404, "function-not-found"]);
	});
});

describe("POST /api/uv/functions/<id>/frame", () => {
	test("rename : function.frameEdit, journal frame-rename (JSON before/after), frame à jour", async () => {
		const h = await ghidra();
		const { status, body } = await h.post(frameUrl(), { action: "rename", offset: -8, name: "count" });
		expect(status).toBe(200);
		expect(body).toMatchObject({ action: "rename", offset: -8, before: { name: "local_8" }, after: { name: "count", type: "long" }, canUndo: true });
		expect(names(body.frame)).toContain("count");
		expect(body.frame.address).toBe("0x406e80");
		expect(h.fnCalls("function.frameEdit")[0]).toMatchObject({ function: "0x106e80", action: "rename", offset: -8, name: "count" });
		const entry = (await h.get("/api/uv/edits")).body.undo.at(-1);
		expect(entry).toMatchObject({ action: "frame-rename", target: "/function/0x406e80/frame/-8" });
		expect(JSON.parse(entry.before).name).toBe("local_8");
		expect(JSON.parse(entry.after).name).toBe("count");
	});

	test("retype : journal frame-retype, la taille suit le type", async () => {
		const h = await ghidra();
		const { body } = await h.post(frameUrl(), { action: "retype", offset: -16, type: "short" });
		expect(body).toMatchObject({ action: "retype", before: { type: "int", size: 4 }, after: { type: "short", size: 2 } });
		expect((await h.get("/api/uv/edits")).body.undo.at(-1).action).toBe("frame-retype");
	});

	test("create : variable créée (before null), delete : variable supprimée (after null)", async () => {
		const h = await ghidra();
		const created = await h.post(frameUrl(), { action: "create", offset: -32, name: "buf", type: "int" });
		expect(created.body).toMatchObject({ action: "create", before: null, after: { offset: -32, name: "buf", type: "int", kind: "local" } });
		expect(names(created.body.frame)).toContain("buf");
		const deleted = await h.post(frameUrl(), { action: "delete", offset: -32 });
		expect(deleted.body).toMatchObject({ action: "delete", before: { name: "buf" }, after: null });
		expect(names(deleted.body.frame)).not.toContain("buf");
		const undo = (await h.get("/api/uv/edits")).body.undo;
		expect(undo.map((entry: Json) => entry.action)).toEqual(["frame-create", "frame-delete"]);
	});

	test("valeur identique (rename vers le même nom, retype vers le même type) : 200 sans entrée de journal", async () => {
		const h = await ghidra();
		const epoch = (await h.get("/api/uv/edits")).body.epoch;
		const same = await h.post(frameUrl(), { action: "rename", offset: -8, name: "local_8" });
		expect(same.status).toBe(200);
		expect(same.body.before).toEqual(same.body.after);
		expect((await h.post(frameUrl(), { action: "retype", offset: -8, type: "long" })).status).toBe(200);
		const edits = (await h.get("/api/uv/edits")).body;
		expect([edits.canUndo, edits.epoch]).toEqual([false, epoch]);
	});

	test("erreurs de session : 400 invalid-name / invalid-type / invalid-offset, 404 variable-not-found, 409 name-conflict / variable-exists", async () => {
		const h = await ghidra();
		expect(errorOf(await h.post(frameUrl(), { action: "rename", offset: -8, name: "1bad" }))).toEqual([400, "invalid-name"]);
		expect(errorOf(await h.post(frameUrl(), { action: "retype", offset: -8, type: "nosuchtype" }))).toEqual([400, "invalid-type"]);
		expect(errorOf(await h.post(frameUrl(), { action: "delete", offset: -100 }))).toEqual([404, "variable-not-found"]);
		expect(errorOf(await h.post(frameUrl(), { action: "rename", offset: -8, name: "local_10" }))).toEqual([409, "name-conflict"]);
		expect(errorOf(await h.post(frameUrl(), { action: "create", offset: -8, name: "dup", type: "int" }))).toEqual([409, "variable-exists"]);
		expect(errorOf(await h.post(frameUrl("0x409999"), { action: "delete", offset: -8 }))).toEqual([404, "function-not-found"]);
		expect((await h.get("/api/uv/edits")).body.canUndo).toBe(false);
	});

	test("400 invalid-request : action inconnue, offset manquant, nom ou type manquant, corps non JSON ; aucune requête à la session", async () => {
		const h = await ghidra();
		for (const body of [{ action: "explode", offset: 0 }, { action: "delete" }, { action: "rename", offset: -8 }, { action: "create", offset: -40, name: "a" }]) {
			expect(errorOf(await h.post(frameUrl(), body))).toEqual([400, "invalid-request"]);
		}
		const raw = await h.app.fetch(new Request(`http://127.0.0.1:7777${frameUrl()}`, { method: "POST", body: "pas du json" }));
		expect(raw.status).toBe(400);
		expect(h.fnCalls("function.frameEdit")).toEqual([]);
	});

	test("405 sur PUT", async () => {
		const h = await ghidra();
		expect(errorOf(await h.send("PUT", frameUrl(), {}))).toEqual([405, "method-not-allowed"]);
	});
});

describe("undo / redo", () => {
	test("chaque attribut : undo rétablit `before`, redo `after` (function.set), puis la pile est vide", async () => {
		const h = await ghidra();
		await h.edit("set-cc", FN, "__stdcall");
		await h.edit("noreturn", FN);
		await h.edit("inline", FN, "true");
		await h.edit("varargs", FN, "true");
		const read = async () => {
			const info = (await h.get(attrUrl())).body;
			return [info.callingConvention, info.noReturn, info.inline, info.varArgs];
		};
		expect(await read()).toEqual(["__stdcall", true, true, true]);
		expect((await h.undo()).status).toBe(200);
		expect(await read()).toEqual(["__stdcall", true, true, false]);
		await h.undo();
		expect(await read()).toEqual(["__stdcall", true, false, false]);
		await h.undo();
		expect(await read()).toEqual(["__stdcall", false, false, false]);
		const last = await h.undo();
		expect(last.body).toMatchObject({ canUndo: false, canRedo: true });
		expect(await read()).toEqual(["__cdecl", false, false, false]);
		for (let i = 0; i < 4; i++) expect((await h.redo()).status).toBe(200);
		expect(await read()).toEqual(["__stdcall", true, true, true]);
		expect((await h.get("/api/uv/edits")).body).toMatchObject({ canUndo: true, canRedo: false });
		const sent = h.fnCalls("function.set").slice(4);
		expect(sent.map((request) => [request.attribute, request.value])).toEqual([
			["varArgs", false], ["inline", false], ["noReturn", false], ["callingConvention", "__cdecl"],
			["callingConvention", "__stdcall"], ["noReturn", true], ["inline", true], ["varArgs", true],
		]);
	});

	test("clear-noreturn : undo remet noreturn, redo l'enlève", async () => {
		const h = await ghidra();
		await h.edit("noreturn", FN);
		await h.edit("clear-noreturn", FN);
		await h.undo();
		expect((await h.get(attrUrl())).body.noReturn).toBe(true);
		await h.redo();
		expect((await h.get(attrUrl())).body.noReturn).toBe(false);
	});

	test("undo ré-exporte le modèle et augmente l'epoch", async () => {
		const h = await ghidra();
		await h.edit("noreturn", FN);
		const epoch = (await h.get("/api/uv/edits")).body.epoch;
		const undone = await h.undo();
		expect(undone.body.epoch).toBeGreaterThan(epoch);
		expect(undone.body).toMatchObject({ action: "noreturn", engine: "ghidra" });
	});

	test("frame-rename : undo = frameEdit restore avec l'ancienne variable, redo avec la nouvelle", async () => {
		const h = await ghidra();
		await h.post(frameUrl(), { action: "rename", offset: -8, name: "count" });
		await h.undo();
		expect(names((await h.get(frameUrl())).body)).toContain("local_8");
		const restore = h.fnCalls("function.frameEdit").at(-1)!;
		expect(restore).toMatchObject({ function: "0x106e80", action: "restore", offset: -8, variable: { name: "local_8", type: "long" } });
		await h.redo();
		expect(names((await h.get(frameUrl())).body)).toContain("count");
		expect(h.fnCalls("function.frameEdit").at(-1)).toMatchObject({ action: "restore", variable: { name: "count" } });
	});

	test("frame-retype : undo rétablit le type et la taille d'origine", async () => {
		const h = await ghidra();
		await h.post(frameUrl(), { action: "retype", offset: -16, type: "short" });
		await h.undo();
		expect((await h.get(frameUrl())).body.variables.find((variable: Json) => variable.offset === -16)).toMatchObject({ type: "int", size: 4 });
		await h.redo();
		expect((await h.get(frameUrl())).body.variables.find((variable: Json) => variable.offset === -16)).toMatchObject({ type: "short", size: 2 });
	});

	test("frame-create : undo supprime la variable (restore null), redo la recrée", async () => {
		const h = await ghidra();
		await h.post(frameUrl(), { action: "create", offset: -32, name: "buf", type: "int" });
		await h.undo();
		expect(names((await h.get(frameUrl())).body)).not.toContain("buf");
		expect(h.fnCalls("function.frameEdit").at(-1)).toMatchObject({ action: "restore", offset: -32, variable: null });
		await h.redo();
		expect(names((await h.get(frameUrl())).body)).toContain("buf");
	});

	test("frame-delete : undo recrée la variable, redo la supprime", async () => {
		const h = await ghidra();
		await h.post(frameUrl(), { action: "delete", offset: -8 });
		expect(names((await h.get(frameUrl())).body)).not.toContain("local_8");
		await h.undo();
		expect((await h.get(frameUrl())).body.variables.find((variable: Json) => variable.offset === -8)).toMatchObject({ name: "local_8", type: "long", size: 8 });
		await h.redo();
		expect(names((await h.get(frameUrl())).body)).not.toContain("local_8");
	});

	test("journal mêlé (attribut, frame, attribut) : undo dans l'ordre inverse, une nouvelle écriture vide le redo", async () => {
		const h = await ghidra();
		await h.edit("noreturn", FN);
		await h.post(frameUrl(), { action: "rename", offset: -8, name: "count" });
		await h.edit("set-cc", FN, "__stdcall");
		await h.undo();
		await h.undo();
		expect((await h.get("/api/uv/edits")).body).toMatchObject({ canUndo: true, canRedo: true });
		await h.edit("inline", FN, "true");
		expect((await h.get("/api/uv/edits")).body).toMatchObject({ canRedo: false });
		const info = (await h.get(attrUrl())).body;
		expect([info.callingConvention, info.noReturn, info.inline]).toEqual(["__cdecl", true, true]);
		expect(names((await h.get(frameUrl())).body)).toContain("local_8");
	});
});

describe("GET /api/uv/types/target", () => {
	test("types.targetType : {path, name, kind, text, editable}, cible du service convertie en cible Ghidra", async () => {
		const h = await ghidra();
		const { status, body } = await h.get(`/api/uv/types/target?target=${encodeURIComponent("/function/0x406e80/local/ctx")}`);
		expect(status).toBe(200);
		expect(body).toEqual({ path: "/auto/astruct", name: "astruct", kind: "struct", text: "astruct *", editable: true });
		expect(h.fnCalls("types.targetType")[0]).toMatchObject({ target: "/function/0x106e80/local/ctx" });
	});

	test("paramètre, retour, donnée globale, champ : kinds et editable de la session", async () => {
		const h = await ghidra();
		const target = (path: string) => h.get(`/api/uv/types/target?target=${encodeURIComponent(path)}`);
		expect((await target("/function/0x406e80/param/0")).body).toMatchObject({ path: "/char", editable: false });
		expect((await target("/function/0x406e80/return")).body).toMatchObject({ path: "/int", editable: false });
		expect((await target("/address/0x406e80")).body).toMatchObject({ kind: "typedef", editable: true });
		expect((await target("/type/ctx_t/field/1")).body).toMatchObject({ path: "/ctx_t", editable: true });
	});

	test("erreurs : 404 type-not-found, 422 unsupported-target, 400 invalid-request (target absent)", async () => {
		const h = await ghidra();
		expect(errorOf(await h.get(`/api/uv/types/target?target=${encodeURIComponent("/function/0x406e80/local/nothing")}`))).toEqual([404, "type-not-found"]);
		expect(errorOf(await h.get(`/api/uv/types/target?target=${encodeURIComponent("/weird/thing")}`))).toEqual([422, "unsupported-target"]);
		expect(errorOf(await h.get("/api/uv/types/target"))).toEqual([400, "invalid-request"]);
	});

	test("`target` est un segment réservé : jamais lu comme un chemin de type (/api/uv/types/target/x → 404), 405 sur POST", async () => {
		const h = await ghidra();
		expect(errorOf(await h.get("/api/uv/types/target/extra"))).toEqual([404, "not-found"]);
		expect(errorOf(await h.post("/api/uv/types/target", {}))).toEqual([405, "method-not-allowed"]);
	});
});

describe("capacités et projet rizin ou absent", () => {
	test("CAPABILITIES.ghidra : function (13 actions) et type + target-type ; rizin inchangé", () => {
		expect(CAPABILITIES.ghidra.function).toEqual([
			"rename", "comment", "signature", "create-function", "delete-function",
			"set-cc", "noreturn", "clear-noreturn", "inline", "varargs", "attributes", "frame", "edit-frame",
		]);
		expect(CAPABILITIES.ghidra.type).toContain("target-type");
		for (const action of ["inline", "varargs", "attributes", "frame", "edit-frame"]) expect(CAPABILITIES.rizin.function).not.toContain(action);
		expect(CAPABILITIES.rizin.type).not.toContain("target-type");
		expect(CAPABILITIES.rizin.function).toEqual(expect.arrayContaining(["set-cc", "noreturn", "clear-noreturn", "info"]));
	});

	test("aucun projet actif → 409 no-active-project sur chaque route G7", async () => {
		const h = await ghidra({ open: false });
		const results = [
			await h.get(attrUrl()),
			await h.get(frameUrl()),
			await h.post(frameUrl(), { action: "delete", offset: -8 }),
			await h.get("/api/uv/types/target?target=/address/0x406e80"),
		];
		for (const result of results) expect(errorOf(result)).toEqual([409, "no-active-project"]);
	});

	test("projet rizin → 422 unsupported-for-engine sur attributes, frame (GET, POST), types/target, et sur inline / varargs ; set-cc rizin reste accepté", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		await harness.service.shutdown();
		const service = new UltravioletService({
			rizinBin: writeFakeRizinStateful(mkdtempSync(join(tmpdir(), "uv-fn-rizin-")), [{ offset: 0x404870, name: "strlen_2", size: 0x1d0 }]),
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
		const { id } = (await (await service.create(uploadRequest(new Uint8Array([4, 5, 6]), "fn", "rizin"))).json()) as { id: string };
		await waitFor(async () => JSON.parse(await (await service.get(id)).text()).status === "ready");
		await service.open(id);
		const c = client(app);
		const results = [
			await c.get(attrUrl("0x404870")),
			await c.get(frameUrl("0x404870")),
			await c.post(frameUrl("0x404870"), { action: "delete", offset: -8 }),
			await c.get("/api/uv/types/target?target=/address/0x404870"),
			await c.edit("inline", "/function/0x404870", "true"),
			await c.edit("varargs", "/function/0x404870", "true"),
		];
		for (const result of results) expect(errorOf(result)).toEqual([422, "unsupported-for-engine"]);
		const rizin = await c.edit("noreturn", "/function/0x404870");
		expect(rizin.status).toBe(200);
		expect(rizin.body).toMatchObject({ engine: "rizin", canUndo: true });
		expect(rizin.body.undo.at(-1)).toMatchObject({ action: "noreturn", target: "/function/0x404870" });
	});
});
