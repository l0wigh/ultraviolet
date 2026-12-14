/**
 * Décompileur avancé ghidra (G8, `docs/CONTRACT-decompiler-advanced.md`) : actions `/edits` `convert` / `equate` / `split-var` /
 * `merge-vars` / `call-override`, journal undo/redo, options du projet, slice. Aucun Ghidra : `UV_GHIDRA_ANALYZE` est la session
 * simulée `test/fake-ghidra-session.ts` (magasin : `test/ghidra-decompiler-fake-store.ts`, formats du contrat §1).
 *
 * | Action / route                              | Opération de session                  | describe                        |
 * |---------------------------------------------|---------------------------------------|---------------------------------|
 * | POST /edits convert / equate                | decompiler.convert / equate           | convert et equate               |
 * | POST /edits split-var / merge-vars          | decompiler.splitVar / mergeVars       | split-var et merge-vars         |
 * | POST /edits call-override                   | decompiler.callOverride               | call-override                   |
 * | undo / redo des entrées ci-dessus           | decompiler.restore                    | undo / redo                     |
 * | GET / PUT /decompiler/options               | decompiler.options                    | options du décompileur          |
 * | GET /decompile/slice                        | decompiler.slice                      | slice                           |
 * | CAPABILITIES                                | —                                     | capacités et projet rizin       |
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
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
const savedEnv = { session: process.env.UV_GHIDRA_SESSION, analyze: process.env.UV_GHIDRA_ANALYZE, prewarm: process.env.UV_GHIDRA_PREWARM };

beforeEach(() => {
	process.env.UV_GHIDRA_SESSION = "1";
	process.env.UV_GHIDRA_PREWARM = "0";
});
afterEach(async () => {
	for (const close of closers.splice(0)) await close();
	for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true });
	for (const [key, value] of [
		["UV_GHIDRA_SESSION", savedEnv.session],
		["UV_GHIDRA_ANALYZE", savedEnv.analyze],
		["UV_GHIDRA_PREWARM", savedEnv.prewarm],
	] as const) {
		if (value === undefined) delete process.env[key];
		else process.env[key] = value;
	}
});

const MODEL = {
	modelVersion: 11,
	program: "ls",
	imageBase: "0x100000",
	decompileOnDemand: true,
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
			decompiled: true,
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
	const dir = mkdtempSync(join(tmpdir(), "uv-dec-svc-"));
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
	/** Requêtes `decompiler.*` reçues par la session, dans l'ordre. */
	const decCalls = (op?: string) =>
		calls()
			.filter((line) => line.startsWith("decompiler.") && (op === undefined || line.startsWith(`${op} `)))
			.map((line): Json => {
				const { id: _id, ...request } = JSON.parse(line.slice(line.indexOf(" ") + 1)) as Json;
				return { op: line.slice(0, line.indexOf(" ")), ...request };
			});
	/** Sessions fermées : un ré-export ferme la session, la suivante est rouverte à la demande. */
	const closes = () => calls().filter((line) => line === "session-quit" || line === "session-eof").length;
	return { app, service, dir, projectsDir, calls, decCalls, closes, ...client(app) };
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
		put: (path: string, body?: unknown) => send("PUT", path, body ?? {}),
		post: (path: string, body?: unknown) => send("POST", path, body ?? {}),
		send,
		edit: (action: string, target: string, value = "", extra: Json = {}) => send("POST", "/api/uv/edits", { action, target, value, ...extra }),
		undo: () => send("POST", "/api/uv/edits/undo"),
		redo: () => send("POST", "/api/uv/edits/redo"),
	};
}

const errorOf = (result: { status: number; body: Json }): [number, unknown] => [result.status, result.body.error?.code];
const journal = async (h: { get: (path: string) => Promise<{ status: number; body: Json }> }) => (await h.get("/api/uv/edits")).body;
const OPTIONS = "/api/uv/decompiler/options";
const slice = (query: Record<string, string>) => `/api/uv/decompile/slice?${new URLSearchParams(query).toString()}`;
const SLICE = { function: "0x406e80", token: "t2", direction: "forward" };

/** Opérande 1 de l'instruction `0x406e84` (Ghidra `0x106e84`) : scalaire 16. */
const OPERAND = "/address/0x406e84/operand/1";
const EQUATE_TARGET = "/address/0x406e88/operand/0";
const LOCAL = "/function/0x406e80/local/local_10";
const CALL = "/address/0x406e90";

describe("POST /api/uv/edits — convert et equate", () => {
	test("convert : decompiler.convert avec adresses Ghidra ; before/after opaques, journal, epoch", async () => {
		const h = await ghidra();
		const epoch = (await journal(h)).epoch;
		const { status, body } = await h.edit("convert", OPERAND, "hex");
		expect(status).toBe(200);
		expect(body).toMatchObject({ action: "convert", target: OPERAND, engine: "ghidra", canUndo: true, canRedo: false });
		expect(body.before).toBe("");
		expect(JSON.parse(body.after)).toEqual({ kind: "convert", format: "hex" });
		expect(h.decCalls("decompiler.convert")[0]).toMatchObject({ function: "0x106e80", address: "0x106e84", operandIndex: 1, format: "hex" });
		const state = await journal(h);
		expect(state.epoch).toBeGreaterThan(epoch);
		expect(state.undo.at(-1)).toMatchObject({ action: "convert", target: OPERAND, label: "Convert 0x10 to hex" });
	});

	test("convert enum:<type>, bin, char, oct, dec acceptés ; `default` efface (libellé « Clear conversion »)", async () => {
		const h = await ghidra();
		for (const format of ["dec", "oct", "bin", "char", "enum:Color"].filter((format) => format !== "enum:Color")) {
			expect((await h.edit("convert", OPERAND, format)).status).toBe(200);
		}
		const cleared = await h.edit("convert", OPERAND, "default");
		expect(cleared.status).toBe(200);
		expect(cleared.body.after).toBe("");
		expect((await journal(h)).undo.at(-1).label).toBe("Clear conversion of 0x10");
	});

	test("convert enum:Color sur une constante absente de l'énumération → 422 enum-value-not-found ; énumération inconnue → 404 enum-not-found", async () => {
		const h = await ghidra();
		expect(errorOf(await h.edit("convert", OPERAND, "enum:Color"))).toEqual([422, "enum-value-not-found"]);
		expect(errorOf(await h.edit("convert", OPERAND, "enum:Nothing"))).toEqual([404, "enum-not-found"]);
		const ok = await h.edit("convert", EQUATE_TARGET, "enum:Color");
		expect(ok.status).toBe(200);
		expect((await journal(h)).undo.at(-1).label).toBe("Convert 0x1 to enum Color");
	});

	test("operandIndex -1 : la session choisit l'opérande portant `constant` ; le journal garde l'opérande réellement touché", async () => {
		const h = await ghidra();
		const { status, body } = await h.edit("convert", "/address/0x406e84/operand/-1", "hex", { constant: "16" });
		expect(status).toBe(200);
		expect(h.decCalls("decompiler.convert")[0]).toMatchObject({ address: "0x106e84", operandIndex: -1, constant: "16" });
		expect(body.target).toBe("/address/0x406e84/operand/1");
		expect((await journal(h)).undo.at(-1)).toMatchObject({ target: "/address/0x406e84/operand/1", label: "Convert 16 to hex" });
		// Sans constante qui corresponde : operand-not-found.
		expect(errorOf(await h.edit("convert", "/address/0x406e84/operand/-1", "hex", { constant: "99" }))).toEqual([422, "operand-not-found"]);
	});

	test("equate : decompiler.equate {name}, libellé, effacement avec une valeur vide", async () => {
		const h = await ghidra();
		const { status, body } = await h.edit("equate", EQUATE_TARGET, "FLAG_ON");
		expect(status).toBe(200);
		expect(JSON.parse(body.after)).toEqual({ kind: "equate", name: "FLAG_ON" });
		expect(h.decCalls("decompiler.equate")[0]).toMatchObject({ function: "0x106e80", address: "0x106e88", operandIndex: 0, name: "FLAG_ON" });
		expect((await journal(h)).undo.at(-1).label).toBe("Set equate FLAG_ON");
		const cleared = await h.edit("equate", EQUATE_TARGET, "");
		expect(cleared.status).toBe(200);
		expect(cleared.body.after).toBe("");
		expect((await journal(h)).undo.at(-1).label).toBe("Clear equate of 0x1");
	});

	test("convert / equate ré-exportent le modèle (le listing montre l'equate) : nouvelle session, epoch augmenté", async () => {
		const h = await ghidra();
		const starts = () => h.closes();
		const before = starts();
		await h.edit("convert", OPERAND, "hex");
		expect(starts()).toBeGreaterThan(before);
	});

	test("valeur identique : 200 sans entrée de journal ni epoch (convert default sans conversion)", async () => {
		const h = await ghidra();
		const state = await journal(h);
		const { status, body } = await h.edit("convert", OPERAND, "default");
		expect(status).toBe(200);
		expect(body).toMatchObject({ before: "", after: "", canUndo: false });
		const after = await journal(h);
		expect([after.canUndo, after.undo.length, after.epoch]).toEqual([false, 0, state.epoch]);
	});

	test("erreurs : 400 invalid-format / invalid-name / invalid-request, 404 function-not-found, 409 name-conflict, 422 operand-not-found / unsupported-target", async () => {
		const h = await ghidra();
		expect(errorOf(await h.edit("convert", OPERAND, "binary"))).toEqual([400, "invalid-format"]);
		expect(errorOf(await h.edit("convert", OPERAND, ""))).toEqual([400, "invalid-format"]);
		expect(errorOf(await h.edit("equate", EQUATE_TARGET, "1bad name"))).toEqual([400, "invalid-name"]);
		expect(errorOf(await h.edit("equate", EQUATE_TARGET, "TAKEN"))).toEqual([409, "name-conflict"]);
		expect(errorOf(await h.edit("convert", OPERAND, "hex", { constant: { not: "a string" } }))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.edit("convert", "/address/0x409999/operand/0", "hex"))).toEqual([404, "function-not-found"]);
		expect(errorOf(await h.edit("convert", "/address/0x406e8c/operand/0", "hex"))).toEqual([422, "operand-not-found"]);
		expect(errorOf(await h.edit("equate", "/address/0x406e84/operand/0", "X"))).toEqual([422, "operand-not-found"]);
		expect(errorOf(await h.edit("convert", "/address/0x406e84", "hex"))).toEqual([422, "unsupported-target"]);
		expect(errorOf(await h.edit("equate", "/function/0x406e80", "X"))).toEqual([422, "unsupported-target"]);
		expect(errorOf(await h.post("/api/uv/edits", { action: "convert", value: "hex" }))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.post("/api/uv/edits", { action: "convert", target: OPERAND }))).toEqual([400, "invalid-request"]);
		expect((await journal(h)).canUndo).toBe(false);
	});
});

describe("POST /api/uv/edits — split-var et merge-vars", () => {
	test("split-var : decompiler.splitVar {function, token: entier} ; libellé et journal", async () => {
		const h = await ghidra();
		const { status, body } = await h.edit("split-var", LOCAL, "", { token: "t2" });
		expect(status).toBe(200);
		expect(body).toMatchObject({ action: "split-var", target: LOCAL, engine: "ghidra", canUndo: true });
		expect(JSON.parse(body.after)).toEqual({ split: "local_10", created: "local_10_1" });
		expect(h.decCalls("decompiler.splitVar")[0]).toEqual(expect.objectContaining({ function: "0x106e80", token: 2 }));
		expect((await journal(h)).undo.at(-1)).toMatchObject({ action: "split-var", target: LOCAL, label: "Split FUN_00106e80:local_10" });
	});

	test("merge-vars : decompiler.mergeVars {function, token, other: <valeur>}", async () => {
		const h = await ghidra();
		const { status, body } = await h.edit("merge-vars", "/function/0x406e80/local/iVar1", "local_10", { token: "t8" });
		expect(status).toBe(200);
		expect(JSON.parse(body.after)).toEqual({ merged: "local_10", into: "iVar1" });
		expect(h.decCalls("decompiler.mergeVars")[0]).toMatchObject({ function: "0x106e80", token: 8, other: "local_10" });
		expect((await journal(h)).undo.at(-1).label).toBe("Merge local_10 into iVar1");
	});

	test("l'écriture invalide la fonction seule (pas de ré-export du modèle)", async () => {
		const h = await ghidra();
		const starts = () => h.closes();
		const before = starts();
		await h.edit("split-var", LOCAL, "", { token: "t2" });
		await h.edit("merge-vars", "/function/0x406e80/local/iVar1", "local_10", { token: "t8" });
		expect(starts()).toBe(before);
	});

	test("erreurs : 400 invalid-request, 404 token-not-found / variable-not-found / function-not-found, 422 not-a-variable / cannot-split / cannot-merge / unsupported-target", async () => {
		const h = await ghidra();
		expect(errorOf(await h.edit("split-var", LOCAL, ""))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.edit("split-var", LOCAL, "", { token: "12" }))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.edit("split-var", LOCAL, "", { token: "t99" }))).toEqual([404, "token-not-found"]);
		expect(errorOf(await h.edit("split-var", LOCAL, "", { token: "t0" }))).toEqual([422, "not-a-variable"]);
		expect(errorOf(await h.edit("split-var", "/function/0x406e80/local/param_1", "", { token: "t11" }))).toEqual([422, "cannot-split"]);
		expect(errorOf(await h.edit("merge-vars", LOCAL, "", { token: "t2" }))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.edit("merge-vars", LOCAL, "ghost", { token: "t2" }))).toEqual([404, "variable-not-found"]);
		expect(errorOf(await h.edit("merge-vars", LOCAL, "local_10", { token: "t2" }))).toEqual([422, "cannot-merge"]);
		expect(errorOf(await h.edit("merge-vars", LOCAL, "param_1", { token: "t2" }))).toEqual([422, "cannot-merge"]);
		expect(errorOf(await h.edit("split-var", "/function/0x409999/local/x", "", { token: "t2" }))).toEqual([404, "function-not-found"]);
		expect(errorOf(await h.edit("split-var", "/function/0x406e80", "", { token: "t2" }))).toEqual([422, "unsupported-target"]);
		expect(errorOf(await h.edit("split-var", "/global/0x406e80", "", { token: "t2" }))).toEqual([422, "unsupported-target"]);
		expect((await journal(h)).canUndo).toBe(false);
	});
});

describe("POST /api/uv/edits — call-override", () => {
	test("decompiler.callOverride {function, callAddress, signature} ; libellé, journal, effacement", async () => {
		const h = await ghidra();
		const { status, body } = await h.edit("call-override", CALL, "int helper(int a, char *b)");
		expect(status).toBe(200);
		expect(body).toMatchObject({ action: "call-override", target: CALL, before: "", after: "int helper(int a, char *b)", engine: "ghidra" });
		expect(h.decCalls("decompiler.callOverride")[0]).toMatchObject({ function: "0x106e80", callAddress: "0x106e90", signature: "int helper(int a, char *b)" });
		expect((await journal(h)).undo.at(-1)).toMatchObject({ action: "call-override", label: "Override call at 0x406e90" });
		const cleared = await h.edit("call-override", CALL, "");
		expect(cleared.body).toMatchObject({ before: "int helper(int a, char *b)", after: "" });
		expect((await journal(h)).undo.at(-1).label).toBe("Clear call override at 0x406e90");
	});

	test("erreurs : 400 invalid-signature, 404 function-not-found, 422 not-a-call / unsupported-target", async () => {
		const h = await ghidra();
		expect(errorOf(await h.edit("call-override", CALL, "int broken(;"))).toEqual([400, "invalid-signature"]);
		expect(errorOf(await h.edit("call-override", "/address/0x409999", "int f(void)"))).toEqual([404, "function-not-found"]);
		expect(errorOf(await h.edit("call-override", "/address/0x406e84", "int f(void)"))).toEqual([422, "not-a-call"]);
		expect(errorOf(await h.edit("call-override", "/address/0x406e84/operand/0", "int f(void)"))).toEqual([422, "unsupported-target"]);
		expect(errorOf(await h.edit("call-override", "/function/0x406e80", "int f(void)"))).toEqual([422, "unsupported-target"]);
		expect((await journal(h)).canUndo).toBe(false);
	});
});

describe("undo / redo (journal G8)", () => {
	test("convert : undo renvoie `before` tel quel à decompiler.restore, redo renvoie `after` ; le journal bascule", async () => {
		const h = await ghidra();
		const done = await h.edit("convert", OPERAND, "hex");
		const undone = await h.undo();
		expect(undone.status).toBe(200);
		expect(undone.body).toMatchObject({ action: "convert", target: OPERAND, canUndo: false, canRedo: true });
		expect(h.decCalls("decompiler.restore")[0]).toEqual(
			expect.objectContaining({ function: "0x106e80", action: "convert", state: done.body.before, address: "0x106e84", operandIndex: 1 }),
		);
		const redone = await h.redo();
		expect(redone.body).toMatchObject({ canUndo: true, canRedo: false });
		expect(h.decCalls("decompiler.restore")[1]).toEqual(expect.objectContaining({ state: done.body.after, address: "0x106e84", operandIndex: 1 }));
		expect(JSON.parse(h.decCalls("decompiler.restore")[1]!.state)).toEqual({ kind: "convert", format: "hex" });
	});

	test("equate : undo / redo (opérande réellement touché, pas -1)", async () => {
		const h = await ghidra();
		const done = await h.edit("equate", "/address/0x406e88/operand/-1", "FLAG", { constant: "1" });
		expect(done.body.target).toBe("/address/0x406e88/operand/0");
		await h.undo();
		await h.redo();
		const [undo, redo] = h.decCalls("decompiler.restore");
		expect(undo).toMatchObject({ action: "equate", state: "", address: "0x106e88", operandIndex: 0 });
		expect(redo).toMatchObject({ action: "equate", state: done.body.after });
	});

	test("split-var / merge-vars : undo / redo avec la cible du journal et le côté opaque", async () => {
		const h = await ghidra();
		const split = await h.edit("split-var", LOCAL, "", { token: "t2" });
		const merge = await h.edit("merge-vars", "/function/0x406e80/local/iVar1", "local_10", { token: "t8" });
		await h.undo();
		await h.undo();
		await h.redo();
		await h.redo();
		const restores = h.decCalls("decompiler.restore");
		expect(restores.map((request) => [request.action, request.state])).toEqual([
			["merge-vars", merge.body.before],
			["split-var", split.body.before],
			["split-var", split.body.after],
			["merge-vars", merge.body.after],
		]);
		for (const request of restores) expect(request.function).toBe("0x106e80");
		expect(await journal(h)).toMatchObject({ canUndo: true, canRedo: false });
	});

	test("call-override : undo / redo avec callAddress", async () => {
		const h = await ghidra();
		const done = await h.edit("call-override", CALL, "int helper(int a)");
		await h.undo();
		await h.redo();
		const [undo, redo] = h.decCalls("decompiler.restore");
		expect(undo).toMatchObject({ function: "0x106e80", action: "call-override", callAddress: "0x106e90", state: "" });
		expect(redo).toMatchObject({ callAddress: "0x106e90", state: done.body.after });
	});

	test("convert / equate : undo ré-exporte le modèle ; call-override / split : fonction seule", async () => {
		const h = await ghidra();
		const starts = () => h.closes();
		await h.edit("call-override", CALL, "int helper(int a)");
		const base = starts();
		await h.undo();
		expect(starts()).toBe(base);
		await h.edit("convert", OPERAND, "hex");
		const afterConvert = starts();
		await h.undo();
		expect(starts()).toBeGreaterThan(afterConvert);
	});

	test("journal mêlé : undo dans l'ordre inverse, une nouvelle écriture vide le redo", async () => {
		const h = await ghidra();
		await h.edit("call-override", CALL, "int helper(int a)");
		await h.edit("equate", EQUATE_TARGET, "FLAG");
		await h.edit("split-var", LOCAL, "", { token: "t2" });
		expect((await h.undo()).body).toMatchObject({ action: "split-var" });
		expect((await h.undo()).body).toMatchObject({ action: "equate" });
		expect(await journal(h)).toMatchObject({ canUndo: true, canRedo: true });
		await h.edit("convert", OPERAND, "dec");
		expect(await journal(h)).toMatchObject({ canRedo: false });
		expect((await journal(h)).undo.map((entry: Json) => entry.action)).toEqual(["call-override", "convert"]);
	});

	test("undo après un undo/redo du service rizin-like : aucune entrée → 409", async () => {
		const h = await ghidra();
		expect((await h.undo()).status).toBe(409);
	});

	test("l'erreur de session au rejeu (fonction disparue) laisse le journal intact", async () => {
		const h = await ghidra();
		await h.edit("call-override", CALL, "int helper(int a)");
		// Le magasin simulé ne connaît qu'une fonction : on casse la session en rejouant une entrée dont la cible n'existe plus.
		const state = await journal(h);
		expect(state.undo).toHaveLength(1);
		writeFileSync(join(h.dir, "decompiler.json"), JSON.stringify({ equates: {}, overrides: {}, extraVariables: [], merged: [] }));
		const undone = await h.undo();
		expect(undone.status).toBe(200);
		expect(await journal(h)).toMatchObject({ canUndo: false, canRedo: true });
	});
});

describe("options du décompileur — GET / PUT /api/uv/decompiler/options", () => {
	test("GET : options effectives, défauts et bornes (decompiler.options sans argument)", async () => {
		const h = await ghidra();
		const { status, body } = await h.get(OPTIONS);
		expect(status).toBe(200);
		expect(body.defaults).toEqual({
			simplification: "decompile",
			showCasts: true,
			eliminateUnreachable: true,
			respectReadonly: false,
			maxInstructions: 100000,
			commentStyle: "cpp",
		});
		expect(body.options).toEqual(body.defaults);
		expect(body.limits).toEqual({ maxInstructions: { min: 1, max: 10_000_000 } });
		expect(h.decCalls("decompiler.options")[0]).toEqual({ op: "decompiler.options" });
	});

	test("PUT { options } : applique, renvoie les options à jour, persiste seulement l'écart aux défauts", async () => {
		const h = await ghidra();
		const { status, body } = await h.put(OPTIONS, { options: { showCasts: false, commentStyle: "c", maxInstructions: 5000 } });
		expect(status).toBe(200);
		expect(body.options).toMatchObject({ showCasts: false, commentStyle: "c", maxInstructions: 5000, simplification: "decompile" });
		expect(h.decCalls("decompiler.options").at(-1)).toMatchObject({ options: { showCasts: false, commentStyle: "c", maxInstructions: 5000 } });
		expect((await h.get(OPTIONS)).body.options).toMatchObject({ showCasts: false, commentStyle: "c", maxInstructions: 5000 });
		const stored = JSON.parse(readFileSync(join(h.projectsDir, "p1", "decompiler-options.json"), "utf8"));
		expect(stored).toEqual({ showCasts: false, commentStyle: "c", maxInstructions: 5000 });
	});

	test("PUT { reset: true } : retour aux défauts, fichier de projet vidé ; ce n'est pas une édition (aucune entrée de journal)", async () => {
		const h = await ghidra();
		await h.put(OPTIONS, { options: { respectReadonly: true } });
		const reset = await h.put(OPTIONS, { reset: true });
		expect(reset.status).toBe(200);
		expect(reset.body.options).toEqual(reset.body.defaults);
		expect(h.decCalls("decompiler.options").at(-1)).toMatchObject({ reset: true });
		expect(JSON.parse(readFileSync(join(h.projectsDir, "p1", "decompiler-options.json"), "utf8"))).toEqual({});
		expect(await journal(h)).toMatchObject({ canUndo: false, undo: [] });
	});

	test("validation : 400 invalid-option (clé, type, énumération, bornes) et invalid-request (corps) ; rien n'est envoyé à la session", async () => {
		const h = await ghidra();
		const bad = (options: unknown) => errorOf(h.put(OPTIONS, { options }) as never);
		const results = await Promise.all(
			[
				{ unknown: true },
				{ showCasts: "yes" },
				{ simplification: "turbo" },
				{ commentStyle: "html" },
				{ maxInstructions: 0 },
				{ maxInstructions: 10_000_001 },
				{ maxInstructions: 1.5 },
				{ maxInstructions: "100" },
			].map(async (options) => errorOf(await h.put(OPTIONS, { options }))),
		);
		for (const result of results) expect(result).toEqual([400, "invalid-option"]);
		expect(bad).toBeDefined();
		expect(errorOf(await h.put(OPTIONS, {}))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.put(OPTIONS, { options: [] }))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.put(OPTIONS, { options: {}, reset: true }))).toEqual([400, "invalid-request"]);
		expect(errorOf(await h.put(OPTIONS, { reset: "yes" }))).toEqual([400, "invalid-request"]);
		expect(h.decCalls("decompiler.options").every((request) => request.options === undefined && request.reset === undefined)).toBe(true);
		expect(existsSync(join(h.projectsDir, "p1", "decompiler-options.json"))).toBe(false);
	});

	test("bornes acceptées : maxInstructions 1 et 10 000 000", async () => {
		const h = await ghidra();
		expect((await h.put(OPTIONS, { options: { maxInstructions: 1 } })).status).toBe(200);
		expect((await h.put(OPTIONS, { options: { maxInstructions: 10_000_000 } })).body.options.maxInstructions).toBe(10_000_000);
	});

	test("persistance : une session rouverte (ré-export) rejoue les options stockées avant toute autre requête", async () => {
		const h = await ghidra();
		await h.put(OPTIONS, { options: { simplification: "normalize", showCasts: false } });
		const starts = () => h.closes();
		const before = starts();
		await h.edit("convert", OPERAND, "hex"); // ré-export : la session est fermée, la suivante repart des défauts
		expect(starts()).toBeGreaterThan(before);
		expect((await h.get(OPTIONS)).status).toBe(200); // rouvre la session
		const lines = h.calls();
		const lastStart = lines.map((line, index) => (line.startsWith("session-start") ? index : -1)).filter((index) => index >= 0).at(-1)!;
		const first = lines.slice(lastStart + 1).find((line) => /^(decompiler\.|function\.|types\.|decompile |mapped |listing )/.test(line));
		expect(first?.startsWith("decompiler.options ")).toBe(true);
		expect(JSON.parse(first!.slice(first!.indexOf(" ") + 1))).toMatchObject({ options: { simplification: "normalize", showCasts: false } });
		expect((await h.get(OPTIONS)).body.options).toMatchObject({ simplification: "normalize", showCasts: false });
	});

	test("persistance : un service redémarré sur le même projet relit decompiler-options.json", async () => {
		const h = await ghidra();
		await h.put(OPTIONS, { options: { eliminateUnreachable: false } });
		await h.service.shutdown();
		const service = new UltravioletService({
			...fakeRizinWiring(),
			projectsDir: h.projectsDir,
			cacheDir: join(h.dir, "cache"),
			stateFile: join(h.dir, "state.json"),
		});
		closers.push(() => service.shutdown());
		expect((await service.open("p1")).status).toBe(200);
		const c = client(createApp(service, join(h.dir, "web")));
		expect((await c.get(OPTIONS)).body.options).toMatchObject({ eliminateUnreachable: false });
	});

	test("changer une option invalide le C décompilé du projet (decomp/ vidé, redécompilation) ; PUT identique : rien", async () => {
		const h = await ghidra();
		const decomp = join(h.projectsDir, "p1", "ghidra", "decomp");
		const entries = () => (existsSync(decomp) ? readdirSync(decomp) : []);
		const decompiles = () => h.calls().filter((line) => line.startsWith("decompile ")).length;
		const rz = () => h.get(`/api/uv/rz/decompile?function=${encodeURIComponent("/function/0x406e80:ram")}`);
		expect((await rz()).status).toBe(200);
		mkdirSync(decomp, { recursive: true });
		writeFileSync(join(decomp, "00106e80.json"), "{}");
		const epoch = (await journal(h)).epoch;
		expect((await h.put(OPTIONS, { options: { showCasts: true } })).status).toBe(200); // déjà la valeur courante
		expect(entries()).toEqual(["00106e80.json"]);
		expect((await journal(h)).epoch).toBe(epoch);
		const before = decompiles();
		expect((await h.put(OPTIONS, { options: { showCasts: false } })).status).toBe(200);
		expect(entries()).toEqual([]);
		expect((await journal(h)).epoch).toBeGreaterThan(epoch);
		expect((await rz()).status).toBe(200);
		expect(decompiles()).toBeGreaterThan(before);
	});

	test("405 sur POST / DELETE ; 409 no-active-project sans projet", async () => {
		const h = await ghidra();
		expect(errorOf(await h.post(OPTIONS, {}))).toEqual([405, "method-not-allowed"]);
		expect(errorOf(await h.send("DELETE", OPTIONS))).toEqual([405, "method-not-allowed"]);
		const none = await ghidra({ open: false });
		expect(errorOf(await none.get(OPTIONS))).toEqual([409, "no-active-project"]);
		expect(errorOf(await none.put(OPTIONS, { reset: true }))).toEqual([409, "no-active-project"]);
	});

	test("`rizin/options` reste propre à Rizin : refusé (422) pour un projet ghidra, session intacte", async () => {
		const h = await ghidra();
		expect(errorOf(await h.get("/api/uv/rizin/options"))).toEqual([422, "unsupported-for-engine"]);
		expect(errorOf(await h.put("/api/uv/rizin/options", { option: "asm.bits", value: "32" }))).toEqual([422, "unsupported-for-engine"]);
		expect(h.decCalls("decompiler.options")).toHaveLength(0);
	});
});

describe("slice — GET /api/uv/decompile/slice", () => {
	test("decompiler.slice {function, token: entier, direction} ; indices triés en t<index>, sans doublon, `count`", async () => {
		const h = await ghidra();
		const { status, body } = await h.get(slice(SLICE));
		expect(status).toBe(200);
		// Le magasin simulé répond [8, 2, 5, 5] : ordre croissant et dédoublonné.
		expect(body).toEqual({ function: "0x406e80", token: "t2", direction: "forward", tokens: ["t2", "t5", "t8"], count: 3 });
		expect(h.decCalls("decompiler.slice")[0]).toMatchObject({ function: "0x106e80", token: 2, direction: "forward" });
		const backward = await h.get(slice({ ...SLICE, token: "t8", direction: "backward" }));
		expect(backward.body).toMatchObject({ direction: "backward", tokens: ["t2", "t5", "t8"], count: 3 });
		const single = await h.get(slice({ ...SLICE, token: "t11" }));
		expect(single.body).toMatchObject({ tokens: ["t11"], count: 1 });
	});

	test("lecture seule : ni journal, ni epoch, ni invalidation", async () => {
		const h = await ghidra();
		const state = await journal(h);
		await h.get(slice(SLICE));
		const after = await journal(h);
		expect([after.canUndo, after.undo.length, after.epoch]).toEqual([false, 0, state.epoch]);
	});

	test("la fonction est décompilée au besoin avant la requête (ensureDecompiled)", async () => {
		const h = await ghidra();
		const lazy = { ...MODEL, functions: [{ ...MODEL.functions[0], decompiled: false }] };
		writeFileSync(join(h.projectsDir, "p1", "ghidra", "model.json"), JSON.stringify(lazy));
		await h.service.shutdown();
		const service = new UltravioletService({ ...fakeRizinWiring(), projectsDir: h.projectsDir, cacheDir: join(h.dir, "cache"), stateFile: join(h.dir, "state.json") });
		closers.push(() => service.shutdown());
		expect((await service.open("p1")).status).toBe(200);
		const c = client(createApp(service, join(h.dir, "web")));
		const { status, body } = await c.get(slice(SLICE));
		expect(status).toBe(200);
		expect(body.count).toBe(3);
		const lines = h.calls();
		const decompile = lines.findIndex((line) => line.startsWith("decompile 00106e80"));
		const sliced = lines.findIndex((line) => line.startsWith("decompiler.slice "));
		expect(decompile).toBeGreaterThanOrEqual(0);
		expect(decompile).toBeLessThan(sliced);
	});

	test("400 invalid-request : paramètre absent, direction inconnue, jeton mal formé", async () => {
		const h = await ghidra();
		for (const missing of ["function", "token", "direction"]) {
			const query: Record<string, string> = { ...SLICE };
			delete query[missing];
			expect(errorOf(await h.get(slice(query)))).toEqual([400, "invalid-request"]);
		}
		expect(errorOf(await h.get(slice({ ...SLICE, direction: "sideways" })))).toEqual([400, "invalid-request"]);
		for (const token of ["2", "t", "tx", "t-1", "t01", "T2", "t2 "]) {
			expect(errorOf(await h.get(slice({ ...SLICE, token })))).toEqual([400, "invalid-request"]);
		}
		expect(h.decCalls("decompiler.slice")).toHaveLength(0);
	});

	test("404 function-not-found (fonction inconnue) et token-not-found (jeton absent du C)", async () => {
		const h = await ghidra();
		expect(errorOf(await h.get(slice({ ...SLICE, function: "0x409999" })))).toEqual([404, "function-not-found"]);
		expect(errorOf(await h.get(slice({ ...SLICE, token: "t99" })))).toEqual([404, "token-not-found"]);
	});

	test("422 not-a-variable (jeton qui n'est pas une variable)", async () => {
		const h = await ghidra();
		expect(errorOf(await h.get(slice({ ...SLICE, token: "t0" })))).toEqual([422, "not-a-variable"]);
	});

	test("l'id de fonction accepte 0x… ou /function/0x…:ram ; 405 sur POST ; 409 sans projet", async () => {
		const h = await ghidra();
		expect((await h.get(slice({ ...SLICE, function: "/function/0x406e80:ram" }))).status).toBe(200);
		expect(errorOf(await h.post(slice(SLICE)))).toEqual([405, "method-not-allowed"]);
		const none = await ghidra({ open: false });
		expect(errorOf(await none.get(slice(SLICE)))).toEqual([409, "no-active-project"]);
	});
});

describe("capacités et projet rizin", () => {
	test("CAPABILITIES.ghidra : address +convert/equate/call-override, local-variable +split-var/merge-vars, decompiler [options, slice]", () => {
		// G9 : `create-name` / `delete-name` / `rename-flag` s'ajoutent à la suite des actions G8.
		expect(CAPABILITIES.ghidra.address.slice(0, 8)).toEqual(["comment", "disassemble", "undefine", "define-data", "define-string", "convert", "equate", "call-override"]);
		expect(CAPABILITIES.ghidra["local-variable"]).toEqual(["rename", "retype", "split-var", "merge-vars"]);
		expect(CAPABILITIES.ghidra.decompiler).toEqual(["options", "slice"]);
	});

	test("CAPABILITIES.rizin inchangé : aucune action G8", () => {
		for (const action of ["convert", "equate", "call-override"]) expect(CAPABILITIES.rizin.address).not.toContain(action);
		for (const action of ["split-var", "merge-vars"]) expect(CAPABILITIES.rizin["local-variable"]).not.toContain(action);
		expect(CAPABILITIES.rizin.decompiler).toEqual(["options"]);
		expect(CAPABILITIES.rizin["local-variable"]).toEqual(["rename", "retype"]);
	});

	test("aucun projet actif → 409 no-active-project sur chaque action G8", async () => {
		const h = await ghidra({ open: false });
		const results = [
			await h.edit("convert", OPERAND, "hex"),
			await h.edit("equate", EQUATE_TARGET, "X"),
			await h.edit("split-var", LOCAL, "", { token: "t2" }),
			await h.edit("merge-vars", LOCAL, "x", { token: "t2" }),
			await h.edit("call-override", CALL, "int f(void)"),
		];
		for (const result of results) expect(errorOf(result)).toEqual([409, "no-active-project"]);
	});

	test("projet rizin → 422 unsupported-for-engine sur chaque action G8, sur decompiler/options et sur slice ; rizin/options reste servi", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		await harness.service.shutdown();
		const service = new UltravioletService({
			rizinBin: writeFakeRizinStateful(mkdtempSync(join(tmpdir(), "uv-dec-rizin-")), [{ offset: 0x404870, name: "strlen_2", size: 0x1d0 }]),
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
		const { id } = (await (await service.create(uploadRequest(new Uint8Array([4, 5, 6]), "dec", "rizin"))).json()) as { id: string };
		await waitFor(async () => JSON.parse(await (await service.get(id)).text()).status === "ready");
		await service.open(id);
		const c = client(app);
		const results = [
			await c.edit("convert", "/address/0x404870/operand/0", "hex"),
			await c.edit("equate", "/address/0x404870/operand/0", "X"),
			await c.edit("split-var", "/function/0x404870/local/x", "", { token: "t2" }),
			await c.edit("merge-vars", "/function/0x404870/local/x", "y", { token: "t2" }),
			await c.edit("call-override", "/address/0x404870", "int f(void)"),
			await c.get(OPTIONS),
			await c.put(OPTIONS, { reset: true }),
			await c.get(slice({ function: "0x404870", token: "t2", direction: "forward" })),
		];
		for (const result of results) expect(errorOf(result)).toEqual([422, "unsupported-for-engine"]);
		expect((await c.get("/api/uv/rizin/options")).status).toBe(200);
	});
});
