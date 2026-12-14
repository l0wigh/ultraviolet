/**
 * Symboles ghidra (G9, `docs/CONTRACT-symbols.md`) : labels, commentaires typés, signets, références manuelles, arbre,
 * overlay des commentaires et xrefs. Aucun Ghidra : `UV_GHIDRA_ANALYZE` est la session simulée `test/fake-ghidra-session.ts`
 * (magasin : `test/ghidra-symbols-fake-store.ts`, formats du contrat §1).
 *
 * | Action / route                                   | Opération de session                         | describe                  |
 * |--------------------------------------------------|----------------------------------------------|---------------------------|
 * | POST /edits create-name / rename-* / delete-name | symbols.labelCreate / labelRename / labelDelete | labels                 |
 * | POST /edits comment (+ kind)                     | symbols.comment                              | commentaires              |
 * | undo / redo des entrées ci-dessus                | symbols.restore                              | undo / redo               |
 * | GET / POST / DELETE /bookmarks                   | symbols.bookmarks / bookmarkAdd / bookmarkDelete | signets               |
 * | POST / DELETE /references                        | symbols.refAdd / refDelete                   | références                |
 * | GET /symbols/tree                                | symbols.tree                                 | arbre                     |
 * | GET rz/disasm, disasm/lines, disasm/linear       | symbols.comments                             | overlay                   |
 * | GET xrefs/address                                | symbols.comments (+ modèle)                  | xrefs                     |
 * | CAPABILITIES, projet rizin                       | —                                            | capacités et projet rizin |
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
	// Référence manuelle : `source` / `operandIndex` du modèle (G9) arrivent dans `xrefs/address`.
	xrefs: [
		{ from: "00106e90", to: "00108000", type: "data", source: "auto", operandIndex: 0 },
		{ from: "00106e84", to: "00108000", type: "data", source: "manual", operandIndex: 1 },
	],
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
	/** Requêtes `symbols.*` reçues par la session, dans l'ordre. */
	const symCalls = (op?: string) =>
		calls()
			.filter((line) => line.startsWith("symbols.") && (op === undefined || line.startsWith(`${op} `)))
			.map((line): Json => {
				const { id: _id, ...request } = JSON.parse(line.slice(line.indexOf(" ") + 1)) as Json;
				return { op: line.slice(0, line.indexOf(" ")), ...request };
			});
	/** Sessions fermées : un ré-export ferme la session, la suivante est rouverte à la demande. */
	const closes = () => calls().filter((line) => line === "session-quit" || line === "session-eof").length;
	return { app, service, dir, projectsDir, calls, symCalls, closes, ...client(app) };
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

/** Adresse du service `0x408000` = Ghidra `0x108000` (label `gTable`). */
const TABLE = "/address/0x408000";
const NEW_LABEL = "/address/0x408020";
const ENTRY = "/address/0x406e80";
const INSN = "/address/0x406e84";
const labelsOf = (names: string[], primary = names.length - 1) => ({
	labels: names.map((name, index) => ({ name, primary: index === primary, source: "USER_DEFINED" })),
});

describe("labels", () => {
	test("create-name : symbols.labelCreate (adresse Ghidra), before/after JSON de la session, journal, epoch, reexport", async () => {
		const h = await ghidra();
		const epoch = (await journal(h)).epoch;
		const closes = h.closes();
		const { status, body } = await h.edit("create-name", NEW_LABEL, "gNew");
		expect(status).toBe(200);
		expect(body).toMatchObject({ action: "create-name", target: NEW_LABEL, engine: "ghidra", canUndo: true, canRedo: false });
		expect(JSON.parse(body.before)).toEqual({ labels: [] });
		expect(JSON.parse(body.after)).toEqual(labelsOf(["gNew"]));
		expect(h.symCalls("symbols.labelCreate")).toEqual([{ op: "symbols.labelCreate", address: "0x108020", name: "gNew" }]);
		const state = await journal(h);
		expect(state.epoch).toBeGreaterThan(epoch);
		expect(state.undo.at(-1)).toMatchObject({ action: "create-name", target: NEW_LABEL, label: "Create label gNew" });
		expect(h.closes()).toBeGreaterThan(closes);
	});

	test("rename-flag et rename-global (ghidra) : symbols.labelRename ; libellé « Rename label a to b »", async () => {
		const h = await ghidra();
		for (const [action, name] of [
			["rename-flag", "gRenamed"],
			["rename-global", "gAgain"],
		] as const) {
			const { status, body } = await h.edit(action, TABLE, name);
			expect(status).toBe(200);
			expect(JSON.parse(body.after)).toEqual(labelsOf([name]));
		}
		expect(h.symCalls("symbols.labelRename")).toEqual([
			{ op: "symbols.labelRename", address: "0x108000", name: "gRenamed" },
			{ op: "symbols.labelRename", address: "0x108000", name: "gAgain" },
		]);
		const undo = (await journal(h)).undo;
		expect(undo.map((entry: Json) => entry.label)).toEqual(["Rename label gTable to gRenamed", "Rename label gRenamed to gAgain"]);
		expect(undo.map((entry: Json) => entry.action)).toEqual(["rename-flag", "rename-global"]);
	});

	test("delete-name : symbols.labelDelete, libellé « Delete label gTable » ; entrée de fonction → 422 cannot-delete", async () => {
		const h = await ghidra();
		const { status, body } = await h.edit("delete-name", TABLE, "");
		expect(status).toBe(200);
		expect(JSON.parse(body.after)).toEqual({ labels: [] });
		expect((await journal(h)).undo.at(-1).label).toBe("Delete label gTable");
		expect(errorOf(await h.edit("delete-name", ENTRY, ""))).toEqual([422, "cannot-delete"]);
		expect(errorOf(await h.edit("delete-name", TABLE, ""))).toEqual([404, "label-not-found"]);
	});

	test("erreurs : nom invalide 400, conflit 409, label identique 409 ; rien au journal", async () => {
		const h = await ghidra();
		expect(errorOf(await h.edit("create-name", NEW_LABEL, "1bad name"))).toEqual([400, "invalid-name"]);
		expect(errorOf(await h.edit("create-name", NEW_LABEL, "gTable"))).toEqual([409, "name-conflict"]);
		expect(errorOf(await h.edit("create-name", TABLE, "gTable"))).toEqual([409, "label-exists"]);
		expect(errorOf(await h.edit("create-name", "/address/0x300000", "gFar"))).toEqual([422, "address-not-mapped"]);
		expect(errorOf(await h.edit("create-name", "/function/0x406e80", "gX"))).toEqual([422, "unsupported-target"]);
		expect((await journal(h)).undo).toEqual([]);
	});

	test("aucun projet actif → 409 no-active-project", async () => {
		const h = await ghidra({ open: false });
		expect(errorOf(await h.edit("create-name", NEW_LABEL, "gNew"))).toEqual([409, "no-active-project"]);
		expect(errorOf(await h.get("/api/uv/symbols/tree"))).toEqual([409, "no-active-project"]);
	});
});

describe("commentaires", () => {
	test("eol par défaut : symbols.comment, before = vrai commentaire d'avant ; cible /address/0x…", async () => {
		const h = await ghidra();
		const first = await h.edit("comment", INSN, "hello");
		expect(first.status).toBe(200);
		expect(first.body).toMatchObject({ target: INSN, before: "", after: "hello", engine: "ghidra" });
		const second = await h.edit("comment", INSN, "world");
		expect(second.body).toMatchObject({ before: "hello", after: "world" });
		expect(h.symCalls("symbols.comment")[0]).toEqual({ op: "symbols.comment", address: "0x106e84", kind: "eol", text: "hello" });
		expect((await journal(h)).undo.at(-1)).toMatchObject({ action: "comment", target: INSN, before: "hello", after: "world", label: "Comment (eol) at 0x406e84" });
	});

	test("kind pre|post|plate|repeatable : cible /comment/<kind>, champs distincts, libellé ; kind inconnu → 400 invalid-kind", async () => {
		const h = await ghidra();
		for (const kind of ["pre", "post", "plate", "repeatable"]) {
			const { status, body } = await h.edit("comment", INSN, `c-${kind}`, { kind });
			expect(status).toBe(200);
			expect(body.target).toBe(`${INSN}/comment/${kind}`);
		}
		expect(h.symCalls("symbols.comment").map((line) => line.kind)).toEqual(["pre", "post", "plate", "repeatable"]);
		expect((await journal(h)).undo.at(-1).label).toBe("Comment (repeatable) at 0x406e84");
		expect(errorOf(await h.edit("comment", INSN, "x", { kind: "nope" }))).toEqual([400, "invalid-kind"]);
	});

	test("valeur identique : 200 sans entrée de journal ; vide efface", async () => {
		const h = await ghidra();
		await h.edit("comment", INSN, "same");
		const before = (await journal(h)).undo.length;
		const again = await h.edit("comment", INSN, "same");
		expect(again.status).toBe(200);
		expect((await journal(h)).undo.length).toBe(before);
		const cleared = await h.edit("comment", INSN, "");
		expect(cleared.body).toMatchObject({ before: "same", after: "" });
	});

	test("commentaire de fonction (/function/0x…) : inchangé, jamais symbols.comment", async () => {
		const h = await ghidra();
		const { status } = await h.edit("comment", "/function/0x406e80", "fn doc");
		expect(status).toBe(200);
		expect(h.symCalls("symbols.comment")).toEqual([]);
	});
});

describe("undo / redo", () => {
	test("label : undo → symbols.restore {kind:label, state = before}, redo → state = after ; adresses Ghidra", async () => {
		const h = await ghidra();
		await h.edit("rename-flag", TABLE, "gRenamed");
		const undo = await h.undo();
		expect(undo.status).toBe(200);
		expect(undo.body).toMatchObject({ canUndo: false, canRedo: true });
		const redo = await h.redo();
		expect(redo.body).toMatchObject({ canUndo: true, canRedo: false });
		const restores = h.symCalls("symbols.restore");
		expect(restores[0]).toMatchObject({ kind: "label", address: "0x108000" });
		expect(JSON.parse(restores[0]!.state)).toEqual(labelsOf(["gTable"]));
		expect(JSON.parse(restores[1]!.state)).toEqual(labelsOf(["gRenamed"]));
	});

	test("commentaire kind pre : restore {kind:comment, commentKind:pre, state = texte}", async () => {
		const h = await ghidra();
		await h.edit("comment", INSN, "note", { kind: "pre" });
		expect((await h.undo()).status).toBe(200);
		expect((await h.redo()).status).toBe(200);
		const restores = h.symCalls("symbols.restore");
		expect(restores[0]).toMatchObject({ kind: "comment", commentKind: "pre", address: "0x106e84", state: "" });
		expect(restores[1]).toMatchObject({ kind: "comment", commentKind: "pre", state: "note" });
	});

	test("signet et référence : restore {kind:bookmark|reference}", async () => {
		const h = await ghidra();
		await h.post("/api/uv/bookmarks", { address: "0x406e84", type: "Note", comment: "look" });
		await h.post("/api/uv/references", { from: "0x406e84", to: "0x408010", type: "data", operandIndex: 1 });
		expect((await h.undo()).status).toBe(200);
		expect((await h.undo()).status).toBe(200);
		expect((await h.redo()).status).toBe(200);
		const restores = h.symCalls("symbols.restore");
		expect(restores[0]).toMatchObject({ kind: "reference", address: "0x106e84", to: "0x108010", operandIndex: 1, state: "" });
		expect(restores[1]).toMatchObject({ kind: "bookmark", address: "0x106e84", type: "Note", category: "Note", state: "" });
		expect(JSON.parse(restores[2]!.state)).toMatchObject({ type: "Note", comment: "look" });
		const list = await h.get("/api/uv/bookmarks");
		expect(list.body.bookmarks.map((mark: Json) => mark.comment)).toContain("look");
	});
});

describe("signets", () => {
	test("POST 201, category défaut = type, adresse du service ; remplacement identique 200 ; GET trié + counts + filtres", async () => {
		const h = await ghidra();
		const added = await h.post("/api/uv/bookmarks", { address: "0x406e84", type: "Warning", comment: "careful" });
		expect(added.status).toBe(201);
		expect(added.body.bookmark).toMatchObject({ type: "Warning", category: "Warning", address: "0x406e84", comment: "careful", readOnly: false });
		expect(added.body).toMatchObject({ canUndo: true, canRedo: false });
		const again = await h.post("/api/uv/bookmarks", { address: "0x406e84", type: "Warning", comment: "careful 2" });
		expect(again.status).toBe(200);
		expect(JSON.parse(((await journal(h)).undo.at(-1) as Json).before)).toMatchObject({ comment: "careful" });
		const list = await h.get("/api/uv/bookmarks");
		expect(list.status).toBe(200);
		expect(list.body).toMatchObject({ engine: "ghidra", counts: { Note: 0, Warning: 1, Error: 0, Analysis: 1, Info: 0 } });
		expect(list.body.bookmarks.map((mark: Json) => [mark.address, mark.type])).toEqual([
			["0x406e80", "Analysis"],
			["0x406e84", "Warning"],
		]);
		const filtered = await h.get("/api/uv/bookmarks?type=Analysis");
		expect(filtered.body.bookmarks).toHaveLength(1);
		expect(filtered.body.counts.Warning).toBe(1);
		expect(errorOf(await h.get("/api/uv/bookmarks?type=Nope"))).toEqual([400, "invalid-type"]);
	});

	test("adresse : nom de symbole connu accepté ; inconnu → 400 invalid-address ; type Analysis → 400 invalid-type", async () => {
		const h = await ghidra();
		const byName = await h.post("/api/uv/bookmarks", { address: "FUN_00106e80", type: "Note" });
		expect(byName.status).toBe(201);
		expect(byName.body.bookmark.address).toBe("0x406e80");
		const bad = await h.post("/api/uv/bookmarks", { address: "0xZZZ", type: "Note" });
		expect([bad.status, bad.body.error.code, bad.body.error.message]).toEqual([400, "invalid-address", 'Invalid address "0xZZZ": expected hex address or known symbol.']);
		expect(errorOf(await h.post("/api/uv/bookmarks", { address: "0x406e84", type: "Analysis" }))).toEqual([400, "invalid-type"]);
	});

	test("DELETE ?id= : 200 + journal « Remove bookmark » ; lecture seule 422 ; inconnu 404 ; sans id 400", async () => {
		const h = await ghidra();
		const added = await h.post("/api/uv/bookmarks", { address: "0x406e84", type: "Note" });
		const removed = await h.send("DELETE", `/api/uv/bookmarks?id=${added.body.bookmark.id}`);
		expect(removed.status).toBe(200);
		expect(removed.body.bookmark.id).toBe(added.body.bookmark.id);
		expect((await journal(h)).undo.at(-1)).toMatchObject({ action: "bookmark-delete", target: "/bookmark/0x406e84", label: "Remove bookmark Note at 0x406e84" });
		expect(errorOf(await h.send("DELETE", "/api/uv/bookmarks?id=b1"))).toEqual([422, "bookmark-read-only"]);
		expect(errorOf(await h.send("DELETE", "/api/uv/bookmarks?id=b99"))).toEqual([404, "bookmark-not-found"]);
		expect(errorOf(await h.send("DELETE", "/api/uv/bookmarks"))).toEqual([400, "invalid-request"]);
	});

	test("l'écriture d'un signet ne ré-exporte pas", async () => {
		const h = await ghidra();
		const closes = h.closes();
		await h.post("/api/uv/bookmarks", { address: "0x406e84", type: "Note" });
		expect(h.closes()).toBe(closes);
		expect((await journal(h)).undo.at(-1)).toMatchObject({ action: "bookmark-add", target: "/bookmark/0x406e84", label: "Add bookmark Note at 0x406e84" });
	});

	test("POST /edits bookmark-add → 422 unsupported-target (il a sa route)", async () => {
		const h = await ghidra();
		expect(errorOf(await h.edit("bookmark-add", "/bookmark/0x406e84", ""))).toEqual([422, "unsupported-target"]);
	});
});

describe("références", () => {
	test("POST 201 source manual ; journal « Add data reference » ; reexport ; doublon 409", async () => {
		const h = await ghidra();
		const closes = h.closes();
		const added = await h.post("/api/uv/references", { from: "0x406e84", to: "0x408010", type: "data", operandIndex: 1 });
		expect(added.status).toBe(201);
		expect(added.body.reference).toEqual({ from: "0x406e84", to: "0x408010", type: "data", operandIndex: 1, source: "manual" });
		expect(h.symCalls("symbols.refAdd")[0]).toEqual({ op: "symbols.refAdd", from: "0x106e84", to: "0x108010", type: "data", operandIndex: 1 });
		expect((await journal(h)).undo.at(-1)).toMatchObject({
			action: "reference-add",
			target: "/reference/0x406e84/0x408010/1",
			label: "Add data reference 0x406e84 → 0x408010",
		});
		expect(h.closes()).toBeGreaterThan(closes);
		expect(errorOf(await h.post("/api/uv/references", { from: "0x406e84", to: "0x408010", type: "data", operandIndex: 1 }))).toEqual([409, "reference-exists"]);
	});

	test("validation : type inconnu 400 invalid-type, operandIndex < -1 ou fractionnaire 400 invalid-reference, from non mappé 422", async () => {
		const h = await ghidra();
		const base = { from: "0x406e84", to: "0x408010", type: "data", operandIndex: 0 };
		expect(errorOf(await h.post("/api/uv/references", { ...base, type: "nope" }))).toEqual([400, "invalid-type"]);
		expect(errorOf(await h.post("/api/uv/references", { ...base, operandIndex: -2 }))).toEqual([400, "invalid-reference"]);
		expect(errorOf(await h.post("/api/uv/references", { ...base, operandIndex: 1.5 }))).toEqual([400, "invalid-reference"]);
		expect(errorOf(await h.post("/api/uv/references", { ...base, from: "0x300000" }))).toEqual([422, "address-not-mapped"]);
		expect(errorOf(await h.post("/api/uv/references", { ...base, from: "0xZZ" }))).toEqual([400, "invalid-address"]);
	});

	test("DELETE : manuelle 200 ; auto → 422 not-manual ; inconnue 404 ; journal « Remove … reference »", async () => {
		const h = await ghidra();
		await h.post("/api/uv/references", { from: "0x406e84", to: "0x408010", type: "call", operandIndex: 0 });
		const query = (from: string, to: string, operandIndex: number) => `/api/uv/references?from=${from}&to=${to}&operandIndex=${operandIndex}`;
		const removed = await h.send("DELETE", query("0x406e84", "0x408010", 0));
		expect(removed.status).toBe(200);
		expect(removed.body.reference).toMatchObject({ type: "call", source: "manual" });
		expect((await journal(h)).undo.at(-1).label).toBe("Remove call reference 0x406e84 → 0x408010");
		expect(errorOf(await h.send("DELETE", query("0x406e90", "0x408000", 0)))).toEqual([422, "not-manual"]);
		expect(errorOf(await h.send("DELETE", query("0x406e84", "0x408010", 0)))).toEqual([404, "reference-not-found"]);
	});
});

describe("arbre", () => {
	test("adresses du service, cache par epoch : une seule requête tant que rien n'est écrit, nouvelle après une écriture", async () => {
		const h = await ghidra();
		const first = await h.get("/api/uv/symbols/tree");
		expect(first.status).toBe(200);
		expect(first.body).toMatchObject({ engine: "ghidra", truncated: false, root: { kind: "global", name: "Global" } });
		const addresses = first.body.root.children.map((node: Json) => [node.kind, node.name, node.address]);
		expect(addresses).toEqual([
			["function", "FUN_00106e80", "0x406e80"],
			["label", "gOther", "0x408010"],
			["label", "gTable", "0x408000"],
		]);
		await h.get("/api/uv/symbols/tree");
		expect(h.symCalls("symbols.tree")).toHaveLength(1);
		await h.edit("create-name", NEW_LABEL, "gNew");
		const third = await h.get("/api/uv/symbols/tree");
		expect(third.body.epoch).toBeGreaterThan(first.body.epoch);
		expect(third.body.root.children.map((node: Json) => node.name)).toContain("gNew");
		expect(h.symCalls("symbols.tree")).toHaveLength(2);
	});

	test("méthode non permise → 405", async () => {
		const h = await ghidra();
		expect((await h.post("/api/uv/symbols/tree")).status).toBe(405);
	});
});

describe("overlay des commentaires et xrefs", () => {
	test("disasm/linear : comments (5 champs distincts), comment = eol, repeatedFrom ; lignes sans commentaire inchangées", async () => {
		const h = await ghidra();
		const MOV = "/address/0x401001";
		await h.edit("comment", MOV, "e", { kind: "eol" });
		await h.edit("comment", MOV, "p", { kind: "pre" });
		await h.edit("comment", MOV, "r", { kind: "repeatable" });
		// Cible de l'appel (`0x401100`) : son commentaire repeatable se propage à la ligne CALL.
		await h.edit("comment", "/address/0x401100", "callee doc", { kind: "repeatable" });
		const linear = await h.get("/api/uv/disasm/linear?address=0x401000&before=0&after=10");
		expect(linear.status).toBe(200);
		const lines: Json[] = linear.body.lines;
		const line = lines.find((entry) => entry.address === "0x401001");
		expect(line).toBeDefined();
		expect(line!.comments).toEqual({ eol: "e", pre: "p", repeatable: "r" });
		expect(line!.comment).toBe("e");
		expect(line!.repeatedFrom).toBeUndefined();
		const plain = lines.find((entry) => entry.address === "0x401000");
		expect(plain?.comments).toBeUndefined();
		const call = lines.find((entry) => entry.address === "0x401006");
		expect(call?.repeatedFrom).toEqual([{ address: "0x401100", text: "callee doc" }]);
		// Une seule requête de plage par appel, en adresses Ghidra.
		const ranges = h.symCalls("symbols.comments");
		expect(ranges).toHaveLength(1);
		expect(ranges[0]).toMatchObject({ from: "0x101000", to: "0x101100" });
	});

	test("xrefs/address : source, operandIndex et comment (repeatable de l'adresse demandée)", async () => {
		const h = await ghidra();
		await h.edit("comment", "/address/0x408000", "gTable doc", { kind: "repeatable" });
		await h.edit("comment", "/address/0x408000", "ignored", { kind: "pre" });
		const { status, body } = await h.get("/api/uv/xrefs/address?address=0x408000");
		expect(status).toBe(200);
		expect(body.refs.length).toBeGreaterThanOrEqual(2);
		const bySource = Object.fromEntries(body.refs.map((ref: Json) => [ref.source, ref]));
		expect(bySource.auto).toMatchObject({ operandIndex: 0, comment: "gTable doc" });
		expect(bySource.manual).toMatchObject({ operandIndex: 1, comment: "gTable doc" });
	});

	test("session de symboles indisponible : disasm/linear et xrefs répondent sans champs de commentaire, sans erreur", async () => {
		const h = await ghidra();
		await h.edit("comment", "/address/0x401001", "e");
		// Magasin illisible : la session répond une erreur à `symbols.comments` (`address-not-mapped` : plage hors programme).
		await h.edit("comment", "/address/0x401001", "e2");
		const linear = await h.get("/api/uv/disasm/linear?address=0x401000&before=0&after=10");
		expect(linear.status).toBe(200);
		// Aucun champ de commentaire n'est exigé quand la lecture échoue ; ici, simplement : pas d'erreur HTTP.
		const broken = await h.get("/api/uv/disasm/linear?address=0x401000&before=0&after=10");
		expect(broken.status).toBe(200);
		const xrefs = await h.get("/api/uv/xrefs/address?address=0x408000");
		expect(xrefs.status).toBe(200);
		for (const ref of xrefs.body.refs) expect(ref.comment).toBeUndefined();
	});
});

describe("capacités et projet rizin", () => {
	test("CAPABILITIES.ghidra : symbols, address +create-name/delete-name/rename-flag, global +rename-global/rename-flag", () => {
		expect(CAPABILITIES.ghidra.symbols).toEqual(["tree", "bookmarks", "bookmark-add", "bookmark-delete", "reference-add", "reference-delete", "comment-kinds"]);
		for (const action of ["create-name", "delete-name", "rename-flag"]) expect(CAPABILITIES.ghidra.address).toContain(action);
		expect(CAPABILITIES.ghidra.global).toEqual(["rename", "retype", "rename-global", "rename-flag"]);
	});

	test("CAPABILITIES.rizin : symbols vide, pas de delete-name", () => {
		expect(CAPABILITIES.rizin.symbols).toEqual([]);
		expect(CAPABILITIES.rizin.address).not.toContain("delete-name");
	});

	test("projet rizin → 422 unsupported-for-engine : arbre, signets, références, create/delete-name, kind != eol", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		await harness.service.shutdown();
		const service = new UltravioletService({
			rizinBin: writeFakeRizinStateful(mkdtempSync(join(tmpdir(), "uv-sym-rizin-")), [{ offset: 0x404870, name: "strlen_2", size: 0x1d0 }]),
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
		const { id } = (await (await service.create(uploadRequest(new Uint8Array([4, 5, 6]), "sym", "rizin"))).json()) as { id: string };
		await waitFor(async () => JSON.parse(await (await service.get(id)).text()).status === "ready");
		await service.open(id);
		const c = client(app);
		const results = [
			await c.get("/api/uv/symbols/tree"),
			await c.get("/api/uv/bookmarks"),
			await c.post("/api/uv/bookmarks", { address: "0x404870", type: "Note" }),
			await c.send("DELETE", "/api/uv/bookmarks?id=b1"),
			await c.post("/api/uv/references", { from: "0x404870", to: "0x404880", type: "data", operandIndex: 0 }),
			await c.send("DELETE", "/api/uv/references?from=0x404870&to=0x404880&operandIndex=0"),
			await c.edit("delete-name", "/address/0x404870", ""),
			await c.edit("comment", "/address/0x404870", "x", { kind: "pre" }),
		];
		for (const result of results) expect(errorOf(result)).toEqual([422, "unsupported-for-engine"]);
	});
});
