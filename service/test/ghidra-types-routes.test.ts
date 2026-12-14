/**
 * Data Type Manager ghidra (G6, `docs/CONTRACT-types.md`) : les 8 routes `/api/uv/types…`, le journal
 * undo/redo des types et la compatibilité `POST /api/uv/edits`. Aucun Ghidra : `UV_GHIDRA_ANALYZE` est la
 * session simulée `test/fake-ghidra-session.ts` (magasin de types : `test/ghidra-types-fake-store.ts`).
 *
 * Table route → opération de session → describe (un test par ligne de la table du contrat) :
 *
 * | Route                                  | Opération de session            | describe                                  |
 * |----------------------------------------|---------------------------------|-------------------------------------------|
 * | GET /api/uv/types                      | types.list                      | GET /api/uv/types                          |
 * | GET /api/uv/types/<path>               | types.get                       | GET /api/uv/types/<path>                   |
 * | POST /api/uv/types                     | types.define                    | POST /api/uv/types                         |
 * | DELETE /api/uv/types/<path>            | types.delete                    | DELETE /api/uv/types/<path>                |
 * | POST /api/uv/types/apply               | types.apply                     | POST /api/uv/types/apply                   |
 * | POST /api/uv/types/auto-struct         | types.autoStruct                | POST /api/uv/types/auto-struct             |
 * | POST /api/uv/types/parse-header        | types.parseHeader               | POST /api/uv/types/parse-header            |
 * | GET /api/uv/types/archives             | types.archive {action:"list"}   | GET /api/uv/types/archives                 |
 * | POST /api/uv/types/archives/apply      | types.archive {action:"apply"}  | POST /api/uv/types/archives/apply          |
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";
import { fakeRizinWiring, makeHarness, uploadRequest, waitFor, writeFakeRizinStateful } from "./helpers";

type App = ReturnType<typeof createApp>;
type Json = Record<string, any>;

const cleanup: string[] = [];
const closers: Array<() => Promise<void>> = [];
const savedEnv = { session: process.env.UV_GHIDRA_SESSION, analyze: process.env.UV_GHIDRA_ANALYZE };

beforeEach(() => {
	process.env.UV_GHIDRA_SESSION = "1"; // le préchargement de test le désactive : ici on le veut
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

/** Service + application sur un projet ghidra `p1` ouvert (ou non, `open: false`) servi par la session simulée. */
async function ghidra(options: { open?: boolean } = {}) {
	const dir = mkdtempSync(join(tmpdir(), "uv-types-svc-"));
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
	/** Requêtes `types.*` reçues par la session, dans l'ordre. */
	const typeCalls = () => calls().filter((line) => line.startsWith("types.")).map((line) => JSON.parse(line.slice(line.indexOf(" ") + 1)) as Json);
	return { app, service, dir, typeCalls, ...client(app) };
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
		del: (path: string) => send("DELETE", path),
		send,
		undo: () => send("POST", "/api/uv/edits/undo"),
		redo: () => send("POST", "/api/uv/edits/redo"),
	};
}

const CTX = "struct ctx_t { int a; char b; };";
const paths = (body: Json) => (body.types as Array<{ path: string }>).map((type) => type.path);

describe("GET /api/uv/types", () => {
	test("types.list : la vraie liste (name, kind, size + path, category, archive) et les catégories", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX });
		const { status, body } = await h.get("/api/uv/types");
		expect(status).toBe(200);
		expect(body.engine).toBe("ghidra");
		const ctx = body.types.find((type: Json) => type.name === "ctx_t");
		expect(ctx).toMatchObject({ name: "ctx_t", kind: "struct", size: 5, path: "/ctx_t", category: "/", archive: "program" });
		expect(body.types.find((type: Json) => type.name === "int")).toMatchObject({ kind: "primitive", size: 4, archive: "BuiltInTypes" });
		expect(body.categories).toContain("/");
		expect(typeof body.epoch).toBe("number");
	});

	test("types.list : les filtres category, q et kind sont transmis à la session", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX });
		await h.post("/api/uv/types", { declaration: "enum color { RED, GREEN };", category: "/ui" });
		const byKind = await h.get("/api/uv/types?kind=enum");
		expect(paths(byKind.body)).toEqual(["/ui/color"]);
		const byQuery = await h.get("/api/uv/types?q=CTX");
		expect(paths(byQuery.body)).toEqual(["/ctx_t"]);
		const byCategory = await h.get("/api/uv/types?category=/ui");
		expect(paths(byCategory.body)).toEqual(["/ui/color"]);
		expect(byCategory.body.categories).toContain("/ui");
		expect(h.typeCalls().filter((request) => request.op === "types.list").at(-1)).toMatchObject({ category: "/ui" });
	});
});

describe("GET /api/uv/types/<path>", () => {
	test("types.get : le détail d'un type du programme (chemin à plusieurs segments)", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX, category: "/net/proto" });
		const { status, body } = await h.get("/api/uv/types/net/proto/ctx_t");
		expect(status).toBe(200);
		expect(body).toMatchObject({ name: "ctx_t", kind: "struct", path: "/net/proto/ctx_t", category: "/net/proto" });
		expect(body.members.map((member: Json) => member.name)).toEqual(["a", "b"]);
		expect(h.typeCalls().at(-1)).toMatchObject({ op: "types.get", path: "/net/proto/ctx_t" });
	});

	test("types.get : segments passés par encodeURIComponent, décodés avant la session", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX, category: "/my types" });
		const { status, body } = await h.get(`/api/uv/types/${encodeURIComponent("my types")}/ctx_t`);
		expect(status).toBe(200);
		expect(body.path).toBe("/my types/ctx_t");
	});

	test("types.get : 404 type-not-found", async () => {
		const h = await ghidra();
		const { status, body } = await h.get("/api/uv/types/nope");
		expect(status).toBe(404);
		expect(body.error.code).toBe("type-not-found");
	});

	test("segments réservés : une méthode inadaptée répond 405, un sous-chemin inconnu 404", async () => {
		const h = await ghidra();
		expect((await h.get("/api/uv/types/apply")).status).toBe(405);
		expect((await h.post("/api/uv/types/archives")).status).toBe(405);
		expect((await h.send("PUT", "/api/uv/types/ctx_t", {})).status).toBe(405);
		expect((await h.get("/api/uv/types/archives/zz")).status).toBe(404);
		expect((await h.get("/api/uv/types/parse-header")).status).toBe(405);
	});
});

describe("POST /api/uv/types", () => {
	test("types.define : crée un type, entrée de journal « Create type », epoch qui augmente", async () => {
		const h = await ghidra();
		const before = (await h.get("/api/uv/types")).body.epoch as number;
		const { status, body } = await h.post("/api/uv/types", { declaration: CTX });
		expect(status).toBe(200);
		expect(paths(body)).toEqual(["/ctx_t"]);
		expect(body.replaced).toEqual([]);
		expect(body).toMatchObject({ canUndo: true, canRedo: false, engine: "ghidra" });
		expect(body.epoch).toBeGreaterThan(before);
		expect(body.undo.at(-1)).toMatchObject({ action: "create-type", target: "/type/ctx_t", label: "Create type ctx_t" });
		expect(h.typeCalls().find((request) => request.op === "types.define")).toMatchObject({ declaration: CTX, replace: true, category: "/" });
	});

	test("types.define : un type de même nom est remplacé (journal « Edit type »), replace:false → 409 type-exists", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX });
		const again = await h.post("/api/uv/types", { declaration: "struct ctx_t { int a; char b; int c; };" });
		expect(again.status).toBe(200);
		expect(again.body.replaced).toEqual(["/ctx_t"]);
		expect(again.body.undo.at(-1)).toMatchObject({ action: "edit-type", label: "Edit type ctx_t" });
		const refused = await h.post("/api/uv/types", { declaration: CTX, replace: false });
		expect(refused.status).toBe(409);
		expect(refused.body.error.code).toBe("type-exists");
	});

	test("types.define : erreur de parse localisée (line, column dans le JSON d'erreur), rien d'écrit", async () => {
		const h = await ghidra();
		const { status, body } = await h.post("/api/uv/types", { declaration: "struct ok_t { int a; };\nbanana split;" });
		expect(status).toBe(400);
		expect(body.error.code).toBe("invalid-declaration");
		expect(body.error.line).toBe(2);
		expect(body.error.column).toBe(1);
		expect(typeof body.error.message).toBe("string");
		expect(paths((await h.get("/api/uv/types")).body)).not.toContain("/ok_t");
		expect((await h.get("/api/uv/edits")).body.canUndo).toBe(false);
	});

	test("types.define : corps invalide → 400 invalid-request, sans appel à la session", async () => {
		const h = await ghidra();
		expect((await h.post("/api/uv/types", {})).body.error.code).toBe("invalid-request");
		expect((await h.post("/api/uv/types", { declaration: CTX, replace: "yes" })).body.error.code).toBe("invalid-request");
		expect((await h.post("/api/uv/types", { declaration: CTX, category: "ui" })).body.error.code).toBe("invalid-request");
		expect(h.typeCalls().filter((request) => request.op === "types.define")).toHaveLength(0);
	});

	test("types.define : undo d'une création (le type disparaît de GET /types), puis redo", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX });
		expect(paths((await h.get("/api/uv/types")).body)).toContain("/ctx_t");
		const undone = await h.undo();
		expect(undone.status).toBe(200);
		expect(undone.body).toMatchObject({ canUndo: false, canRedo: true });
		expect(paths((await h.get("/api/uv/types")).body)).not.toContain("/ctx_t");
		expect((await h.get("/api/uv/types/ctx_t")).status).toBe(404);
		const redone = await h.redo();
		expect(redone.status).toBe(200);
		expect(redone.body).toMatchObject({ canUndo: true, canRedo: false });
		expect(paths((await h.get("/api/uv/types")).body)).toContain("/ctx_t");
		expect((await h.get("/api/uv/types/ctx_t")).body.members).toHaveLength(2);
	});

	test("types.define : undo d'un remplacement = ancienne déclaration, redo = la nouvelle", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX });
		await h.post("/api/uv/types", { declaration: "struct ctx_t { int a; char b; int c; };" });
		expect((await h.get("/api/uv/types/ctx_t")).body.members).toHaveLength(3);
		await h.undo();
		expect((await h.get("/api/uv/types/ctx_t")).body.members).toHaveLength(2);
		await h.redo();
		expect((await h.get("/api/uv/types/ctx_t")).body.members).toHaveLength(3);
	});
});

describe("DELETE /api/uv/types/<path>", () => {
	test("types.delete : supprime un type inutilisé, journal « Delete type », undo le recrée", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX });
		const { status, body } = await h.del("/api/uv/types/ctx_t");
		expect(status).toBe(200);
		expect(body.deleted).toBe("/ctx_t");
		expect(body.undo.at(-1)).toMatchObject({ action: "delete-type", label: "Delete type ctx_t" });
		expect((await h.get("/api/uv/types/ctx_t")).status).toBe(404);
		await h.undo();
		expect((await h.get("/api/uv/types/ctx_t")).body.members).toHaveLength(2);
		await h.redo();
		expect((await h.get("/api/uv/types/ctx_t")).status).toBe(404);
	});

	test("types.delete : type inconnu → 404 type-not-found", async () => {
		const h = await ghidra();
		const { status, body } = await h.del("/api/uv/types/ghost");
		expect(status).toBe(404);
		expect(body.error.code).toBe("type-not-found");
	});

	test("types.delete : type utilisé → 409 type-in-use (usageCount, usages en adresses du service), puis ?force=true", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX });
		await h.post("/api/uv/types/apply", { target: "/global/0x406920", type: "ctx_t" });
		const refused = await h.del("/api/uv/types/ctx_t");
		expect(refused.status).toBe(409);
		expect(refused.body.error.code).toBe("type-in-use");
		expect(refused.body.error.usageCount).toBe(1);
		expect(refused.body.error.usages).toEqual([{ address: "0x406920", function: null, kind: "global" }]);
		expect((await h.get("/api/uv/types/ctx_t")).status).toBe(200);
		const forced = await h.del("/api/uv/types/ctx_t?force=true");
		expect(forced.status).toBe(200);
		expect(forced.body.deleted).toBe("/ctx_t");
		expect(h.typeCalls().filter((request) => request.op === "types.delete").map((request) => request.force)).toEqual([false, true]);
		expect((await h.get("/api/uv/types/ctx_t")).status).toBe(404);
	});
});

describe("POST /api/uv/types/apply", () => {
	test("types.apply : sur une globale (adresse du service → Ghidra), changedFunctions en adresses du service, undo/redo", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX });
		const { status, body } = await h.post("/api/uv/types/apply", { target: "/global/0x406920", type: "ctx_t *" });
		expect(status).toBe(200);
		expect(body).toMatchObject({ target: "/global/0x406920", before: "undefined", after: "ctx_t *", changedFunctions: ["0x406e80"] });
		expect(body.undo.at(-1)).toMatchObject({ action: "apply-type", target: "/global/0x406920", label: "Apply ctx_t * to /global/0x406920" });
		expect(h.typeCalls().find((request) => request.op === "types.apply")).toMatchObject({ target: "/global/0x106920", type: "ctx_t *" });
		// undo : la session reçoit le côté « avant », en adresse Ghidra
		const undone = await h.undo();
		expect(undone.status).toBe(200);
		expect(h.typeCalls().filter((request) => request.op === "types.apply").at(-1)).toMatchObject({ target: "/global/0x106920", type: "undefined" });
		const redone = await h.redo();
		expect(redone.status).toBe(200);
		expect(h.typeCalls().filter((request) => request.op === "types.apply").at(-1)).toMatchObject({ target: "/global/0x106920", type: "ctx_t *" });
	});

	test("types.apply : retypage d'un champ de struct (/type/<path>/field/<index>), undo = ancienne déclaration", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types", { declaration: CTX });
		const { status, body } = await h.post("/api/uv/types/apply", { target: "/type/ctx_t/field/1", type: "long" });
		expect(status).toBe(200);
		expect(body).toMatchObject({ before: "char", after: "long" });
		expect((await h.get("/api/uv/types/ctx_t")).body.members[1].type).toBe("long");
		await h.undo();
		expect((await h.get("/api/uv/types/ctx_t")).body.members[1].type).toBe("char");
	});

	test("types.apply : erreurs de la session (unknown-type, invalid-type, type-conflict) et cible sans adresse", async () => {
		const h = await ghidra();
		const unknown = await h.post("/api/uv/types/apply", { target: "/global/0x406920", type: "nosuch_t" });
		expect([unknown.status, unknown.body.error.code]).toEqual([400, "unknown-type"]);
		const invalid = await h.post("/api/uv/types/apply", { target: "/global/0x406920", type: "int; drop" });
		expect([invalid.status, invalid.body.error.code]).toEqual([400, "invalid-type"]);
		const conflict = await h.post("/api/uv/types/apply", { target: "/global/0x406920", type: "int[5000]" });
		expect([conflict.status, conflict.body.error.code]).toEqual([409, "type-conflict"]);
		const target = await h.post("/api/uv/types/apply", { target: "/segment/.text", type: "int" });
		expect([target.status, target.body.error.code]).toEqual([422, "unsupported-target"]);
		const session = await h.post("/api/uv/types/apply", { target: "/function/0x406e80/nothing", type: "int" });
		expect([session.status, session.body.error.code]).toEqual([422, "unsupported-target"]);
		expect((await h.get("/api/uv/edits")).body.canUndo).toBe(false);
	});

	test("types.apply : corps incomplet → 400 invalid-request", async () => {
		const h = await ghidra();
		expect((await h.post("/api/uv/types/apply", { target: "/global/0x406920" })).body.error.code).toBe("invalid-request");
		expect((await h.post("/api/uv/types/apply", { type: "int" })).body.error.code).toBe("invalid-request");
	});
});

describe("POST /api/uv/types/auto-struct", () => {
	test("types.autoStruct : crée la struct /auto/astruct (2 champs), l'applique, rend le snapshot", async () => {
		const h = await ghidra();
		const { status, body } = await h.post("/api/uv/types/auto-struct", { function: "0x406e80", variable: "param_1" });
		expect(status).toBe(200);
		expect(body.type).toMatchObject({ name: "astruct", path: "/auto/astruct", kind: "struct", category: "/auto" });
		expect(body.type.members).toHaveLength(2);
		expect(body).toMatchObject({ variable: "param_1", before: "undefined8", after: "astruct *" });
		expect(body.snapshot.c).toContain("astruct *");
		expect(body.undo.at(-1)).toMatchObject({ action: "auto-struct", label: "Auto create structure astruct" });
		expect(h.typeCalls().find((request) => request.op === "types.autoStruct")).toMatchObject({ function: "0x106e80", variable: "param_1" });
	});

	test("types.autoStruct : undo = retype de la variable PUIS suppression de la struct ; redo les rejoue", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types/auto-struct", { function: "0x406e80", variable: "param_1" });
		const before = h.typeCalls().length;
		expect((await h.undo()).status).toBe(200);
		const replay = h.typeCalls().slice(before);
		expect(replay.map((request) => request.op)).toEqual(["types.apply", "types.delete"]);
		expect(replay[0]).toMatchObject({ target: "/function/0x106e80/local/param_1", type: "undefined8" });
		expect(replay[1]).toMatchObject({ paths: ["/auto/astruct"], force: true });
		expect((await h.get("/api/uv/types/auto/astruct")).status).toBe(404);
		const afterUndo = h.typeCalls().length;
		expect((await h.redo()).status).toBe(200);
		const redo = h.typeCalls().slice(afterUndo);
		expect(redo.map((request) => request.op)).toEqual(["types.define", "types.apply"]);
		expect((await h.get("/api/uv/types/auto/astruct")).body.members).toHaveLength(2);
	});

	test("types.autoStruct : unknown-function 404, auto-struct-empty 409, variable introuvable 422, corps invalide 400", async () => {
		const h = await ghidra();
		const unknown = await h.post("/api/uv/types/auto-struct", { function: "0x406f00", variable: "param_1" });
		expect([unknown.status, unknown.body.error.code]).toEqual([404, "unknown-function"]);
		const empty = await h.post("/api/uv/types/auto-struct", { function: "0x406e80", variable: "empty" });
		expect([empty.status, empty.body.error.code]).toEqual([409, "auto-struct-empty"]);
		const missing = await h.post("/api/uv/types/auto-struct", { function: "0x406e80", variable: "nothing" });
		expect([missing.status, missing.body.error.code]).toEqual([422, "unsupported-target"]);
		const invalid = await h.post("/api/uv/types/auto-struct", { function: "0x406e80" });
		expect([invalid.status, invalid.body.error.code]).toEqual([400, "invalid-request"]);
		expect(paths((await h.get("/api/uv/types?category=/auto")).body)).toEqual([]);
	});
});

describe("POST /api/uv/types/parse-header", () => {
	const HEADER = "struct hdr_a { int x; };\ntypedef long hdr_b;\nenum hdr_c { ONE, TWO };";

	test("types.parseHeader ?dryRun=true : compile sans rien créer, aucune entrée de journal", async () => {
		const h = await ghidra();
		const { status, body } = await h.post("/api/uv/types/parse-header?dryRun=true", { source: HEADER });
		expect(status).toBe(200);
		expect(body).toMatchObject({ dryRun: true, count: 3 });
		expect(paths(body)).toEqual(["/hdr_a", "/hdr_b", "/hdr_c"]);
		expect(h.typeCalls().find((request) => request.op === "types.parseHeader")).toMatchObject({ dryRun: true });
		expect(paths((await h.get("/api/uv/types")).body)).not.toContain("/hdr_a");
		expect((await h.get("/api/uv/edits")).body.canUndo).toBe(false);
	});

	test("types.parseHeader : import réel (JSON source), journal « Import 3 types », undo supprime les 3 types", async () => {
		const h = await ghidra();
		const { status, body } = await h.post("/api/uv/types/parse-header", { source: HEADER });
		expect(status).toBe(200);
		expect(body).toMatchObject({ dryRun: false, count: 3, replaced: [] });
		expect(body.undo.at(-1)).toMatchObject({ action: "import-header", label: "Import 3 types" });
		expect(paths((await h.get("/api/uv/types")).body)).toEqual(expect.arrayContaining(["/hdr_a", "/hdr_b", "/hdr_c"]));
		await h.undo();
		const after = paths((await h.get("/api/uv/types")).body);
		expect(after).not.toContain("/hdr_a");
		expect(after).not.toContain("/hdr_c");
		await h.redo();
		expect(paths((await h.get("/api/uv/types")).body)).toEqual(expect.arrayContaining(["/hdr_a", "/hdr_b", "/hdr_c"]));
	});

	test("types.parseHeader : fichier multipart `file`", async () => {
		const h = await ghidra();
		const form = new FormData();
		form.set("file", new File([HEADER], "types.h", { type: "text/x-chdr" }));
		const response = await h.app.fetch(new Request("http://127.0.0.1:7777/api/uv/types/parse-header", { method: "POST", body: form }));
		expect(response.status).toBe(200);
		expect(((await response.json()) as Json).count).toBe(3);
		expect(paths((await h.get("/api/uv/types")).body)).toContain("/hdr_b");
	});

	test("types.parseHeader : erreur localisée (#include non résolu → ligne, colonne 1) ; ni file ni source → 400", async () => {
		const h = await ghidra();
		const failed = await h.post("/api/uv/types/parse-header", { source: "typedef int ok_t;\n#include <stdio.h>\n" });
		expect(failed.status).toBe(400);
		expect(failed.body.error).toMatchObject({ code: "invalid-declaration", line: 2, column: 1 });
		const empty = await h.post("/api/uv/types/parse-header", {});
		expect([empty.status, empty.body.error.code]).toEqual([400, "invalid-request"]);
		const noFile = new FormData();
		noFile.set("other", "x");
		const multipart = await h.app.fetch(new Request("http://127.0.0.1:7777/api/uv/types/parse-header", { method: "POST", body: noFile }));
		expect(multipart.status).toBe(400);
	});

	test("types.parseHeader : au-delà de 1 Mio → 413 file-too-large, la session n'est pas appelée", async () => {
		const h = await ghidra();
		const big = new FormData();
		big.set("file", new File(["a".repeat(1024 * 1024 + 1)], "big.h"));
		const upload = await h.app.fetch(new Request("http://127.0.0.1:7777/api/uv/types/parse-header", { method: "POST", body: big }));
		expect(upload.status).toBe(413);
		expect(((await upload.json()) as Json).error.code).toBe("file-too-large");
		const json = await h.post("/api/uv/types/parse-header", { source: "a".repeat(1024 * 1024 + 1) });
		expect([json.status, json.body.error.code]).toEqual([413, "file-too-large"]);
		expect(h.typeCalls().filter((request) => request.op === "types.parseHeader")).toHaveLength(0);
	});
});

describe("GET /api/uv/types/archives", () => {
	test("types.archive {action:list} : archives disponibles, applied, typeCount", async () => {
		const h = await ghidra();
		const { status, body } = await h.get("/api/uv/types/archives");
		expect(status).toBe(200);
		expect(body.archives).toContainEqual({ name: "generic_clib", applied: false, typeCount: 3 });
		expect(h.typeCalls().at(-1)).toMatchObject({ op: "types.archive", action: "list" });
	});
});

describe("POST /api/uv/types/archives/apply", () => {
	test("types.archive {action:apply} : importe l'archive, journal « Apply archive », undo retire les types ajoutés", async () => {
		const h = await ghidra();
		const { status, body } = await h.post("/api/uv/types/archives/apply", { name: "generic_clib" });
		expect(status).toBe(200);
		expect(body).toMatchObject({ name: "generic_clib", imported: 3 });
		expect(body.undo.at(-1)).toMatchObject({ action: "apply-archive", label: "Apply archive generic_clib" });
		expect(paths((await h.get("/api/uv/types")).body)).toContain("/generic_clib/size_t");
		expect((await h.get("/api/uv/types/archives")).body.archives).toContainEqual({ name: "generic_clib", applied: true, typeCount: 3 });
		await h.undo();
		expect(paths((await h.get("/api/uv/types")).body)).not.toContain("/generic_clib/size_t");
		await h.redo();
		expect(paths((await h.get("/api/uv/types")).body)).toContain("/generic_clib/size_t");
	});

	test("types.archive {action:apply} : idempotent (2ᵉ application = 0 importé, pas d'entrée de journal) ; archive inconnue → 404", async () => {
		const h = await ghidra();
		await h.post("/api/uv/types/archives/apply", { name: "generic_clib" });
		const again = await h.post("/api/uv/types/archives/apply", { name: "generic_clib" });
		expect(again.status).toBe(200);
		expect(again.body.imported).toBe(0);
		expect(again.body.undo).toHaveLength(1);
		const unknown = await h.post("/api/uv/types/archives/apply", { name: "no_such" });
		expect([unknown.status, unknown.body.error.code]).toEqual([404, "archive-not-found"]);
		const missing = await h.post("/api/uv/types/archives/apply", {});
		expect([missing.status, missing.body.error.code]).toEqual([400, "invalid-request"]);
	});
});

describe("POST /api/uv/edits (compatibilité create-type / edit-type / delete-type, projet ghidra)", () => {
	test("create-type et edit-type : même logique que POST /types", async () => {
		const h = await ghidra();
		const created = await h.post("/api/uv/edits", { action: "create-type", target: "/type/ctx_t", value: CTX });
		expect(created.status).toBe(200);
		expect(created.body.undo.at(-1)).toMatchObject({ action: "create-type", label: "Create type ctx_t" });
		const edited = await h.post("/api/uv/edits", { action: "edit-type", target: "/type/ctx_t", value: "struct ctx_t { int a; char b; int c; };" });
		expect(edited.status).toBe(200);
		expect(edited.body.undo.at(-1)).toMatchObject({ action: "edit-type" });
		expect((await h.get("/api/uv/types/ctx_t")).body.members).toHaveLength(3);
	});

	test("create-type avec un path de catégorie ; delete-type via /type/<path>", async () => {
		const h = await ghidra();
		await h.post("/api/uv/edits", { action: "create-type", target: "/type/net/ctx_t", value: CTX });
		expect((await h.get("/api/uv/types/net/ctx_t")).status).toBe(200);
		const deleted = await h.post("/api/uv/edits", { action: "delete-type", target: "/type/net/ctx_t", value: "" });
		expect(deleted.status).toBe(200);
		expect((await h.get("/api/uv/types/net/ctx_t")).status).toBe(404);
	});

	test("erreurs : cible hors /type/ → 422 unsupported-target ; C illisible → 400 invalid-declaration", async () => {
		const h = await ghidra();
		const target = await h.post("/api/uv/edits", { action: "create-type", target: "/function/0x406e80", value: CTX });
		expect([target.status, target.body.error.code]).toEqual([422, "unsupported-target"]);
		const broken = await h.post("/api/uv/edits", { action: "create-type", target: "/type/bad", value: "not C at all" });
		expect([broken.status, broken.body.error.code]).toEqual([400, "invalid-declaration"]);
		expect(broken.body.error.line).toBeGreaterThanOrEqual(1);
	});
});

describe("journal et EditState partagés avec les éditions existantes", () => {
	test("GET /api/uv/edits : le journal des types et son epoch ; un undo fait aussi croître l'epoch", async () => {
		const h = await ghidra();
		const start = (await h.get("/api/uv/edits")).body;
		await h.post("/api/uv/types", { declaration: CTX });
		await h.post("/api/uv/types/apply", { target: "/global/0x406920", type: "ctx_t" });
		const state = (await h.get("/api/uv/edits")).body;
		expect(state.undo.map((entry: Json) => entry.action)).toEqual(["create-type", "apply-type"]);
		expect(state.epoch).toBeGreaterThan(start.epoch);
		await h.undo();
		const undone = (await h.get("/api/uv/edits")).body;
		expect(undone.epoch).toBeGreaterThan(state.epoch);
		expect(undone.redo.map((entry: Json) => entry.action)).toEqual(["apply-type"]);
	});
});

describe("projet absent ou rizin", () => {
	test("aucun projet actif → 409 no-active-project sur chaque route", async () => {
		const h = await ghidra({ open: false });
		const results = [
			await h.get("/api/uv/types"),
			await h.get("/api/uv/types/ctx_t"),
			await h.post("/api/uv/types", { declaration: CTX }),
			await h.del("/api/uv/types/ctx_t"),
			await h.post("/api/uv/types/apply", { target: "/global/0x406920", type: "int" }),
			await h.post("/api/uv/types/auto-struct", { function: "0x406e80", variable: "param_1" }),
			await h.post("/api/uv/types/parse-header", { source: CTX }),
			await h.get("/api/uv/types/archives"),
			await h.post("/api/uv/types/archives/apply", { name: "generic_clib" }),
		];
		for (const result of results.slice(1)) expect([result.status, result.body.error.code]).toEqual([409, "no-active-project"]);
		expect(results[0]!.body.error ? results[0]!.body.error.code : "").not.toBe("unsupported-for-engine");
	});

	test("projet rizin → 422 unsupported-for-engine sur chaque route de types ghidra", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		await harness.service.shutdown();
		const service = new UltravioletService({
			rizinBin: writeFakeRizinStateful(mkdtempSync(join(tmpdir(), "uv-types-rizin-")), [{ offset: 0x404870, name: "strlen_2", size: 0x1d0 }]),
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
		const { id } = (await (await service.create(uploadRequest(new Uint8Array([4, 5, 6]), "types", "rizin"))).json()) as { id: string };
		await waitFor(async () => JSON.parse(await (await service.get(id)).text()).status === "ready");
		await service.open(id);
		const c = client(app);
		const results = [
			await c.get("/api/uv/types/ctx_t"),
			await c.post("/api/uv/types", { declaration: CTX }),
			await c.del("/api/uv/types/ctx_t"),
			await c.post("/api/uv/types/apply", { target: "/global/0x406920", type: "int" }),
			await c.post("/api/uv/types/auto-struct", { function: "0x406e80", variable: "param_1" }),
			await c.post("/api/uv/types/parse-header", { source: CTX }),
			await c.get("/api/uv/types/archives"),
			await c.post("/api/uv/types/archives/apply", { name: "generic_clib" }),
		];
		for (const result of results) expect([result.status, result.body.error.code]).toEqual([422, "unsupported-for-engine"]);
		// `GET /api/uv/types` reste la liste d'autocomplétion de rizin, jamais le refus de ghidra
		const list = await c.get("/api/uv/types");
		expect(list.body.error?.code).not.toBe("unsupported-for-engine");
	});
});
