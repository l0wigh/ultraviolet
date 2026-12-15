/**
 * G6 — Data Type Manager, **vrai Ghidra** (`CParser`, `FillOutStructureHelper`, archives `.gdt`) sur `cpp-x64`.
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-types.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume. Un seul import, un seul
 * Ghidra ; les scénarios s'enchaînent dans l'ordre :
 *   1. auto-struct sur le constructeur `Circle` (≥ 2 champs, appliquée, reflétée dans le C) puis undo ;
 *   2. type créé depuis du C → appliqué sur une donnée → undo ×2 → le type a disparu ;
 *   3. erreur de parse localisée ; type-in-use puis force ; dryRun ; archives.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");

type Json = Record<string, any>;

describe.skipIf(!IT)("G6 — types sur un vrai Ghidra (cpp-x64)", () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-g6-it-"));
	const saved = process.env.UV_GHIDRA_SESSION;
	let service: UltravioletService;
	let call: (path: string, init?: RequestInit) => Promise<Response>;
	let projectId = "";
	let shift = 0; // adresse service − adresse Ghidra (imageBase du service ≠ celui de Ghidra)
	let ghidraBase = 0;
	let circle = ""; // adresse service du constructeur Circle

	const json = async (path: string, init?: RequestInit): Promise<{ status: number; body: Json }> => {
		const response = await call(path, init);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const post = (path: string, body: unknown) => json(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
	const del = (path: string) => json(path, { method: "DELETE" });
	const undo = () => post("/api/uv/edits/undo", {});
	const hex = (n: number) => `0x${n.toString(16)}`;

	beforeAll(async () => {
		delete process.env.UV_GHIDRA_SESSION; // session persistante (défaut)
		mkdirSync(join(dir, "projects"), { recursive: true });
		service = new UltravioletService({
			projectsDir: join(dir, "projects"),
			cacheDir: join(dir, "cache"),
			stateFile: join(dir, "state.json"),
			analysisTimeoutMs: 20 * 60_000,
		});
		const app = createApp(service, join(dir, "web"));
		call = (path, init) => app.fetch(new Request(`http://127.0.0.1:7777${path}`, init));
		const form = new FormData();
		form.set("file", new File([readFileSync(join(CORPUS, "cpp-x64"))], "cpp-x64"));
		form.set("engine", "ghidra");
		const created = await call("/api/uv/projects", { method: "POST", body: form });
		expect(created.status).toBe(201);
		projectId = ((await created.json()) as { id: string }).id;
		const started = Date.now();
		for (;;) {
			const project = (await (await call(`/api/uv/projects/${projectId}`)).json()) as Json;
			if (project.status === "ready") break;
			if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
			if (Date.now() - started > 10 * 60_000) throw new Error("import trop long");
			await Bun.sleep(500);
		}
		expect((await call(`/api/uv/projects/${projectId}/open`, { method: "POST" })).status).toBe(200);

		const model = JSON.parse(readFileSync(join(dir, "projects", projectId, "ghidra", "model.json"), "utf8")) as { imageBase: string; functions: Array<{ entry: string; name: string }> };
		ghidraBase = Number.parseInt(model.imageBase, 16);
		const ghidraCircle = Number.parseInt(model.functions.find((f) => f.name === "Circle")!.entry, 16);
		const functions = ((await (await call("/api/uv/index/functions")).json()) as { functions: Array<{ id: string; name: string }> }).functions;
		const entry = functions.find((f) => f.name === "Circle");
		expect(entry).toBeDefined();
		circle = /\/function\/(0x[0-9a-f]+)/.exec(entry!.id)![1]!;
		shift = Number.parseInt(circle, 16) - ghidraCircle;
	}, 15 * 60_000);

	afterAll(async () => {
		await service?.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved;
	}, 60_000);

	test("auto-struct : le constructeur Circle donne une struct d'au moins 2 champs, appliquée et reflétée dans le C ; undo", async () => {
		const before = await json(`/api/uv/code/decompile?function=${encodeURIComponent(`/function/${circle}:ram`)}`);
		expect(before.status).toBe(200);
		const result = await post("/api/uv/types/auto-struct", { function: circle, variable: "this" });
		console.error(`[it] auto-struct : ${result.status} ${JSON.stringify(result.body.type ?? result.body).slice(0, 400)}`);
		expect(result.status).toBe(200);
		expect(result.body.type.kind).toBe("struct");
		expect(result.body.type.category).toBe("/auto");
		expect(result.body.type.members.length).toBeGreaterThanOrEqual(2);
		expect(result.body.after).toBe(`${result.body.type.name} *`);
		const c = String(result.body.snapshot.c);
		console.error(`[it] C après auto-struct :\n${c.split("\n").slice(0, 12).join("\n")}`);
		expect(c).toContain(result.body.type.name);
		expect(c).toMatch(/this->field\d+_0x[0-9a-f]+/);
		expect(result.body.undo.at(-1)).toMatchObject({ action: "auto-struct" });
		const got = await json(`/api/uv/types${result.body.type.path}`);
		expect(got.status).toBe(200);
		expect(got.body.members.length).toBeGreaterThanOrEqual(2);

		// undo : la variable retrouve son type, la struct disparaît
		expect((await undo()).status).toBe(200);
		expect((await json(`/api/uv/types${result.body.type.path}`)).status).toBe(404);
		const after = await json(`/api/uv/code/decompile?function=${encodeURIComponent(`/function/${circle}:ram`)}`);
		expect(after.body.code).not.toContain(result.body.type.name);
	}, 5 * 60_000);

	test("CRUD + undo : type créé depuis du C, appliqué sur une donnée, undo ×2 → le type a disparu", async () => {
		const created = await post("/api/uv/types", { declaration: "struct g6_pair { int a; int b; };" });
		expect(created.status).toBe(200);
		expect(created.body.types[0]).toMatchObject({ name: "g6_pair", kind: "struct", size: 8, path: "/g6_pair" });
		const roundTrip = await json("/api/uv/types/g6_pair");
		expect(roundTrip.body.members.map((m: Json) => m.name)).toEqual(["a", "b"]);
		// `cDeclaration` rendue par la session se reparse sans erreur (aller-retour)
		const again = await post("/api/uv/types", { declaration: roundTrip.body.cDeclaration, replace: true });
		expect(again.status).toBe(200);
		// un remplacement identique ne crée pas d'entrée de journal ; sinon on l'annule pour garder l'ordre des undo
		if ((again.body.undo as unknown[]).length > (created.body.undo as unknown[]).length) expect((await undo()).status).toBe(200);

		const target = `/global/${hex(0x102030 + shift)}`;
		const applied = await post("/api/uv/types/apply", { target, type: "g6_pair" });
		console.error(`[it] apply ${target} → ${applied.status} ${JSON.stringify(applied.body).slice(0, 300)}`);
		expect(applied.status).toBe(200);
		expect(applied.body.after).toBe("g6_pair");
		expect((await json("/api/uv/types/g6_pair")).body.usageCount).toBeGreaterThanOrEqual(1);

		// supprimer un type utilisé → 409 type-in-use
		const used = await del("/api/uv/types/g6_pair");
		expect(used.status).toBe(409);
		expect(used.body.error.code).toBe("type-in-use");
		expect(used.body.error.usageCount).toBeGreaterThanOrEqual(1);
		expect(used.body.error.usages.length).toBeGreaterThanOrEqual(1);

		// undo de l'application, puis undo de la création
		expect((await undo()).status).toBe(200);
		expect((await undo()).status).toBe(200);
		const gone = await json("/api/uv/types/g6_pair");
		expect(gone.status).toBe(404);
		expect(gone.body.error.code).toBe("type-not-found");
	}, 5 * 60_000);

	test("erreur de parse localisée, force après type-in-use, dryRun sans effet, archives", async () => {
		const bad = await post("/api/uv/types", { declaration: "struct g6_bad {\n  int a;\n  int b\n};" });
		console.error(`[it] parse error : ${bad.status} ${JSON.stringify(bad.body)}`);
		expect(bad.status).toBe(400);
		expect(bad.body.error.code).toBe("invalid-declaration");
		expect(bad.body.error.line).toBeGreaterThanOrEqual(1);
		expect(bad.body.error.column).toBeGreaterThanOrEqual(1);
		expect((await json("/api/uv/types/g6_bad")).status).toBe(404);

		// type-in-use puis force
		await post("/api/uv/types", { declaration: "struct g6_used { long a; long b; };" });
		const target = `/global/${hex(0x102038 + shift)}`;
		expect((await post("/api/uv/types/apply", { target, type: "g6_used" })).status).toBe(200);
		expect((await del("/api/uv/types/g6_used")).status).toBe(409);
		const forced = await del("/api/uv/types/g6_used?force=true");
		expect(forced.status).toBe(200);
		expect((await json("/api/uv/types/g6_used")).status).toBe(404);

		// dryRun : compile, ne crée rien
		const header = "struct g6_h1 { int x; };\ntypedef long g6_h2;\nenum g6_h3 { ONE, TWO };";
		const dry = await post("/api/uv/types/parse-header?dryRun=true", { source: header });
		expect(dry.status).toBe(200);
		expect(dry.body).toMatchObject({ dryRun: true, count: 3 });
		expect((await json("/api/uv/types/g6_h1")).status).toBe(404);
		const real = await post("/api/uv/types/parse-header", { source: header });
		expect(real.status).toBe(200);
		expect((await json("/api/uv/types/g6_h1")).status).toBe(200);

		// archives
		const archives = await json("/api/uv/types/archives");
		expect(archives.status).toBe(200);
		console.error(`[it] archives : ${archives.body.archives.slice(0, 8).map((a: Json) => `${a.name}(${a.typeCount})`).join(", ")}`);
		const archive = archives.body.archives.find((a: Json) => a.name === "generic_clib") ?? archives.body.archives.find((a: Json) => a.name !== "program" && a.typeCount > 0 && a.typeCount < 3000);
		expect(archive).toBeDefined();
		const applied = await post("/api/uv/types/archives/apply", { name: archive.name });
		console.error(`[it] archive ${archive.name} : ${applied.status} ${JSON.stringify(applied.body).slice(0, 200)}`);
		expect(applied.status).toBe(200);
		expect(applied.body.imported).toBeGreaterThan(0);
	}, 10 * 60_000);
});
