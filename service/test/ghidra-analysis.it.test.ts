/**
 * G11 — contrôle de l'analyse : **vrai Ghidra**, corpus `hello-x86-g` (compilé avec `-g`).
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-analysis.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume ; les bases FunctionID utilisateur
 * vont dans un dossier jetable aussi (`UV_FID_DIR`).
 *
 * Limite FID (voir le test « bases livrées ») : Ghidra 12.2 ne livre que des bases MSVC et le corpus n'a aucun binaire
 * statique libc (ni gcc / libc.a dans l'image pour en produire un) ; l'application réelle est donc prouvée avec une base
 * utilisateur construite par `fid/populate` sur le binaire `-g`, appliquée à sa copie strippée.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");

type Json = Record<string, any>;

describe.skipIf(!IT)("G11 — contrôle de l'analyse sur un vrai Ghidra (hello-x86-g)", () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-g11-it-"));
	const saved = { session: process.env.UV_GHIDRA_SESSION, fid: process.env.UV_FID_DIR };
	let service: UltravioletService;
	let call: (path: string, init?: RequestInit) => Promise<Response>;
	let withDebug = "";
	let stripped = "";
	let debugFile = "";

	const json = async (path: string, init?: RequestInit): Promise<{ status: number; body: Json }> => {
		const response = await call(path, init);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const post = (path: string, payload: unknown) =>
		json(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });

	const importBinary = async (file: string, name: string): Promise<string> => {
		const form = new FormData();
		form.set("file", new File([readFileSync(file)], name));
		form.set("engine", "ghidra");
		const created = await call("/api/uv/projects", { method: "POST", body: form });
		expect(created.status).toBe(201);
		const id = ((await created.json()) as { id: string }).id;
		const started = Date.now();
		for (;;) {
			const project = (await (await call(`/api/uv/projects/${id}`)).json()) as Json;
			if (project.status === "ready") break;
			if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
			if (Date.now() - started > 10 * 60_000) throw new Error("import trop long");
			await Bun.sleep(500);
		}
		return id;
	};
	const open = async (id: string) => expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);
	const functions = async (): Promise<Array<{ id: string; name: string }>> =>
		((await json("/api/uv/index/functions")).body.functions as Array<{ id: string; name: string }>);
	const decompiled = async (name: string): Promise<string> => {
		const fn = (await functions()).find((entry) => entry.name === name);
		expect(fn).toBeDefined();
		const out = await json(`/api/uv/rz/decompile?function=${encodeURIComponent(fn!.id)}`);
		expect(out.status).toBe(200);
		return out.body.code as string;
	};
	const epoch = async (): Promise<number> => (await json("/api/uv/edits")).body.epoch as number;
	const waitDone = async (): Promise<Json[]> => {
		const seen: Json[] = [];
		const started = Date.now();
		for (;;) {
			const status = (await json("/api/uv/index/status")).body.analysis as Json;
			if (seen.at(-1)?.state !== status.state) seen.push(status);
			if (["done", "failed", "cancelled"].includes(status.state)) return seen;
			if (Date.now() - started > 5 * 60_000) throw new Error("analyse trop longue");
			await Bun.sleep(300);
		}
	};

	beforeAll(async () => {
		delete process.env.UV_GHIDRA_SESSION;
		process.env.UV_FID_DIR = join(dir, "fid");
		mkdirSync(join(dir, "projects"), { recursive: true });
		mkdirSync(join(dir, "corpus"), { recursive: true });
		withDebug = join(CORPUS, "hello-x86-g");
		stripped = join(dir, "corpus", "hello-x86-nodebug");
		debugFile = join(dir, "corpus", "hello-x86-g.debug");
		execFileSync("strip", ["--strip-all", "-o", stripped, withDebug]);
		execFileSync("objcopy", ["--only-keep-debug", withDebug, debugFile]);
		service = new UltravioletService({
			projectsDir: join(dir, "projects"),
			cacheDir: join(dir, "cache"),
			stateFile: join(dir, "state.json"),
			analysisTimeoutMs: 20 * 60_000,
		});
		call = (path, init) => createApp(service, join(dir, "web")).fetch(new Request(`http://127.0.0.1:7777${path}`, init));
	}, 120_000);

	afterAll(async () => {
		await service?.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved.session === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved.session;
		if (saved.fid === undefined) delete process.env.UV_FID_DIR;
		else process.env.UV_FID_DIR = saved.fid;
	});

	let gId = "";

	test("DWARF `-g` à l'import : vrais noms et vrais types, analyseur DWARF actif ; options lues sur le programme", async () => {
		const catalog = await json("/api/uv/analysis/options?scope=catalog");
		expect(catalog.status).toBe(200);
		expect(catalog.body.source).toBe("catalog");
		expect(catalog.body.analyzers.length).toBeGreaterThanOrEqual(20);

		gId = await importBinary(withDebug, "hello-x86-g");
		await open(gId);
		const options = await json("/api/uv/analysis/options");
		expect(options.status).toBe(200);
		expect(options.body.source).toBe("program");
		const analyzers = options.body.analyzers as Array<{ name: string; enabled: boolean; defaultEnabled: boolean; description: string }>;
		console.error(`[it] ${analyzers.length} analyseurs, ex. ${analyzers.slice(0, 3).map((a) => `${a.name}=${a.enabled}`).join(", ")}`);
		expect(analyzers.length).toBeGreaterThanOrEqual(20);
		expect(analyzers.every((a) => a.name && typeof a.enabled === "boolean" && a.description.length > 0)).toBe(true);
		expect(analyzers.map((a) => a.name)).toEqual([...analyzers.map((a) => a.name)].sort());
		expect(analyzers.find((a) => a.name === "DWARF")?.enabled).toBe(true);

		const code = await decompiled("factorial");
		console.error(`[it] factorial →\n${code.split("\n").slice(0, 3).join("\n")}`);
		expect(code).toContain("int factorial(int n)");
		expect(await decompiled("count_vowels")).toContain("char *s");
	}, 15 * 60_000);

	test("PUT options : persiste, nom inconnu 422, corps invalide 400", async () => {
		const set = await json("/api/uv/analysis/options", {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ analyzers: { "Decompiler Parameter ID": true } }),
		});
		expect(set.status).toBe(200);
		expect((set.body.analyzers as Json[]).find((a) => a.name === "Decompiler Parameter ID")?.enabled).toBe(true);
		const reread = (await json("/api/uv/analysis/options")).body.analyzers as Json[];
		expect(reread.find((a) => a.name === "Decompiler Parameter ID")?.enabled).toBe(true);
		const unknown = await json("/api/uv/analysis/options", { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ analyzers: { Nope: true } }) });
		expect(unknown.status).toBe(422);
		expect(unknown.body.error?.code ?? unknown.body.code).toBe("unknown-analyzer");
		const bad = await json("/api/uv/analysis/options", { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ analyzers: { Stack: "yes" } }) });
		expect(bad.status).toBe(400);
	}, 120_000);

	test("run sur une plage : état running, garde d'écriture 409, lecture servie, puis done et epoch +1", async () => {
		const before = await epoch();
		const bad = await post("/api/uv/analysis/run", { range: { start: "0x20", end: "0x10" } });
		expect(bad.status).toBe(400);
		const fns = await functions();
		const first = Number.parseInt(/\/function\/(0x[0-9a-f]+)/.exec(fns[0]!.id)![1]!, 16);
		const started = await post("/api/uv/analysis/run", {
			analyzers: ["Decompiler Parameter ID"],
			range: { start: `0x${first.toString(16)}`, end: `0x${(first + 0x400).toString(16)}` },
		});
		expect(started.status).toBe(202);
		expect(started.body.state).toBe("running");
		const first1 = (await json("/api/uv/index/status")).body.analysis as Json;
		expect(["running", "exporting", "done"]).toContain(first1.state);
		if (first1.state === "running") {
			const again = await post("/api/uv/analysis/run", {});
			expect(again.status).toBe(409);
			const write = await post("/api/uv/edits", { action: "rename", target: fns[0]!.id, value: "should_not_land" });
			expect(write.status).toBe(409);
			expect(write.body.error?.code ?? write.body.code).toBe("analysis-running");
			expect((await call(`/api/uv/rz/decompile?function=${encodeURIComponent(fns[0]!.id)}`)).status).toBe(200);
		}
		const seen = await waitDone();
		console.error(`[it] états : ${[first1.state, ...seen.map((s) => s.state)].join(" → ")} ; message « ${seen.at(-1)!.message} »`);
		const final = seen.at(-1)!;
		expect(final.state).toBe("done");
		expect(final.result.functionsAfter).toBeGreaterThanOrEqual(final.result.functionsBefore);
		expect(await epoch()).toBeGreaterThan(before);
		expect((await json("/api/uv/index/status")).body.epoch).toBe(await epoch());
	}, 10 * 60_000);

	test("FID : bases livrées inapplicables (MSVC seulement) ; base utilisateur populate → apply renomme la copie strippée", async () => {
		// binaire du corpus = ELF x86 dynamique, pas de libc statique : les bases livrées (MSVC) ne s'appliquent pas
		const shipped = await post("/api/uv/analysis/fid", {});
		expect(shipped.status).toBe(200);
		expect(shipped.body.renamed).toBe(0);
		expect((shipped.body.databases as Json[]).filter((d) => d.source === "shipped")).toEqual([]);
		console.error(`[it] FID bases livrées sur hello-x86-g : ${JSON.stringify({ renamed: shipped.body.renamed, message: shipped.body.message })}`);

		const bad = await post("/api/uv/analysis/fid/populate", { name: "bad name!" });
		expect(bad.status).toBe(400);
		const populated = await post("/api/uv/analysis/fid/populate", { name: "it-hello", library: "hello", version: "1" });
		expect(populated.status).toBe(200);
		expect(populated.body.functions).toBeGreaterThanOrEqual(3);

		const sId = await importBinary(stripped, "hello-x86-nodebug");
		await open(sId);
		expect((await functions()).some((f) => f.name === "factorial")).toBe(false);
		const before = await epoch();
		const applied = await post("/api/uv/analysis/fid", {});
		expect(applied.status).toBe(200);
		console.error(`[it] FID renamed=${applied.body.renamed} scanned=${applied.body.scanned} bases=${JSON.stringify(applied.body.databases)}\n[it] ${JSON.stringify((applied.body.functions as Json[]).slice(0, 4))}`);
		expect(applied.body.renamed).toBeGreaterThanOrEqual(1);
		expect((applied.body.functions as Json[]).some((f) => f.after === "factorial" && String(f.before).startsWith("FUN_"))).toBe(true);
		expect((applied.body.databases as Json[]).some((d) => d.source === "user" && d.matches > 0)).toBe(true);
		expect(await epoch()).toBeGreaterThan(before);
		expect((await functions()).some((f) => f.name === "factorial")).toBe(true);
	}, 15 * 60_000);

	test("debug-info : le `.debug` séparé donne les vrais types au binaire strippé ; PDB non pris en charge ; format inconnu 415", async () => {
		const projects = (await json("/api/uv/projects")).body.projects as Json[];
		const sId = projects.find((p) => p.name === "hello-x86-nodebug")?.id as string;
		expect(sId).toBeDefined();
		expect(await decompiled("factorial")).not.toContain("int n)");
		const before = await epoch();
		const upload = async (bytes: Uint8Array, name: string, kind?: string) => {
			const form = new FormData();
			form.set("file", new File([bytes], name));
			if (kind) form.set("kind", kind);
			return json(`/api/uv/projects/${sId}/debug-info`, { method: "POST", body: form });
		};
		const applied = await upload(readFileSync(debugFile), "hello-x86-g.debug");
		console.error(`[it] debug-info → ${applied.status} ${JSON.stringify(applied.body)}`);
		expect(applied.status).toBe(200);
		expect(applied.body.kind).toBe("dwarf");
		expect(applied.body.applied.functions).toBeGreaterThanOrEqual(1);
		expect(applied.body.applied.types).toBeGreaterThanOrEqual(1);
		expect(await epoch()).toBeGreaterThan(before);
		const code = await decompiled("factorial");
		console.error(`[it] factorial (strippé + .debug) → ${code.split("\n")[0]}`);
		expect(code).toContain("int factorial(int n)");
		expect(await decompiled("count_vowels")).toContain("char *s");

		const pdb = await upload(new TextEncoder().encode("Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"), "x.pdb");
		expect(pdb.status).toBe(422);
		expect(pdb.body.error?.code ?? pdb.body.code).toBe("debug-format-not-implemented");
		const junk = await upload(new TextEncoder().encode("not debug info"), "junk.bin");
		expect(junk.status).toBe(415);
		const none = await json(`/api/uv/projects/${sId}/debug-info`, { method: "POST", body: new FormData() });
		expect(none.status).toBe(400);
	}, 10 * 60_000);

	test("journal : non vide, événements d'analyse/FID/debug-info, compteurs, filtre", async () => {
		const log = await json("/api/uv/analysis/log");
		expect(log.status).toBe(200);
		const entries = log.body.entries as Json[];
		console.error(`[it] journal : ${entries.length} entrées, counts=${JSON.stringify(log.body.counts)}, sources=${[...new Set(entries.map((e) => e.source))].join(",")}`);
		console.error(entries.slice(0, 6).map((e) => `  ${e.source}/${e.level}: ${e.message}`).join("\n"));
		expect(entries.length).toBeGreaterThan(0);
		expect(log.body.counts.total).toBeGreaterThanOrEqual(entries.length);
		expect(entries.some((e) => e.source === "debug-info")).toBe(true);
		expect(entries.some((e) => e.source === "fid")).toBe(true);
		const warnings = await json("/api/uv/analysis/log?level=warning");
		expect((warnings.body.entries as Json[]).every((e) => e.level === "warning")).toBe(true);
		expect(warnings.body.counts.total).toBe(log.body.counts.total);
	}, 120_000);
});
