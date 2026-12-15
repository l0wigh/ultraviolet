/**
 * G12 — scripts Ghidra : **vrai Ghidra**, corpus `hello-x86-g`.
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-scripts.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume ; la racine utilisateur des
 * scripts (`UV_SCRIPTS_DIR`) est un dossier jetable qui reçoit les fixtures.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");
const FIXTURES = join(import.meta.dir, "fixtures", "scripts");

type Json = Record<string, any>;

describe.skipIf(!IT)("G12 — scripts sur un vrai Ghidra (hello-x86-g)", () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-g12-it-"));
	const saved = { session: process.env.UV_GHIDRA_SESSION, scripts: process.env.UV_SCRIPTS_DIR };
	let service: UltravioletService;
	let call: (path: string, init?: RequestInit) => Promise<Response>;
	let id = "";

	const json = async (path: string, init?: RequestInit): Promise<{ status: number; body: Json }> => {
		const response = await call(path, init);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const post = (path: string, payload: unknown = {}) =>
		json(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });
	const functions = async (): Promise<Array<{ id: string; name: string }>> =>
		((await json("/api/uv/index/functions")).body.functions as Array<{ id: string; name: string }>);
	const names = async () => (await functions()).map((entry) => entry.name);
	const epoch = async (): Promise<number> => (await json("/api/uv/edits")).body.epoch as number;
	const text = (chunks: Array<{ b64: string }>) => chunks.map((entry) => Buffer.from(entry.b64, "base64").toString("utf8")).join("");
	const run = async (path: string, args = "") => {
		const started = await post("/api/uv/scripts/run", { path, args });
		expect(started.status).toBe(202);
		return started.body.runId as string;
	};
	/** Lit la sortie par `after` jusqu'à `done` ; rend tous les paquets, dans l'ordre reçu. */
	const follow = async (runId: string, timeoutMs = 120_000) => {
		const chunks: Array<{ seq: number; fd: number; b64: string }> = [];
		let after = -1;
		const started = Date.now();
		for (;;) {
			const out = (await json(`/api/uv/scripts/run/${runId}/output?after=${after}`)).body;
			for (const chunk of out.chunks) {
				chunks.push(chunk);
				after = chunk.seq;
			}
			if (out.done) return { chunks, final: out };
			if (Date.now() - started > timeoutMs) throw new Error("script trop long");
			await Bun.sleep(300);
		}
	};

	beforeAll(async () => {
		delete process.env.UV_GHIDRA_SESSION;
		mkdirSync(join(dir, "projects"), { recursive: true });
		mkdirSync(join(dir, "scripts"), { recursive: true });
		for (const name of ["RenameMain.java", "LongRunning.java"]) copyFileSync(join(FIXTURES, name), join(dir, "scripts", name));
		process.env.UV_SCRIPTS_DIR = join(dir, "scripts");
		service = new UltravioletService({
			projectsDir: join(dir, "projects"),
			cacheDir: join(dir, "cache"),
			stateFile: join(dir, "state.json"),
			analysisTimeoutMs: 20 * 60_000,
		});
		call = (path, init) => createApp(service, join(dir, "web")).fetch(new Request(`http://127.0.0.1:7777${path}`, init));
		const form = new FormData();
		form.set("file", new File([readFileSync(join(CORPUS, "hello-x86-g"))], "hello-x86-g"));
		form.set("engine", "ghidra");
		const created = await call("/api/uv/projects", { method: "POST", body: form });
		expect(created.status).toBe(201);
		id = ((await created.json()) as { id: string }).id;
		const started = Date.now();
		for (;;) {
			const project = (await (await call(`/api/uv/projects/${id}`)).json()) as Json;
			if (project.status === "ready") break;
			if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
			if (Date.now() - started > 10 * 60_000) throw new Error("import trop long");
			await Bun.sleep(500);
		}
		expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);
	}, 15 * 60_000);

	afterAll(async () => {
		await service?.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved.session === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved.session;
		if (saved.scripts === undefined) delete process.env.UV_SCRIPTS_DIR;
		else process.env.UV_SCRIPTS_DIR = saved.scripts;
	});

	test("liste : scripts Built-in de Ghidra et script utilisateur", async () => {
		const list = await json("/api/uv/scripts");
		expect(list.status).toBe(200);
		const scripts = list.body.scripts as Array<Json>;
		const builtin = scripts.filter((entry) => entry.origin === "builtin");
		const user = scripts.filter((entry) => entry.origin === "user");
		expect(builtin.length).toBeGreaterThan(20);
		expect(builtin.every((entry) => entry.readOnly === true && entry.path.startsWith("ghidra_scripts/"))).toBe(true);
		expect(user.map((entry) => entry.name).sort()).toEqual(["LongRunning.java", "RenameMain.java"]);
		expect(user.find((entry) => entry.name === "RenameMain.java")).toMatchObject({ path: "scripts/RenameMain.java", readOnly: false, category: "Ultraviolet" });
		console.log(`[it] ${builtin.length} scripts Built-in, ex. ${builtin[0]?.path}`);
	});

	test("RenameMain : sortie en flux, `main` renommé, une entrée d'annulation restauratrice", async () => {
		expect(await names()).toContain("main");
		const before = await epoch();
		const runId = await run("scripts/RenameMain.java");
		const { chunks, final } = await follow(runId);
		expect(chunks.map((chunk) => chunk.seq)).toEqual(chunks.map((_, index) => index));
		const output = text(chunks);
		console.log(`[it] sortie : ${JSON.stringify(output)}`);
		expect(output.startsWith("Started RenameMain.java")).toBe(true);
		expect(output).toContain("entry_main");
		expect(final).toMatchObject({ done: true, state: "done", exitCode: 0, programModified: true, undoable: true });
		expect(final.epoch).toBeGreaterThan(before);
		const after = await names();
		expect(after).toContain("entry_main");
		expect(after).not.toContain("main");

		const journal = await json("/api/uv/edits");
		expect(journal.body.undo.filter((entry: Json) => entry.action === "script-run")).toHaveLength(1);

		const undone = await post("/api/uv/edits/undo");
		expect(undone.status).toBe(200);
		expect(undone.body.action).toBe("script-run");
		const restored = await names();
		expect(restored).toContain("main");
		expect(restored).not.toContain("entry_main");

		expect((await post("/api/uv/edits/redo")).status).toBe(200);
		expect(await names()).toContain("entry_main");
		expect((await post("/api/uv/edits/undo")).status).toBe(200);
		expect(await names()).toContain("main");
	}, 5 * 60_000);

	test("script long : écritures refusées en 409 pendant l'exécution, lectures servies, Stop arrête", async () => {
		const runId = await run("scripts/LongRunning.java");
		let seen = "";
		for (let i = 0; i < 40 && !seen.includes("tick"); i++) {
			const out = (await json(`/api/uv/scripts/run/${runId}/output?after=-1`)).body;
			seen = text(out.chunks);
			await Bun.sleep(300);
		}
		expect(seen).toContain("tick");

		const refused = await post("/api/uv/edits", { action: "rename", target: `/function/${(await functions())[0]!.id}`, value: "blocked_name" });
		expect(refused.status).toBe(409);
		expect(refused.body.error.code).toBe("script-running");
		const second = await post("/api/uv/scripts/run", { path: "scripts/LongRunning.java" });
		expect(second.status).toBe(409);
		expect((await json("/api/uv/index/functions")).status).toBe(200);

		const stopStarted = Date.now();
		expect((await post(`/api/uv/scripts/run/${runId}/stop`)).body).toMatchObject({ stopped: true });
		const { final } = await follow(runId, 30_000);
		console.log(`[it] stop : ${Date.now() - stopStarted} ms, état ${final.state}, exit ${final.exitCode}`);
		expect(final).toMatchObject({ done: true, state: "stopped", exitCode: 130, programModified: false });
		expect(Date.now() - stopStarted).toBeLessThan(15_000);

		const after = await post("/api/uv/edits", { action: "rename", target: `/function/${(await functions())[0]!.id}`, value: "now_allowed" });
		expect(after.status).not.toBe(409);
	}, 5 * 60_000);
});
