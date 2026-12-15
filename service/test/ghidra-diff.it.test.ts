/**
 * G14 — diff de versions : **vrai Ghidra**, corpus `hello-v1` / `hello-v2` (sources `corpus/src/v1.c`, `v2.c`).
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-diff.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume.
 *
 *   1. comparaison : une seule fonction `changed` (`compute`, sans symbole : `FUN_0010113d`), toutes les autres `identical`, progression, dossier du run nettoyé ;
 *   2. C d'une paire (`GET /diff/function`) ;
 *   3. transfert des noms : renommer dans v1, `apply`, retrouver le nom dans v2, puis undo ;
 *   4. Rizin : 422.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");

type Json = Record<string, any>;

describe.skipIf(!IT)("G14 — diff de versions sur un vrai Ghidra (hello-v1 / hello-v2)", () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-g14-it-"));
	const saved = process.env.UV_GHIDRA_SESSION;
	let service: UltravioletService;
	let call: (path: string, init?: RequestInit) => Promise<Response>;

	const json = async (path: string, init?: RequestInit): Promise<{ status: number; body: Json }> => {
		const response = await call(path, init);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const post = (path: string, body?: Json) =>
		json(path, { method: "POST", headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
	const functions = async (): Promise<Array<{ id: string; name: string }>> =>
		((await json("/api/uv/index/functions")).body.functions as Array<{ id: string; name: string }>);
	const waitReady = async (id: string): Promise<Json> => {
		const started = Date.now();
		for (;;) {
			const project = (await (await call(`/api/uv/projects/${id}`)).json()) as Json;
			if (project.status === "ready") return project;
			if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
			if (Date.now() - started > 10 * 60_000) throw new Error("import trop long");
			await Bun.sleep(500);
		}
	};
	const create = async (name: string, engine = "ghidra"): Promise<string> => {
		const form = new FormData();
		form.set("file", new File([readFileSync(join(CORPUS, name))], name));
		form.set("engine", engine);
		const created = await call("/api/uv/projects", { method: "POST", body: form });
		expect(created.status).toBe(201);
		return ((await created.json()) as { id: string }).id;
	};
	const open = async (id: string) => expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);

	let v1 = "";
	let v2 = "";
	let diffId = "";
	let result: Json = {};
	const steps: string[] = [];
	const diffRoot = () => join(dir, "diff");

	beforeAll(async () => {
		delete process.env.UV_GHIDRA_SESSION;
		mkdirSync(join(dir, "projects"), { recursive: true });
		service = new UltravioletService({
			projectsDir: join(dir, "projects"),
			cacheDir: join(dir, "cache"),
			stateFile: join(dir, "state.json"),
			analysisTimeoutMs: 20 * 60_000,
		});
		call = (path, init) => createApp(service, join(dir, "web")).fetch(new Request(`http://127.0.0.1:7777${path}`, init));
		v1 = await create("hello-v1");
		v2 = await create("hello-v2");
		await waitReady(v1);
		await waitReady(v2);
		await open(v2);
	}, 20 * 60_000);

	afterAll(async () => {
		await service?.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved;
	});

	test("comparaison : une fonction changed, les autres identical", async () => {
		const started = await post("/api/uv/diff", { source: v1, destination: v2 });
		expect(started.status).toBe(202);
		diffId = started.body.diffId as string;
		expect((await post("/api/uv/diff", { source: v1, destination: v2 })).body.error?.code ?? "").toBe("diff-running");

		const t0 = Date.now();
		let last: Json = {};
		for (;;) {
			last = (await json(`/api/uv/diff/${diffId}`)).body;
			if (last.step && steps[steps.length - 1] !== last.step) steps.push(last.step);
			if (last.status !== "running") break;
			if (Date.now() - t0 > 10 * 60_000) throw new Error("comparaison trop longue");
			await Bun.sleep(300);
		}
		console.log(`[it] comparaison : ${Date.now() - t0} ms, pas observés : ${JSON.stringify(steps)}`);
		expect(last.error).toBeUndefined();
		expect(last.status).toBe("done");
		result = last.result as Json;

		const matches = result.matches as Json[];
		const changed = matches.filter((m) => m.status === "changed");
		const identical = matches.filter((m) => m.status === "identical");
		console.log(`[it] ${matches.length} correspondances : ${identical.length} identical, ${changed.length} changed ; unmatched ${result.unmatched.length}`);
		console.log(`[it] changed : ${JSON.stringify(changed)}`);
		console.log(`[it] correlators : ${JSON.stringify(result.correlators)}`);
		expect(changed).toHaveLength(1);
		// Binaires sans symboles : la fonction `compute` des sources v1.c / v2.c est `FUN_<adresse>`, à la même adresse des deux côtés.
		expect(changed[0]).toMatchObject({ sourceFunction: "FUN_0010113d", destinationFunction: "FUN_0010113d", sourceAddress: "0x40113d", destinationAddress: "0x40113d" });
		expect(changed[0]!.score).toBeGreaterThan(0);
		expect(changed[0]!.score).toBeLessThan(1);
		expect(identical.length).toBe(matches.length - 1);
		expect(identical.every((m) => m.score === 1)).toBe(true);
		expect(result.counts).toMatchObject({ changed: 1, identical: identical.length });
		expect((result.correlators as Json[]).map((c) => c.name)).toEqual(
			expect.arrayContaining(["Exact Function Bytes", "Exact Function Instructions", "Symbol Name", "Function Reference"]),
		);
		expect(steps.length).toBeGreaterThan(1);
		// Le dossier du run est supprimé en fin de comparaison.
		expect(existsSync(join(diffRoot(), diffId))).toBe(false);
		// Plus de comparaison en cours : on peut en relancer une (annulée de suite), sans reliquat.
		const again = await post("/api/uv/diff", { source: v1, destination: v2 });
		expect(again.status).toBe(202);
		expect((await post(`/api/uv/diff/${again.body.diffId}/cancel`)).body).toEqual({ cancelled: true });
		// Le dossier du run annulé disparaît dès que l'export en cours se termine (le processus est tué).
		const leftovers = () => (existsSync(diffRoot()) ? readdirSync(diffRoot()).filter((n) => n !== diffId) : []);
		for (let i = 0; i < 100 && leftovers().length > 0; i++) await Bun.sleep(300);
		expect(leftovers()).toEqual([]);
		expect((await json(`/api/uv/diff/${again.body.diffId}`)).body.status).toBe("cancelled");
	}, 20 * 60_000);

	test("C d'une paire", async () => {
		const pair = (result.matches as Json[]).find((m) => m.status === "changed")!;
		const left = await json(`/api/uv/diff/function?project=${v1}&address=${pair.sourceAddress}`);
		const right = await json(`/api/uv/diff/function?project=${v2}&address=${pair.destinationAddress}`);
		expect(left.status).toBe(200);
		expect(right.status).toBe(200);
		expect(left.body.name).toBe(pair.sourceFunction);
		expect(right.body.c).toContain(pair.destinationFunction);
		expect(left.body.c).not.toEqual(right.body.c);
		console.log(`[it] C v1 : ${left.body.c.split("\n").length} lignes ; C v2 : ${right.body.c.split("\n").length} lignes`);
	}, 120_000);

	test("transfert des noms : renommer dans v1, apply, retrouver dans v2, undo", async () => {
		const pair = (result.matches as Json[]).find((m) => m.status === "changed")!;
		const NEW = "uv_g14_renamed";

		await open(v1);
		const target = (await functions()).find((f) => f.name === pair.sourceFunction)!;
		expect(target).toBeDefined();
		const renamed = await post("/api/uv/edits", { action: "rename", target: target.id.startsWith("/function/") ? target.id : `/function/${target.id}`, value: NEW });
		expect(renamed.status).toBe(200);
		expect((await functions()).map((f) => f.name)).toContain(NEW);

		await open(v2);
		expect((await functions()).map((f) => f.name)).not.toContain(NEW);
		const applied = await post("/api/uv/diff/apply", {
			source: v1,
			destination: v2,
			matches: [{ sourceAddress: pair.sourceAddress, destinationAddress: pair.destinationAddress }],
			what: ["names"],
		});
		console.log(`[it] apply : ${applied.status} ${JSON.stringify(applied.body)}`);
		expect(applied.status).toBe(200);
		expect(applied.body.applied).toBe(1);
		expect(applied.body.counts).toMatchObject({ names: 1 });
		expect((await functions()).map((f) => f.name)).toContain(NEW);
		expect((await functions()).map((f) => f.name)).not.toContain(pair.destinationFunction);

		const journal = await json("/api/uv/edits");
		expect(journal.body.undo.filter((e: Json) => e.action === "script-run")).toHaveLength(1);
		const undone = await post("/api/uv/edits/undo");
		expect(undone.status).toBe(200);
		const after = (await functions()).map((f) => f.name);
		expect(after).toContain(pair.destinationFunction);
		expect(after).not.toContain(NEW);
	}, 20 * 60_000);

	test("Rizin : 422 unsupported-for-engine", async () => {
		const rz = await create("hello-v1", "rizin");
		await waitReady(rz);
		const out = await post("/api/uv/diff", { source: rz, destination: v2 });
		expect(out.status).toBe(422);
		expect(out.body.error?.code ?? out.body.code).toBe("unsupported-for-engine");
	}, 10 * 60_000);
});
