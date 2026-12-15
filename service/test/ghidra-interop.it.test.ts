/**
 * G13 — interop Ghidra : **vrai Ghidra**, corpus `hello-a64`.
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-interop.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume.
 *
 *   1. aller-retour `.gzf` : export, import → mêmes noms et commentaires, sans ré-analyse ;
 *   2. SARIF : export, puis import sur une copie fraîche → annotations retrouvées ; Rizin → 422 ;
 *   3. export C non vide ; `gcc -fsyntax-only` : critère souple (erreurs listées, jamais bloquantes).
 *
 * `UV_IT_OUT` (optionnel) : dossier où copier `.gzf`, `.sarif` et le zip C, pour inspection hors conteneur.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");
const OUT = process.env.UV_IT_OUT;

type Json = Record<string, any>;

describe.skipIf(!IT)("G13 — interop sur un vrai Ghidra (hello-a64)", () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-g13-it-"));
	const saved = process.env.UV_GHIDRA_SESSION;
	let service: UltravioletService;
	let call: (path: string, init?: RequestInit) => Promise<Response>;

	const json = async (path: string, init?: RequestInit): Promise<{ status: number; body: Json }> => {
		const response = await call(path, init);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const edit = (payload: Json) =>
		json("/api/uv/edits", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });
	const functions = async (): Promise<Array<{ id: string; name: string }>> =>
		((await json("/api/uv/index/functions")).body.functions as Array<{ id: string; name: string }>);
	const names = async () => (await functions()).map((f) => f.name).sort();
	const lineAt = async (address: string): Promise<Json> => {
		const out = await json(`/api/uv/disasm/linear?address=${address}&before=0&after=4`);
		if (out.status !== 200) console.log(`[it] disasm/linear ${address} -> ${out.status} ${JSON.stringify(out.body)}`);
		expect(out.status).toBe(200);
		const line = (out.body.lines as Json[]).find((l) => l.address === address);
		expect(line).toBeDefined();
		return line!;
	};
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
	const create = async (file: File, extra: Record<string, string> = {}): Promise<string> => {
		const form = new FormData();
		form.set("file", file);
		form.set("engine", "ghidra");
		for (const [key, value] of Object.entries(extra)) form.set(key, value);
		const created = await call("/api/uv/projects", { method: "POST", body: form });
		expect(created.status).toBe(201);
		return ((await created.json()) as { id: string }).id;
	};
	const open = async (id: string) => expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);
	const download = async (id: string, format: string) => {
		const response = await call(`/api/uv/projects/${id}/export?format=${format}`);
		expect(response.status).toBe(200);
		return { response, bytes: new Uint8Array(await response.arrayBuffer()) };
	};
	const keep = (name: string, bytes: Uint8Array) => {
		if (!OUT) return;
		mkdirSync(OUT, { recursive: true });
		writeFileSync(join(OUT, name), bytes);
	};

	let sourceId = "";
	let entry = "";
	let renamed = "";
	const COMMENT = "uv g13 commentaire de test";
	const PLATE = "uv g13 plate\nligne 2";
	let sourceNames: string[] = [];
	let gzf: Uint8Array = new Uint8Array();
	let sarif: Uint8Array = new Uint8Array();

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
		copyFileSync(join(CORPUS, "hello-a64"), join(dir, "hello-a64"));
		sourceId = await create(new File([readFileSync(join(CORPUS, "hello-a64"))], "hello-a64"));
		await waitReady(sourceId);
		await open(sourceId);

		// Annotations posées avant les exports : un nom de fonction, deux commentaires (eol et plate) à son entrée.
		const list = await functions();
		const target = list.find((f) => /^FUN_|^fcn|^sub_/i.test(f.name)) ?? list[list.length - 1]!;
		entry = /0x[0-9a-f]+/i.exec(target.id)![0].toLowerCase();
		const rename = await edit({ action: "rename", target: target.id.startsWith("/function/") ? target.id : `/function/${target.id}`, value: "uv_g13_renamed" });
		expect(rename.status).toBe(200);
		renamed = "uv_g13_renamed";
		expect((await edit({ action: "comment", target: `/address/${entry}`, value: COMMENT, kind: "eol" })).status).toBe(200);
		expect((await edit({ action: "comment", target: `/address/${entry}`, value: PLATE, kind: "plate" })).status).toBe(200);
		sourceNames = await names();
		console.log(`[it] source : ${sourceNames.length} fonctions, entrée ${entry}, renommée en ${renamed}`);
	}, 20 * 60_000);

	afterAll(async () => {
		await service?.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved;
	});

	test("gzf : export, import → mêmes noms et commentaires, sans ré-analyse", async () => {
		const out = await download(sourceId, "gzf");
		expect(out.response.headers.get("content-disposition")).toContain("hello-a64.gzf");
		expect(out.bytes.length).toBeGreaterThan(10_000);
		gzf = out.bytes;
		keep("hello-a64.gzf", gzf);

		const started = Date.now();
		const restoredId = await create(new File([gzf], "restored.gzf"));
		const project = await waitReady(restoredId);
		console.log(`[it] import .gzf : ${Date.now() - started} ms, ${gzf.length} octets`);
		expect(project).toMatchObject({ engine: "ghidra", source: "gzf", name: "restored.gzf" });
		await open(restoredId);

		const restored = await names();
		expect(restored).toEqual(sourceNames);
		expect(restored).toContain(renamed);
		const line = await lineAt(entry);
		expect(line.comments).toMatchObject({ eol: COMMENT, plate: PLATE });
	}, 20 * 60_000);

	test("gzf : fichier qui n'est pas une archive → projet en échec (invalid-gzf)", async () => {
		const id = await create(new File([new TextEncoder().encode("ceci n'est pas une archive")], "faux.gzf"));
		const started = Date.now();
		for (;;) {
			const project = (await (await call(`/api/uv/projects/${id}`)).json()) as Json;
			if (project.status === "failed") {
				console.log(`[it] faux .gzf : ${project.code} — ${project.error}`);
				expect(project.code).toBe("invalid-gzf");
				break;
			}
			if (project.status === "ready") throw new Error("un faux .gzf ne doit pas aboutir");
			if (Date.now() - started > 5 * 60_000) throw new Error("trop long");
			await Bun.sleep(500);
		}
	}, 6 * 60_000);

	test("SARIF : export sans octets, import sur une copie fraîche → annotations retrouvées", async () => {
		await open(sourceId);
		const out = await download(sourceId, "sarif");
		expect(out.response.headers.get("content-disposition")).toContain("hello-a64.sarif");
		sarif = out.bytes;
		keep("hello-a64.sarif", sarif);
		const text = new TextDecoder().decode(sarif);
		const doc = JSON.parse(text) as Json;
		expect(Array.isArray(doc.runs)).toBe(true);
		expect(text).toContain(renamed);
		expect(text).not.toContain("Memory Contents");
		console.log(`[it] sarif : ${sarif.length} octets (binaire : ${readFileSync(join(CORPUS, "hello-a64")).length})`);

		const freshId = await create(new File([readFileSync(join(CORPUS, "hello-a64"))], "hello-a64"));
		await waitReady(freshId);
		await open(freshId);
		const before = await names();
		expect(before).not.toContain(renamed);
		expect((await lineAt(entry)).comments?.eol).toBeUndefined();

		const form = new FormData();
		form.set("file", new File([sarif], "hello-a64.sarif"));
		const imported = await json(`/api/uv/projects/${freshId}/import-sarif`, { method: "POST", body: form });
		expect(imported.status).toBe(200);
		expect(imported.body).toMatchObject({ imported: true });
		console.log(`[it] import SARIF : ${JSON.stringify(imported.body)}`);

		expect(await names()).toContain(renamed);
		expect(await names()).toEqual(sourceNames);
		expect((await lineAt(entry)).comments).toMatchObject({ eol: COMMENT, plate: PLATE });

		const bad = new FormData();
		bad.set("file", new File([new TextEncoder().encode("pas du sarif")], "x.sarif"));
		const refused = await json(`/api/uv/projects/${freshId}/import-sarif`, { method: "POST", body: bad });
		expect(refused.status).toBe(422);
		expect(refused.body.error.code).toBe("invalid-sarif");
	}, 20 * 60_000);

	test("export C : zip avec un .c non vide et un .h ; gcc -fsyntax-only (souple)", async () => {
		await open(sourceId);
		const started = Date.now();
		const out = await download(sourceId, "c");
		expect(out.response.headers.get("content-type")).toBe("application/zip");
		expect(out.response.headers.get("content-disposition")).toContain("hello-a64-c.zip");
		keep("hello-a64-c.zip", out.bytes);
		const work = mkdtempSync(join(dir, "c-"));
		writeFileSync(join(work, "out.zip"), out.bytes);
		const unzip = Bun.spawnSync(["unzip", "-o", "-q", join(work, "out.zip"), "-d", work]);
		expect(unzip.exitCode).toBe(0);
		const files = readdirSync(work).filter((f) => f !== "out.zip");
		const c = files.find((f) => f.endsWith(".c"));
		const h = files.find((f) => f.endsWith(".h"));
		console.log(`[it] export C : ${Date.now() - started} ms, zip ${out.bytes.length} octets, fichiers ${files.join(", ")}`);
		expect(c).toBeDefined();
		expect(h).toBeDefined();
		const cText = readFileSync(join(work, c!), "utf8");
		const hText = readFileSync(join(work, h!), "utf8");
		expect(cText.length).toBeGreaterThan(200);
		expect(hText.length).toBeGreaterThan(100);
		expect(cText).toContain(renamed);

		// Critère souple : on liste, on ne bloque pas.
		const gcc = Bun.spawnSync(["sh", "-c", `command -v gcc >/dev/null && gcc -fsyntax-only -w ${c} 2>&1 | grep -c "error:" ; true`], { cwd: work });
		const have = Bun.spawnSync(["sh", "-c", "command -v gcc"]).exitCode === 0;
		console.log(have ? `[it] gcc -fsyntax-only : ${new TextDecoder().decode(gcc.stdout).trim()} erreur(s)` : "[it] gcc absent du conteneur : vérification faite hors conteneur (UV_IT_OUT)");
	}, 20 * 60_000);

	test("garde : export refusé si le projet est inconnu ou le format invalide", async () => {
		expect((await call(`/api/uv/projects/${sourceId}/export?format=zip`)).status).toBe(400);
		expect((await call(`/api/uv/projects/inconnu/export?format=gzf`)).status).toBe(404);
	});
});
