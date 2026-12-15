/**
 * G7 — attributs de fonction et frame de pile, **vrai Ghidra** sur `hello-x86` (ELF 32 bits, strippé).
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-function-attrs.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume. Un seul import, un seul Ghidra.
 *   1. `noreturn` sur `factorial` (0x111b6) : le C de l'appelant `main` (0x11239) perd le code mort après l'appel ; undo.
 *   2. `set-cc` : convention différente de l'actuelle, lue par `GET …/attributes` ; undo.
 *   3. frame : création d'une variable de pile, renommage, retypage ; undo ×3 ; renommage d'une variable existante
 *      reflété dans le C.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");
const FACTORIAL = 0x111b6; // adresses Ghidra de hello-x86 (cf. docs/CONTRACT-function-attrs.md)
const MAIN = 0x11239;

type Json = Record<string, any>;

describe.skipIf(!IT)("G7 — attributs de fonction et frame sur un vrai Ghidra (hello-x86)", () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-g7-it-"));
	const saved = process.env.UV_GHIDRA_SESSION;
	let service: UltravioletService;
	let call: (path: string, init?: RequestInit) => Promise<Response>;
	let factorial = ""; // adresses du service
	let main = "";

	const json = async (path: string, init?: RequestInit): Promise<{ status: number; body: Json }> => {
		const response = await call(path, init);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const post = (path: string, body: unknown) => json(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
	const undo = () => post("/api/uv/edits/undo", {});
	const hex = (n: number) => `0x${n.toString(16)}`;
	const decompile = async (address: string): Promise<string> => {
		const out = await json(`/api/uv/code/decompile?function=${encodeURIComponent(`/function/${address}:ram`)}`);
		expect(out.status).toBe(200);
		return String(out.body.code);
	};
	const attributes = (address: string) => json(`/api/uv/functions/${address}/attributes`);
	const frame = (address: string) => json(`/api/uv/functions/${address}/frame`);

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
		form.set("file", new File([readFileSync(join(CORPUS, "hello-x86"))], "hello-x86"));
		form.set("engine", "ghidra");
		const created = await call("/api/uv/projects", { method: "POST", body: form });
		expect(created.status).toBe(201);
		const projectId = ((await created.json()) as { id: string }).id;
		const started = Date.now();
		for (;;) {
			const project = (await (await call(`/api/uv/projects/${projectId}`)).json()) as Json;
			if (project.status === "ready") break;
			if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
			if (Date.now() - started > 10 * 60_000) throw new Error("import trop long");
			await Bun.sleep(500);
		}
		expect((await call(`/api/uv/projects/${projectId}/open`, { method: "POST" })).status).toBe(200);

		const model = JSON.parse(readFileSync(join(dir, "projects", projectId, "ghidra", "model.json"), "utf8")) as { imageBase: string };
		const ghidraBase = Number.parseInt(model.imageBase, 16);
		const functions = ((await (await call("/api/uv/index/functions")).json()) as { functions: Array<{ id: string }> }).functions;
		const ids = functions.map((f) => /\/function\/(0x[0-9a-f]+)/.exec(f.id)![1]!);
		// le service et Ghidra n'ont pas le même imageBase : on retrouve l'écart par l'entrée de `main`
		const mainEntry = ids.find((id) => (Number.parseInt(id, 16) & 0xfff) === (MAIN & 0xfff));
		expect(mainEntry).toBeDefined();
		const shift = Number.parseInt(mainEntry!, 16) - MAIN;
		main = mainEntry!;
		factorial = hex(FACTORIAL + shift);
		expect(ids).toContain(factorial);
		console.error(`[it] imageBase=${hex(ghidraBase)} shift=${hex(shift)} main=${main} factorial=${factorial}`);
	}, 15 * 60_000);

	afterAll(async () => {
		await service?.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved;
	}, 60_000);

	test("noreturn : le C de l'appelant perd le code mort après l'appel ; clear et undo le restituent", async () => {
		const info = await attributes(factorial);
		expect(info.status).toBe(200);
		expect(info.body.noReturn).toBe(false);
		const before = await decompile(main);
		console.error(`[it] C de main avant noreturn :\n${before}`);
		expect(before).not.toContain("does not return");
		const lastCall = /(\w+)\(5\);/.exec(before);
		expect(lastCall).not.toBeNull();

		const marked = await post("/api/uv/edits", { action: "noreturn", target: `/function/${factorial}:ram`, value: "" });
		expect(marked.status).toBe(200);
		expect(marked.body).toMatchObject({ action: "noreturn", before: "false", after: "true", engine: "ghidra" });
		expect((await attributes(factorial)).body.noReturn).toBe(true);
		const afterC = await decompile(main);
		console.error(`[it] C de main après noreturn :\n${afterC}`);
		expect(afterC).toContain("does not return");
		expect(afterC.length).toBeLessThan(before.length); // le code mort après l'appel a disparu
		expect(afterC).not.toContain("factorial(5)"); // le printf qui suivait l'appel n'est plus décompilé

		// déjà marquée : refus, rien dans le journal
		const again = await post("/api/uv/edits", { action: "noreturn", target: `/function/${factorial}:ram`, value: "" });
		expect(again.status).toBe(409);
		expect(again.body.error.code).toBe("already-noreturn");

		expect((await undo()).status).toBe(200);
		expect((await attributes(factorial)).body.noReturn).toBe(false);
		expect(await decompile(main)).toBe(before);

		// clear-noreturn après un nouveau noreturn, puis undo ×2 (redo non testé ici : couvert par les tests de routes)
		expect((await post("/api/uv/edits", { action: "noreturn", target: `/function/${factorial}:ram`, value: "" })).status).toBe(200);
		const cleared = await post("/api/uv/edits", { action: "clear-noreturn", target: `/function/${factorial}:ram`, value: "" });
		expect(cleared.status).toBe(200);
		expect(cleared.body).toMatchObject({ before: "true", after: "false" });
		expect(await decompile(main)).toBe(before);
		expect((await undo()).status).toBe(200);
		expect((await attributes(factorial)).body.noReturn).toBe(true);
		expect((await undo()).status).toBe(200);
		expect((await attributes(factorial)).body.noReturn).toBe(false);
	}, 10 * 60_000);

	test("set-cc : une convention du compilateur est appliquée, lue, refusée si inconnue, puis annulée", async () => {
		const info = await attributes(factorial);
		const current = info.body.callingConvention as string;
		const choices = info.body.callingConventions as string[];
		console.error(`[it] convention actuelle=${current}, choix=${JSON.stringify(choices)}`);
		expect(choices.length).toBeGreaterThan(2);
		const next = choices.find((name) => name !== current && name !== "unknown" && name !== "default" && name.startsWith("__"));
		expect(next).toBeDefined();

		const changed = await post("/api/uv/edits", { action: "set-cc", target: `/function/${factorial}:ram`, value: next });
		expect(changed.status).toBe(200);
		expect(changed.body).toMatchObject({ action: "set-cc", before: current, after: next, engine: "ghidra" });
		expect((await attributes(factorial)).body.callingConvention).toBe(next);

		const bogus = await post("/api/uv/edits", { action: "set-cc", target: `/function/${factorial}:ram`, value: "__nope" });
		expect(bogus.status).toBe(400);
		expect(bogus.body.error.code).toBe("invalid-value");

		expect((await undo()).status).toBe(200);
		expect((await attributes(factorial)).body.callingConvention).toBe(current);
	}, 10 * 60_000);

	test("frame : créer, renommer, retyper une variable de pile ; undo ; renommage reflété dans le C", async () => {
		const start = await frame(factorial);
		expect(start.status).toBe(200);
		console.error(`[it] frame de factorial : ${JSON.stringify(start.body)}`);
		const names = (body: Json) => (body.variables as Json[]).map((v) => v.name);
		const offset = -start.body.frame.localSize - 16; // sous les locales existantes : un emplacement libre

		const created = await post(`/api/uv/functions/${factorial}/frame`, { action: "create", offset, name: "it_tmp", type: "int" });
		expect(created.status).toBe(200);
		expect(created.body.after).toMatchObject({ offset, name: "it_tmp", kind: "local", size: 4 });
		expect(created.body.undo.at(-1)).toMatchObject({ action: "frame-create" });

		const renamed = await post(`/api/uv/functions/${factorial}/frame`, { action: "rename", offset, name: "it_renamed" });
		expect(renamed.status).toBe(200);
		expect(renamed.body.before.name).toBe("it_tmp");
		expect(names((await frame(factorial)).body)).toContain("it_renamed");

		const retyped = await post(`/api/uv/functions/${factorial}/frame`, { action: "retype", offset, type: "char" });
		expect(retyped.status).toBe(200);
		expect(retyped.body.after).toMatchObject({ name: "it_renamed", type: "char", size: 1 });

		const clash = await post(`/api/uv/functions/${factorial}/frame`, { action: "create", offset, name: "other", type: "int" });
		expect(clash.status).toBe(409);
		expect(clash.body.error.code).toBe("variable-exists");

		// undo ×3 : retype, rename, create
		for (const expected of ["it_renamed", "it_tmp"]) {
			expect((await undo()).status).toBe(200);
			expect(names((await frame(factorial)).body)).toContain(expected);
		}
		expect((await undo()).status).toBe(200);
		expect(names((await frame(factorial)).body)).not.toContain("it_tmp");
		expect(names((await frame(factorial)).body)).not.toContain("it_renamed");

		// paramètre pile : engagé dans le frame par `types.apply` (sinon Ghidra ne le propose qu'à la décompilation),
		// puis renommé par le frame ; le C le reflète ; undo
		const committed = await post("/api/uv/types/apply", { target: `/function/${factorial}/local/param_1`, type: "int" });
		expect(committed.status).toBe(200);
		const param = ((await frame(factorial)).body.variables as Json[]).find((v) => v.kind === "param");
		expect(param).toBeDefined();
		const rename = await post(`/api/uv/functions/${factorial}/frame`, { action: "rename", offset: param!.offset, name: "it_count" });
		expect(rename.status).toBe(200);
		expect(rename.body.after.name).toBe("it_count");
		const c = await decompile(factorial);
		console.error(`[it] C de factorial après renommage du paramètre :\n${c.split("\n").slice(0, 6).join("\n")}`);
		expect(c).toContain("it_count");
		expect((await undo()).status).toBe(200);
		expect(await decompile(factorial)).not.toContain("it_count");
	}, 10 * 60_000);
});
