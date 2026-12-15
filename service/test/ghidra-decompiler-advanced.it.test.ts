/**
 * G8 — décompileur avancé, **vrai Ghidra** sur `hello-x86` (ELF 32 bits, strippé).
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-decompiler-advanced.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume. Un seul import, un seul Ghidra.
 *   1. options : `commentStyle` change réellement le C de `main` ; persistance dans le projet ; reset.
 *   2. convert / equate : le C **et** le listing ASM montrent la valeur ; undo / redo.
 *   3. split / merge de variables ; undo.
 *   4. call-override (signature invalide → 400) ; undo.
 *   5. slice avant / arrière : jetons du C, jeton de départ inclus.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");
const MAIN = 0x11239; // adresses Ghidra de hello-x86 (cf. docs/CONTRACT-decompiler-advanced.md)
const FACTORIAL = 0x111b6;
const CONST_INSN = 0x1127a; // MOV dword ptr [ESP], 0x5 (argument de factorial dans main)
const CALL_INSN = 0x11281; // CALL factorial

type Json = Record<string, any>;

describe.skipIf(!IT)("G8 — décompileur avancé sur un vrai Ghidra (hello-x86)", () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-g8-it-"));
	const saved = process.env.UV_GHIDRA_SESSION;
	let service: UltravioletService;
	let call: (path: string, init?: RequestInit) => Promise<Response>;
	let projectId = "";
	let main = ""; // adresses du service
	let factorial = "";
	let constInsn = "";
	let callInsn = "";

	const json = async (path: string, init?: RequestInit): Promise<{ status: number; body: Json }> => {
		const response = await call(path, init);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const post = (path: string, body: unknown) => json(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
	const put = (path: string, body: unknown) => json(path, { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
	const edit = (body: Json) => post("/api/uv/edits", body);
	const undo = () => post("/api/uv/edits/undo", {});
	const redo = () => post("/api/uv/edits/redo", {});
	const hex = (n: number) => `0x${n.toString(16)}`;
	const decompileBody = async (address: string): Promise<Json> => {
		const out = await json(`/api/uv/code/decompile?function=${encodeURIComponent(`/function/${address}:ram`)}`);
		expect(out.status).toBe(200);
		return out.body;
	};
	const decompile = async (address: string): Promise<string> => String((await decompileBody(address)).code);
	const asm = async (address: string): Promise<string> => {
		const out = await json(`/api/uv/code/disasm?function=${encodeURIComponent(`/function/${address}:ram`)}`);
		expect(out.status).toBe(200);
		return JSON.stringify(out.body);
	};
	/** Jetons variables du C : `{ id, text }` (le nom vient de la cible `/function/<id>/local/<nom>`). */
	const variables = async (address: string): Promise<Array<{ id: string; text: string }>> => {
		const body = await decompileBody(address);
		const out: Array<{ id: string; text: string }> = [];
		for (const span of body.spans as Array<Json>) {
			const name = /\/local\/([^/]+)$/.exec(String(span.target ?? ""))?.[1];
			if (span.token === "c.variable" && typeof span.id === "string" && name) out.push({ id: span.id, text: name });
		}
		return out;
	};

	beforeAll(async () => {
		delete process.env.UV_GHIDRA_SESSION;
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
		const functions = ((await (await call("/api/uv/index/functions")).json()) as { functions: Array<{ id: string }> }).functions;
		const ids = functions.map((f) => /\/function\/(0x[0-9a-f]+)/.exec(f.id)![1]!);
		const mainEntry = ids.find((id) => (Number.parseInt(id, 16) & 0xfff) === (MAIN & 0xfff));
		expect(mainEntry).toBeDefined();
		const shift = Number.parseInt(mainEntry!, 16) - MAIN;
		main = mainEntry!;
		factorial = hex(FACTORIAL + shift);
		constInsn = hex(CONST_INSN + shift);
		callInsn = hex(CALL_INSN + shift);
		expect(ids).toContain(factorial);
		console.error(`[it] shift=${hex(shift)} main=${main} factorial=${factorial} const=${constInsn} call=${callInsn}`);
	}, 15 * 60_000);

	afterAll(async () => {
		await service?.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved;
	}, 60_000);

	test("options : le style de commentaire change le C de main ; persisté par projet ; reset", async () => {
		const got = await json("/api/uv/decompiler/options");
		expect(got.status).toBe(200);
		expect(got.body.options).toEqual(got.body.defaults);
		expect(got.body.limits.maxInstructions).toEqual({ min: 1, max: 10_000_000 });
		const style = got.body.defaults.commentStyle as string;
		const other = style === "c" ? "cpp" : "c";

		const before = await decompile(main);
		expect(before).toContain(style === "c" ? "/* WARNING" : "// WARNING");
		console.error(`[it] C de main (options par défaut) :\n${before}`);

		const changed = await put("/api/uv/decompiler/options", { options: { commentStyle: other } });
		expect(changed.status).toBe(200);
		expect(changed.body.options.commentStyle).toBe(other);
		const after = await decompile(main);
		expect(after).not.toBe(before);
		expect(after).toContain(other === "c" ? "/* WARNING" : "// WARNING");

		const stored = join(dir, "projects", projectId, "decompiler-options.json");
		expect(existsSync(stored)).toBe(true);
		expect(JSON.parse(readFileSync(stored, "utf8"))).toMatchObject({ commentStyle: other });

		expect((await put("/api/uv/decompiler/options", { options: { maxInstructions: 0 } })).status).toBe(400);
		expect((await put("/api/uv/decompiler/options", { options: { simplification: "nope" } })).status).toBe(400);

		const reset = await put("/api/uv/decompiler/options", { reset: true });
		expect(reset.status).toBe(200);
		expect(reset.body.options).toEqual(got.body.defaults);
		expect(await decompile(main)).toBe(before);
		expect((await json("/api/uv/decompiler/options")).body.options.commentStyle).toBe(style);
	}, 300_000);

	test("convert / equate : le C et le listing montrent la valeur ; undo et redo", async () => {
		const target = `/address/${callInsn}/operand/-1`; // comme le C : la constante d'un argument porte l'adresse du CALL
		const original = await decompile(main);
		expect(original).toMatch(/\w+\(5\);/);
		const originalAsm = await asm(main);

		const bin = await edit({ action: "convert", target, value: "bin", constant: "5" });
		expect(bin.status).toBe(200);
		expect(bin.body.engine).toBe("ghidra");
		const cBin = await decompile(main);
		expect(cBin).toContain("0b00000101");
		console.error(`[it] convert bin :\n${cBin}`);

		const eq = await edit({ action: "equate", target, value: "FLAG_FIVE", constant: "5" });
		expect(eq.status).toBe(200);
		const cEq = await decompile(main);
		expect(cEq).toContain("FLAG_FIVE");
		expect(cEq).not.toContain("0b00000101");
		const asmEq = await asm(main);
		expect(asmEq).toContain("FLAG_FIVE"); // le listing montre le même equate
		expect(originalAsm).not.toContain("FLAG_FIVE");

		expect((await undo()).status).toBe(200); // equate → conversion binaire
		expect(await decompile(main)).toContain("0b00000101");
		expect((await undo()).status).toBe(200); // conversion → d'origine
		expect(await decompile(main)).toBe(original);
		expect(await asm(main)).toBe(originalAsm);
		expect((await redo()).status).toBe(200);
		expect(await decompile(main)).toContain("0b00000101");
		expect((await redo()).status).toBe(200);
		expect(await decompile(main)).toContain("FLAG_FIVE");
		expect((await undo()).status).toBe(200);
		expect((await undo()).status).toBe(200);
		expect(await decompile(main)).toBe(original);

		const bad = await edit({ action: "convert", target, value: "enum:NoSuchEnum", constant: "5" });
		expect(bad.status).toBe(404);
		expect(bad.body.error.code).toBe("enum-not-found");
		const nowhere = await edit({ action: "convert", target, value: "hex", constant: "777" });
		expect(nowhere.status).toBe(422);
		expect(nowhere.body.error.code).toBe("operand-not-found");
	}, 600_000);

	test("split / merge de variables ; undo", async () => {
		const original = await decompile(main);
		const spans = await variables(main);
		const candidates = spans.filter((s) => /^iVar\d+$/.test(s.text));
		expect(candidates.length).toBeGreaterThan(0);
		const known = new Set(spans.map((s) => s.text));

		// la dernière occurrence qui accepte la séparation (un jeton dont la variable tient en une valeur est refusé : 422)
		let afterSplit = "";
		let used = "";
		for (const candidate of [...candidates].reverse()) {
			const split = await edit({ action: "split-var", target: `/function/${main}/local/${candidate.text}`, value: "", token: candidate.id });
			if (split.status === 200) {
				used = candidate.text;
				afterSplit = await decompile(main);
				break;
			}
			expect(split.status).toBe(422);
			expect(split.body.error.code).toBe("cannot-split");
		}
		expect(used).not.toBe("");
		expect(afterSplit).not.toBe(original);
		console.error(`[it] C de main après split de ${used} :\n${afterSplit}`);

		const after = await variables(main);
		// Ghidra renomme la variable d'origine (`param1`) et nomme la nouvelle `<nom>_1`
		const created = after.map((s) => s.text).find((name) => name === `${used}_1`);
		expect(created).toBeDefined();
		const keep = after.find((s) => s.text !== created && !known.has(s.text));
		expect(keep).toBeDefined();
		const merged = await edit({ action: "merge-vars", target: `/function/${main}/local/${keep!.text}`, value: created!, token: keep!.id });
		expect(merged.status).toBe(200);
		expect(await decompile(main)).not.toContain(created!);

		expect((await undo()).status).toBe(200); // merge
		expect(await decompile(main)).toBe(afterSplit);
		expect((await undo()).status).toBe(200); // split
		expect(await decompile(main)).toBe(original);

		const none = await edit({ action: "split-var", target: `/function/${main}/local/nope`, value: "", token: "t999999" });
		expect(none.status).toBe(404);
		expect(none.body.error.code).toBe("token-not-found");
	}, 600_000);

	test("call-override : signature appliquée au site d'appel ; invalide → 400 ; undo", async () => {
		const original = await decompile(main);
		const target = `/address/${callInsn}`;
		const bad = await edit({ action: "call-override", target, value: "long f(long a, long b;" });
		expect(bad.status).toBe(400);
		expect(bad.body.error.code).toBe("invalid-signature");
		console.error(`[it] message de signature invalide : ${bad.body.error.message}`);
		expect(await decompile(main)).toBe(original);

		const ok = await edit({ action: "call-override", target, value: "long f(long a, long b)" });
		expect(ok.status).toBe(200);
		const overridden = await decompile(main);
		expect(overridden).not.toBe(original);
		expect(overridden).toMatch(/\(5,\s*\w+\)/); // l'appel passe maintenant deux arguments
		console.error(`[it] C de main avec override :\n${overridden}`);

		const notCall = await edit({ action: "call-override", target: `/address/${constInsn}`, value: "long f(long a)" });
		expect(notCall.status).toBe(422);
		expect(notCall.body.error.code).toBe("not-a-call");

		expect((await undo()).status).toBe(200);
		expect(await decompile(main)).toBe(original);
		expect((await redo()).status).toBe(200);
		expect(await decompile(main)).toBe(overridden);
		const cleared = await edit({ action: "call-override", target, value: "" });
		expect(cleared.status).toBe(200);
		expect(await decompile(main)).toBe(original);
		expect((await undo()).status).toBe(200);
		expect((await undo()).status).toBe(200);
		expect(await decompile(main)).toBe(original);
	}, 600_000);

	test("slice : jetons du C touchés en avant et en arrière, jeton de départ inclus", async () => {
		const spans = await variables(factorial);
		const variable = spans[0];
		expect(variable).toBeDefined();
		const url = (direction: string, token = variable!.id) =>
			`/api/uv/decompile/slice?function=${encodeURIComponent(`/function/${factorial}:ram`)}&token=${token}&direction=${direction}`;
		const forward = await json(url("forward"));
		expect(forward.status).toBe(200);
		expect(forward.body.tokens).toContain(variable!.id);
		expect(forward.body.count).toBe(forward.body.tokens.length);
		const backward = await json(url("backward"));
		expect(backward.status).toBe(200);
		expect(backward.body.tokens).toContain(variable!.id);
		console.error(`[it] slice depuis ${variable!.id} : avant ${JSON.stringify(forward.body.tokens)} arrière ${JSON.stringify(backward.body.tokens)}`);
		expect((await json(url("sideways"))).status).toBe(400);
		expect((await json(url("forward", "t999999"))).status).toBe(404);
	}, 300_000);
});
