/**
 * G9 — symboles, commentaires, bookmarks, références : **vrai Ghidra** sur `hello-x86` et `cpp-x64`.
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-symbols.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume.
 *   hello-x86 : label créé / renommé / supprimé puis annulé ; commentaire `pre` (et les quatre autres) au-dessus de la ligne ;
 *               bookmark posé, listé, retiré ; référence manuelle visible dans les xrefs puis annulée.
 *   cpp-x64   : arbre des symboles (une classe et ses méthodes, noms démanglés) ; bookmarks d'analyse en lecture seule.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");
const MAIN = 0x11239; // adresses Ghidra de hello-x86
const CONST_INSN = 0x1127a; // MOV dword ptr [ESP], 0x5 dans main
const CALL_INSN = 0x11281; // CALL factorial
const DATA_TARGET = 0x14008;
const LABEL_AT = 0x11300; // octet de padding après main : libre de tout label

type Json = Record<string, any>;

describe.skipIf(!IT)("G9 — symboles sur un vrai Ghidra (hello-x86, cpp-x64)", () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-g9-it-"));
	const saved = process.env.UV_GHIDRA_SESSION;
	let service: UltravioletService;
	let call: (path: string, init?: RequestInit) => Promise<Response>;

	const json = async (path: string, init?: RequestInit): Promise<{ status: number; body: Json }> => {
		const response = await call(path, init);
		return { status: response.status, body: (await response.json()) as Json };
	};
	const send = (method: string, path: string, body?: unknown) =>
		json(path, { method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
	const edit = (body: Json) => send("POST", "/api/uv/edits", body);
	const undo = () => send("POST", "/api/uv/edits/undo", {});
	const redo = () => send("POST", "/api/uv/edits/redo", {});
	const hex = (n: number) => `0x${n.toString(16)}`;

	/** Importe `name` (Ghidra) et l'ouvre ; rend les adresses décalées du service par rapport à celles de Ghidra. */
	const open = async (name: string): Promise<string> => {
		const form = new FormData();
		form.set("file", new File([readFileSync(join(CORPUS, name))], name));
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
		expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);
		return id;
	};

	beforeAll(() => {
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
	});

	afterAll(async () => {
		await service?.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved;
	});

	// ------------------------------------------------------------------ hello-x86
	describe("hello-x86", () => {
		let shift = 0;
		let labelAt = "";
		let constInsn = "";
		let callInsn = "";
		let dataTarget = "";

		beforeAll(async () => {
			await open("hello-x86");
			const functions = ((await (await call("/api/uv/index/functions")).json()) as { functions: Array<{ id: string }> }).functions;
			const ids = functions.map((f) => /\/function\/(0x[0-9a-f]+)/.exec(f.id)![1]!);
			const mainEntry = ids.find((id) => (Number.parseInt(id, 16) & 0xfff) === (MAIN & 0xfff));
			expect(mainEntry).toBeDefined();
			shift = Number.parseInt(mainEntry!, 16) - MAIN;
			labelAt = hex(LABEL_AT + shift);
			constInsn = hex(CONST_INSN + shift);
			callInsn = hex(CALL_INSN + shift);
			dataTarget = hex(DATA_TARGET + shift);
			console.error(`[it] shift=${hex(shift)} label=${labelAt} const=${constInsn} call=${callInsn}`);
		}, 15 * 60_000);

		const namesText = async (): Promise<string> => {
			const out = await json("/api/uv/index/names");
			expect(out.status).toBe(200);
			return JSON.stringify(out.body);
		};
		const lineAt = async (address: string): Promise<Json> => {
			const out = await json(`/api/uv/disasm/linear?address=${address}&before=0&after=4`);
			expect(out.status).toBe(200);
			const line = (out.body.lines as Json[]).find((l) => l.address === address);
			expect(line).toBeDefined();
			return line!;
		};

		test("label : créé, renommé, supprimé, puis tout annulé", async () => {
			const created = await edit({ action: "create-name", target: `/address/${labelAt}`, value: "uv_it_label" });
			expect(created.status).toBe(200);
			expect(created.body.canUndo).toBe(true);
			expect(await namesText()).toContain("uv_it_label");
			// doublon à la même adresse (409) et nom invalide (400)
			expect((await edit({ action: "create-name", target: `/address/${labelAt}`, value: "uv_it_label" })).status).toBe(409);
			expect((await edit({ action: "create-name", target: `/address/${labelAt}`, value: "pas valide" })).status).toBe(400);

			const renamed = await edit({ action: "rename-flag", target: `/address/${labelAt}`, value: "uv_it_renamed" });
			expect(renamed.status).toBe(200);
			const afterRename = await namesText();
			expect(afterRename).toContain("uv_it_renamed");
			expect(afterRename).not.toContain("uv_it_label");

			const removed = await edit({ action: "delete-name", target: `/address/${labelAt}`, value: "" });
			expect(removed.status).toBe(200);
			expect(await namesText()).not.toContain("uv_it_renamed");
			// une entrée de fonction ne se supprime pas
			const main = hex(MAIN + shift);
			expect((await edit({ action: "delete-name", target: `/address/${main}`, value: "" })).status).toBe(422);

			expect((await undo()).status).toBe(200); // supprimé → renommé
			expect(await namesText()).toContain("uv_it_renamed");
			expect((await undo()).status).toBe(200); // renommé → créé
			const afterUndoRename = await namesText();
			expect(afterUndoRename).toContain("uv_it_label");
			expect((await undo()).status).toBe(200); // créé → rien
			expect(await namesText()).not.toContain("uv_it_label");
			expect((await redo()).status).toBe(200);
			expect(await namesText()).toContain("uv_it_label");
			expect((await undo()).status).toBe(200);
			expect(await namesText()).not.toContain("uv_it_label");
		}, 120_000);

		test("commentaires : les cinq types, distincts, visibles dans le flux ASM ; undo", async () => {
			const target = `/address/${constInsn}`;
			const kinds = ["eol", "pre", "post", "plate", "repeatable"] as const;
			for (const kind of kinds) {
				const text = kind === "plate" ? "plate\nligne 2" : `texte ${kind}`;
				const out = await edit({ action: "comment", target, value: text, kind });
				expect(out.status).toBe(200);
			}
			const line = await lineAt(constInsn);
			expect(line.comments).toEqual({ eol: "texte eol", pre: "texte pre", post: "texte post", plate: "plate\nligne 2", repeatable: "texte repeatable" });
			expect(line.comment).toBe("texte eol");
			// `kind` inconnu
			expect((await edit({ action: "comment", target, value: "x", kind: "bogus" })).status).toBe(400);
			// annule le dernier (repeatable) puis le `pre`
			expect((await undo()).status).toBe(200);
			expect((await lineAt(constInsn)).comments.repeatable).toBeUndefined();
			for (let i = 0; i < 4; i++) expect((await undo()).status).toBe(200);
			expect((await lineAt(constInsn)).comments).toBeUndefined();
			// `pre` seul, visible au-dessus de la ligne dans le C comme dans l'ASM
			expect((await edit({ action: "comment", target, value: "avant la ligne", kind: "pre" })).status).toBe(200);
			expect((await lineAt(constInsn)).comments).toEqual({ pre: "avant la ligne" });
			const main = hex(MAIN + shift);
			const decompiled = await json(`/api/uv/rz/decompile?function=${encodeURIComponent(`/function/${main}:ram`)}`);
			expect(decompiled.status).toBe(200);
			expect(String(decompiled.body.code)).toContain("avant la ligne");
			expect((await undo()).status).toBe(200);
			expect((await lineAt(constInsn)).comments).toBeUndefined();
		}, 180_000);

		test("bookmarks : posé, listé (types, lecture seule), retiré, puis annulé", async () => {
			const added = await send("POST", "/api/uv/bookmarks", { address: constInsn, type: "Warning", category: "g9", comment: "à relire" });
			expect(added.status).toBe(201);
			const id = added.body.bookmark.id as string;
			expect(added.body.bookmark).toMatchObject({ type: "Warning", category: "g9", address: constInsn, comment: "à relire", readOnly: false });
			const listed = await json("/api/uv/bookmarks");
			expect(listed.status).toBe(200);
			expect((listed.body.bookmarks as Json[]).some((b) => b.id === id && b.address === constInsn)).toBe(true);
			expect(listed.body.counts.Warning).toBeGreaterThanOrEqual(1);
			const filtered = await json("/api/uv/bookmarks?type=Warning");
			expect((filtered.body.bookmarks as Json[]).every((b) => b.type === "Warning")).toBe(true);
			expect((await json("/api/uv/bookmarks?type=Nope")).status).toBe(400);
			expect((await send("POST", "/api/uv/bookmarks", { address: "0xZZZ", type: "Note" })).status).toBe(400);
			expect((await send("POST", "/api/uv/bookmarks", { address: constInsn, type: "Analysis" })).status).toBe(400);

			const removed = await send("DELETE", `/api/uv/bookmarks?id=${id}`);
			expect(removed.status).toBe(200);
			expect(((await json("/api/uv/bookmarks")).body.bookmarks as Json[]).some((b) => b.id === id)).toBe(false);
			expect((await send("DELETE", `/api/uv/bookmarks?id=${id}`)).status).toBe(404);
			expect((await undo()).status).toBe(200); // retiré → posé
			expect(((await json("/api/uv/bookmarks")).body.bookmarks as Json[]).some((b) => b.address === constInsn && b.type === "Warning")).toBe(true);
			expect((await undo()).status).toBe(200); // posé → rien
			expect(((await json("/api/uv/bookmarks")).body.bookmarks as Json[]).some((b) => b.address === constInsn && b.type === "Warning")).toBe(false);
		}, 120_000);

		test("références manuelles : visible dans les xrefs (source manual), retirée, puis annulée", async () => {
			const xrefsTo = async (address: string): Promise<Json[]> => {
				const out = await json(`/api/uv/xrefs/address?address=${address}`);
				expect(out.status).toBe(200);
				return out.body.refs as Json[];
			};
			expect((await xrefsTo(dataTarget)).some((r) => r.address === constInsn && r.source === "manual")).toBe(false);
			const added = await send("POST", "/api/uv/references", { from: constInsn, to: dataTarget, type: "data", operandIndex: 0 });
			expect(added.status).toBe(201);
			expect(added.body.reference).toMatchObject({ from: constInsn, to: dataTarget, type: "data", operandIndex: 0, source: "manual" });
			const refs = await xrefsTo(dataTarget);
			const manual = refs.find((r) => r.source === "manual");
			expect(manual).toBeDefined();
			expect(JSON.stringify(manual)).toContain(constInsn.replace(/^0x/, ""));
			// doublon, adresse non mappée, type inconnu
			expect((await send("POST", "/api/uv/references", { from: constInsn, to: dataTarget, type: "data", operandIndex: 0 })).status).toBe(409);
			expect((await send("POST", "/api/uv/references", { from: "0xdeadbeef", to: dataTarget, type: "data", operandIndex: 0 })).status).toBe(422);
			expect((await send("POST", "/api/uv/references", { from: constInsn, to: dataTarget, type: "bogus", operandIndex: 0 })).status).toBe(400);
			// une référence automatique ne se supprime pas
			const auto = await send("DELETE", `/api/uv/references?from=${callInsn}&to=${hex(0x111b6 + shift)}&operandIndex=0`);
			expect(auto.status).toBe(422);
			expect(auto.body.error.code).toBe("not-manual");

			const removed = await send("DELETE", `/api/uv/references?from=${constInsn}&to=${dataTarget}&operandIndex=0`);
			expect(removed.status).toBe(200);
			expect((await xrefsTo(dataTarget)).some((r) => r.source === "manual")).toBe(false);
			expect((await undo()).status).toBe(200); // retirée → présente
			expect((await xrefsTo(dataTarget)).some((r) => r.source === "manual")).toBe(true);
			expect((await undo()).status).toBe(200); // présente → absente
			expect((await xrefsTo(dataTarget)).some((r) => r.source === "manual")).toBe(false);
		}, 180_000);
	});

	// ------------------------------------------------------------------ cpp-x64
	describe("cpp-x64", () => {
		beforeAll(async () => {
			await open("cpp-x64");
		}, 15 * 60_000);

		test("arbre : une classe contient ses méthodes, noms démanglés", async () => {
			const out = await json("/api/uv/symbols/tree");
			expect(out.status).toBe(200);
			expect(out.body.engine).toBe("ghidra");
			expect(out.body.root).toMatchObject({ kind: "global", name: "Global" });
			const classes: Json[] = [];
			const functions: Json[] = [];
			const walk = (node: Json) => {
				if (node.kind === "class") classes.push(node);
				if (node.kind === "function" || node.kind === "method") functions.push(node);
				for (const child of (node.children ?? []) as Json[]) walk(child);
			};
			walk(out.body.root);
			expect(classes.length).toBeGreaterThanOrEqual(1);
			const shape = classes.find((c) => c.name === "Shape");
			expect(shape).toBeDefined();
			const methods = (shape!.children as Json[]).filter((c) => c.kind === "method");
			expect(methods.length).toBeGreaterThanOrEqual(1);
			expect(methods.map((m) => m.name)).toContain("describe");
			expect(methods.every((m) => /^0x[0-9a-f]+$/.test(m.address))).toBe(true);
			// démanglé : aucune fonction ne garde un nom `_ZN…`
			expect(functions.some((f) => String(f.name).startsWith("_ZN"))).toBe(false);
		}, 120_000);

		test("bookmarks d'analyse : présents et en lecture seule", async () => {
			const out = await json("/api/uv/bookmarks?type=Analysis");
			expect(out.status).toBe(200);
			const analysis = out.body.bookmarks as Json[];
			expect(analysis.length).toBeGreaterThanOrEqual(1);
			expect(analysis.every((b) => b.type === "Analysis" && b.readOnly === true)).toBe(true);
			const refused = await send("DELETE", `/api/uv/bookmarks?id=${analysis[0]!.id}`);
			expect(refused.status).toBe(422);
			expect(refused.body.error.code).toBe("bookmark-read-only");
		}, 60_000);
	});
});
