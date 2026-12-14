/**
 * G10 — recherche multi-modes : **vrai Ghidra** sur `ls-x64` (un binaire de taille réelle, ~140 Ko de code).
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-search.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume. Les adresses attendues sont celles
 * de Ghidra (`0x1048d4`) ; le service les décale d'une constante, calculée sur une fonction connue (`FUN_001072c0`).
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");
const ANCHOR_NAME = "FUN_001072c0";
const ANCHOR = 0x1072c0; // adresse Ghidra de la fonction d'ancrage

type Json = Record<string, any>;

describe.skipIf(!IT)("G10 — recherche sur un vrai Ghidra (ls-x64)", () => {
	const dir = mkdtempSync(join(tmpdir(), "uv-g10-it-"));
	const saved = process.env.UV_GHIDRA_SESSION;
	let service: UltravioletService;
	let call: (path: string, init?: RequestInit) => Promise<Response>;
	let shift = 0;

	const hex = (n: number) => `0x${n.toString(16)}`;
	const search = async (body: Json): Promise<{ status: number; body: Json }> => {
		const response = await call("/api/uv/search", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
		return { status: response.status, body: (await response.json()) as Json };
	};
	/** Adresse Ghidra d'un résultat. */
	const ghidra = (result: Json): number => Number.parseInt(result.address, 16) - shift;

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
		form.set("file", new File([readFileSync(join(CORPUS, "ls-x64"))], "ls-x64"));
		form.set("engine", "ghidra");
		const created = await call("/api/uv/projects", { method: "POST", body: form });
		expect(created.status).toBe(201);
		const id = ((await created.json()) as { id: string }).id;
		const started = Date.now();
		for (;;) {
			const project = (await (await call(`/api/uv/projects/${id}`)).json()) as Json;
			if (project.status === "ready") break;
			if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
			if (Date.now() - started > 15 * 60_000) throw new Error("import trop long");
			await Bun.sleep(1000);
		}
		expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);
		const functions = ((await (await call("/api/uv/index/functions")).json()) as { functions: Array<{ id: string; name: string }> }).functions;
		const anchor = functions.find((entry) => entry.name === ANCHOR_NAME);
		expect(anchor).toBeDefined();
		shift = Number.parseInt(/\/function\/(0x[0-9a-f]+)/.exec(anchor!.id)![1]!, 16) - ANCHOR;
		console.error(`[it] shift=${hex(shift)}`);
	}, 20 * 60_000);

	afterAll(async () => {
		await service?.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved;
	});

	test("bytes : `48 8b ?? 24` → 379 occurrences, la première en 0x1048d4", async () => {
		const out = await search({ mode: "bytes", query: "48 8b ?? 24", limit: 500 });
		expect(out.status).toBe(200);
		expect(out.body.engine).toBe("ghidra");
		expect(out.body.results.length).toBe(379);
		expect(out.body.truncated).toBe(false);
		const first = out.body.results[0];
		expect(ghidra(first)).toBe(0x1048d4);
		expect(first.kind).toBe("bytes");
		expect(first.preview).toBe("48 8b 44 24  ; MOV RAX,qword ptr [RSP + 0x18]");
		expect(first.match).toEqual({ start: 0, length: 11 });
	}, 120_000);

	test("instruction : `mov rax, [rsp+?]` → 117 occurrences ; un motif inconnu est refusé", async () => {
		const out = await search({ mode: "instruction", query: "mov rax, [rsp+?]", limit: 500 });
		expect(out.status).toBe(200);
		expect(out.body.results.length).toBe(117);
		expect(ghidra(out.body.results[0])).toBe(0x1048d4);
		expect(out.body.results[0].preview).toBe("MOV RAX,qword ptr [RSP + 0x18]");
		expect(out.body.results.every((r: Json) => r.kind === "instruction" && r.preview.startsWith("MOV RAX,"))).toBe(true);
		const bad = await search({ mode: "instruction", query: "zzz foo" });
		expect(bad.status).toBe(400);
		expect(bad.body.error.code).toBe("invalid-pattern");
	}, 300_000);

	test("scalar : 4096..8192 → 17 occurrences, la première `CMP RAX,0x12c7`", async () => {
		const out = await search({ mode: "scalar", query: "4096..8192", base: "dec", limit: 500 });
		expect(out.status).toBe(200);
		expect(out.body.results.length).toBe(17);
		const first = out.body.results[0];
		expect(ghidra(first)).toBe(0x105d51);
		expect(first.preview).toBe("CMP RAX,0x12c7");
		expect(first.kind).toBe("scalar");
		expect(first.preview.slice(first.match.start, first.match.start + first.match.length)).toBe("0x12c7");
		const hexForm = await search({ mode: "scalar", query: "0x1000..0x2000", limit: 500 });
		expect(hexForm.body.results.length).toBe(17);
	}, 120_000);

	test("strings : `usage` référencée seulement → 2 chaînes ASCII ; l'UTF-16 est vide", async () => {
		const out = await search({ mode: "strings", query: "usage", referencedOnly: true, minLength: 4, encoding: "ascii", limit: 50 });
		expect(out.status).toBe(200);
		expect(out.body.results.length).toBe(2);
		expect(ghidra(out.body.results[0])).toBe(0x11c0f8);
		expect(out.body.results[0].preview).toBe("Usage: %s [OPTION]... [FILE]...\\n");
		expect(out.body.results[0].kind).toBe("string");
		const wide = await search({ mode: "strings", query: "", encoding: "utf16", limit: 50 });
		expect(wide.status).toBe(200);
		expect(wide.body.results).toEqual([]);
	}, 120_000);

	test("text : commentaires, labels, listing et C (`partial` tant que la décompilation n'est pas finie)", async () => {
		const out = await search({ mode: "text", query: "snprintf", limit: 500 });
		expect(out.status).toBe(200);
		const kinds = new Set(out.body.results.map((r: Json) => r.kind));
		expect(kinds.has("comment") || kinds.has("label") || kinds.has("listing")).toBe(true);
		expect(typeof out.body.partial).toBe("boolean");
		expect(out.body.decompiledTotal).toBeGreaterThan(0);
		expect(out.body.decompiledDone).toBeLessThanOrEqual(out.body.decompiledTotal);
		const comment = out.body.results.find((r: Json) => r.kind === "comment");
		expect(comment).toBeDefined();
		expect(comment.preview).toMatch(/^\[eol\] /);
		const regex = await search({ mode: "text", query: "^call ", regex: true, limit: 20 });
		expect(regex.status).toBe(200);
		expect(regex.body.results.length).toBeGreaterThan(0);
		expect(regex.body.results.every((r: Json) => /^call /i.test(r.preview))).toBe(true);
		const badRegex = await search({ mode: "text", query: "(", regex: true });
		expect(badRegex.status).toBe(400);
		expect(badRegex.body.error.code).toBe("invalid-regex");
	}, 120_000);

	test("pagination : 4 pages de 100 pour 379 résultats, sans doublon ni trou", async () => {
		const seen: string[] = [];
		let cursor: string | undefined;
		let pages = 0;
		for (;;) {
			const out = await search({ mode: "bytes", query: "48 8b ?? 24", limit: 100, cursor });
			expect(out.status).toBe(200);
			pages += 1;
			seen.push(...out.body.results.map((r: Json) => r.address));
			if (!out.body.truncated) {
				expect(out.body.nextCursor).toBeUndefined();
				break;
			}
			expect(out.body.results.length).toBe(100);
			cursor = out.body.nextCursor;
			expect(cursor).toBeDefined();
		}
		expect(pages).toBe(4);
		expect(seen.length).toBe(379);
		expect(new Set(seen).size).toBe(379);
		expect([...seen].sort((a, b) => Number.parseInt(a, 16) - Number.parseInt(b, 16))).toEqual(seen);
		const bad = await search({ mode: "bytes", query: "48 8b ?? 24", cursor: "not-a-cursor" });
		expect(bad.status).toBe(400);
		expect(bad.body.error.code).toBe("invalid-cursor");
	}, 120_000);

	test("motifs invalides : octets impairs, jokers seuls ; sans `mode`, la recherche historique est inchangée", async () => {
		const odd = await search({ mode: "bytes", query: "48 8b 2" });
		expect(odd.status).toBe(400);
		expect(odd.body.error.code).toBe("invalid-pattern");
		expect(odd.body.error.message).toBe('Invalid byte pattern "48 8b 2": odd number of hex nibbles at token 3');
		const wild = await search({ mode: "bytes", query: "?? ??" });
		expect(wild.status).toBe(400);
		const legacy = await search({ query: "usage", limit: 5 });
		expect(legacy.status).toBe(200);
		expect(legacy.body.mode).toBeUndefined();
	}, 60_000);
});
