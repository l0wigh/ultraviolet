/**
 * Renommage et C des **appelants**, **vrai Ghidra** (`hello-x86-g`) : après un renommage, le C d'un
 * appelant montre le nouveau nom et son lien (`span.target`) mène à la fonction ; l'annulation rétablit
 * l'ancien nom chez l'appelant. Même contrôle pour une signature et pour une donnée globale ; le listing ASM garde la
 * même cible avant comme après.
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-rename-propagation.it.test.ts"
 *
 * Service **dans le processus** sur un dossier jetable (`/tmp`), jamais sur le volume.
 */
import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus");

interface Span {
	line: number;
	start: number;
	end: number;
	token: string;
	target?: string;
}
interface Code {
	function: string;
	name: string;
	code: string;
	spans: Span[];
}

describe.skipIf(!IT)("renommage → C des appelants (Ghidra réel, UV_GHIDRA_IT=1)", () => {
	const saved = { session: process.env.UV_GHIDRA_SESSION };
	const dir = mkdtempSync(join(tmpdir(), "uv-rename-callers-it-"));
	process.env.UV_GHIDRA_SESSION = "1";

	afterAll(() => {
		rmSync(dir, { recursive: true, force: true });
		if (saved.session === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved.session;
	});

	test(
		"fonction, signature et globale : l'appelant suit, le lien reste cliquable, l'annulation rétablit",
		async () => {
			mkdirSync(join(dir, "projects"), { recursive: true });
			const service = new UltravioletService({
				projectsDir: join(dir, "projects"),
				cacheDir: join(dir, "cache"),
				stateFile: join(dir, "state.json"),
				analysisTimeoutMs: 20 * 60_000,
			});
			try {
				const app = createApp(service, join(dir, "web"));
				const call = (path: string, init?: RequestInit) => app.fetch(new Request(`http://127.0.0.1:7777${path}`, init));
				const get = async <T>(path: string): Promise<T> => {
					const response = await call(path);
					expect(response.status).toBe(200);
					return (await response.json()) as T;
				};
				const post = async (path: string, body?: unknown) => {
					const response = await call(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body ?? {}) });
					return { status: response.status, body: (await response.json()) as Record<string, any> };
				};
				const decompile = (id: string) => get<Code>(`/api/uv/code/decompile?function=${encodeURIComponent(id)}`);
				const textOf = (c: Code, span: Span): string => c.code.split("\n")[span.line]!.slice(span.start, span.end);
				/** Span d'un nom dans le C d'une fonction, et sa cible (`undefined` : plus cliquable). */
				const spanOf = (c: Code, name: string): Span | undefined => c.spans.find((span) => textOf(c, span) === name);
				const log = (line: string) => console.error(`[it] ${line}`);

				// ---- import
				const form = new FormData();
				form.set("file", new File([readFileSync(join(CORPUS, "hello-x86-g"))], "hello-x86-g"));
				form.set("engine", "ghidra");
				const created = await call("/api/uv/projects", { method: "POST", body: form });
				expect(created.status).toBe(201);
				const { id } = (await created.json()) as { id: string };
				const started = Date.now();
				for (;;) {
					const project = await get<Record<string, any>>(`/api/uv/projects/${id}`);
					if (project.status === "ready") break;
					if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
					if (Date.now() - started > 10 * 60_000) throw new Error("import trop long");
					await Bun.sleep(500);
				}
				expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);

				const functions = (await get<{ functions: Array<{ id: string; name: string }> }>("/api/uv/index/functions")).functions;
				const find = (name: string) => functions.find((fn) => fn.name === name)!;
				const main = find("main");
				const factorial = find("factorial");
				const vowels = find("count_vowels"); // appelée par main
				const add = find("add"); // en ligne dans main (le C n'y appelle rien) : sert de témoin
				expect(main && factorial && vowels && add).toBeTruthy();

				// ---- avant : l'appelant nomme `factorial`, lien vers la fonction
				const before = await decompile(main.id);
				expect(spanOf(before, "factorial")?.target).toBe(factorial.id);
				const callSite = async (): Promise<string | undefined> => {
					const listing = await get<{ instructions: Array<{ mnemonic: string; targetFunction?: string }> }>(`/api/uv/code/disasm?function=${encodeURIComponent(main.id)}`);
					return listing.instructions.find((ins) => ins.targetFunction === factorial.id)?.mnemonic;
				};
				expect(await callSite()).toBe("call");

				// ---- renommage d'une fonction appelée par main
				expect((await post("/api/uv/edits", { action: "rename", target: factorial.id, value: "fact_it" })).status).toBe(200);
				const renamed = await decompile(main.id);
				log(`main après rename : ${renamed.code.split("\n").filter((l) => l.includes("fact")).map((l) => l.trim()).join(" | ")} ; cible ${spanOf(renamed, "fact_it")?.target}`);
				expect(spanOf(renamed, "factorial")).toBeUndefined();
				expect(spanOf(renamed, "fact_it")?.target).toBe(factorial.id);
				expect(renamed.code).not.toContain("= factorial(");
				expect(await callSite()).toBe("call"); // le listing ASM garde le même lien
				// la fonction renommée elle-même
				expect((await decompile(factorial.id)).code).toContain("fact_it");

				// ---- annulation : l'ancien nom revient chez l'appelant
				expect((await post("/api/uv/edits/undo")).status).toBe(200);
				const undone = await decompile(main.id);
				expect(spanOf(undone, "fact_it")).toBeUndefined();
				expect(spanOf(undone, "factorial")?.target).toBe(factorial.id);
				log(`main après undo : cible ${spanOf(undone, "factorial")?.target}`);

				// ---- rétablissement (redo) : le nouveau nom revient
				expect((await post("/api/uv/edits/redo")).status).toBe(200);
				expect(spanOf(await decompile(main.id), "fact_it")?.target).toBe(factorial.id);
				expect((await post("/api/uv/edits/undo")).status).toBe(200);

				// ---- signature : le nom change dans le prototype, l'appelant suit
				const signature = await post("/api/uv/edits", { action: "signature", target: vowels.id, value: "int vowels_sig(char *s)" });
				expect(signature.status).toBe(200);
				const addCaller = await decompile(main.id);
				expect(spanOf(addCaller, "count_vowels")).toBeUndefined();
				expect(spanOf(addCaller, "vowels_sig")?.target).toBe(vowels.id);
				expect((await post("/api/uv/edits/undo")).status).toBe(200);
				expect(spanOf(await decompile(main.id), "count_vowels")?.target).toBe(vowels.id);

				// ---- donnée globale (`__dso_handle`, lue par `__do_global_dtors_aux`) : même contrat
				const reader = find("__do_global_dtors_aux");
				const readerBefore = await decompile(reader.id);
				const global = readerBefore.spans.find((span) => span.target?.startsWith("/global/"));
				expect(global).toBeTruthy();
				const oldName = textOf(readerBefore, global!);
				expect((await post("/api/uv/edits", { action: "rename", target: global!.target, value: "handle_it" })).status).toBe(200);
				const withGlobal = await decompile(reader.id);
				expect(spanOf(withGlobal, oldName)).toBeUndefined();
				expect(spanOf(withGlobal, "handle_it")?.target).toBe(global!.target);
				expect((await post("/api/uv/edits/undo")).status).toBe(200);
				expect(spanOf(await decompile(reader.id), oldName)?.target).toBe(global!.target);
				log(`globale ${oldName} → handle_it → ${oldName} : ok (${global!.target})`);

				// ---- une fonction qui ne référence pas factorial garde son C (pas de vidage global)
				const addBefore = (await decompile(add.id)).code;
				expect((await post("/api/uv/edits", { action: "rename", target: factorial.id, value: "fact_it2" })).status).toBe(200);
				expect((await decompile(add.id)).code).toBe(addBefore);
				expect((await post("/api/uv/edits/undo")).status).toBe(200);
			} finally {
				await service.shutdown();
			}
		},
		20 * 60_000,
	);
});
