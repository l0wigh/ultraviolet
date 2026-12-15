/**
 * Xrefs d'un import (`/dynamic-function/<nom>`), **vrai Ghidra** : ELF (appel par le relais PLT) et PE
 * (appel par la case IAT `call [rip+…]`).
 *
 *  1. `xrefs?target=/dynamic-function/printf` (ELF) rend `main`, avec autant de sites que d'appels
 *     `printf(` dans son C ;
 *  2. `callgraph?direction=callers` d'un import rend les mêmes fonctions ;
 *  3. PE : `fprintf` (IAT) rend la fonction dont le C appelle `fprintf(`, et tous les imports de `hello.exe` sauf
 *     `__C_specific_handler` ont au moins un appelant (avant : 0) ;
 *  4. le nom d'un import appelé par `call [rip+IAT]` pointe `/dynamic-function/<nom>` dans le C (clic → Xrefs) ;
 *     celui d'un import appelé par un relais pointe le relais, dont les appelants sont ceux de l'import.
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 <conteneur> sh -c "cd /app/service && bun test test/ghidra-import-xrefs.it.test.ts"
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
	code: string;
	spans: Span[];
}
interface Callers {
	callers: Array<{ function: string; name: string; count: number }>;
}
interface Node {
	target: string;
	name: string;
	kind: string;
	children?: Node[];
}

describe.skipIf(!IT)("xrefs des imports (Ghidra réel, UV_GHIDRA_IT=1)", () => {
	const saved = { session: process.env.UV_GHIDRA_SESSION };
	const dir = mkdtempSync(join(tmpdir(), "uv-import-xrefs-it-"));
	process.env.UV_GHIDRA_SESSION = "1";

	afterAll(() => {
		rmSync(dir, { recursive: true, force: true });
		if (saved.session === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved.session;
	});

	test(
		"ELF (PLT) et PE (IAT) : un import a ses appelants, le graphe d'appels et le C suivent",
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
				const log = (line: string) => console.error(`[it] ${line}`);
				const enc = encodeURIComponent;
				const importProject = async (file: string) => {
					const form = new FormData();
					form.set("file", new File([readFileSync(join(CORPUS, file))], file));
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
				};
				const callersOf = (name: string) => get<Callers>(`/api/uv/xrefs?target=${enc(`/dynamic-function/${name}`)}`);
				const decompile = (id: string) => get<Code>(`/api/uv/code/decompile?function=${enc(id)}`);
				const occurrences = (code: string, name: string) => code.split("\n").filter((line) => new RegExp(`\\b${name}\\(`).test(line)).length;

				// ============ ELF : appel par le relais PLT
				await importProject("hello-x86-g");
				const printf = await callersOf("printf");
				log(`ELF printf : ${JSON.stringify(printf.callers)}`);
				const main = printf.callers.find((entry) => entry.name === "main");
				expect(main).toBeTruthy();
				const mainCode = await decompile(main!.function);
				log(`ELF main : ${occurrences(mainCode.code, "printf")} appel(s) printf dans le C, ${main!.count} site(s) rendus`);
				expect(main!.count).toBe(occurrences(mainCode.code, "printf"));
				const graph = await get<{ root: Node }>(`/api/uv/callgraph?function=${enc("/dynamic-function/printf")}&direction=callers&depth=1`);
				expect(graph.root).toMatchObject({ target: "/dynamic-function/printf", kind: "import" });
				expect(graph.root.children?.map((child) => child.target)).toEqual(printf.callers.map((entry) => entry.function));
				// le jeton `printf` du C pointe le relais PLT (une fonction du binaire) : ses appelants sont ceux de l'import
				const token = mainCode.spans.find((span) => mainCode.code.split("\n")[span.line]!.slice(span.start, span.end) === "printf");
				log(`ELF main : jeton printf → ${token?.target}`);
				expect(token?.target).toBeTruthy();
				const viaToken = await get<Callers>(`/api/uv/xrefs?target=${enc(token!.target!)}`);
				expect(viaToken.callers.map((entry) => entry.function)).toEqual(printf.callers.map((entry) => entry.function));

				// ============ PE : appel par la case IAT
				await importProject("hello.exe");
				const imports = (await get<{ imports: Array<{ id: string; name: string }> }>("/api/uv/index/imports")).imports;
				const fprintf = await callersOf("fprintf");
				log(`PE fprintf : ${JSON.stringify(fprintf.callers)}`);
				expect(fprintf.callers.length).toBeGreaterThan(0);
				for (const caller of fprintf.callers) {
					expect(occurrences((await decompile(caller.function)).code, "fprintf")).toBeGreaterThan(0);
				}
				// `fprintf` passe par un relais (fonction du binaire) ; `Sleep` est appelé par `call [rip+IAT]` : son jeton
				// pointe l'import, et ses appelants sont ceux de l'import (avant : jeton sans cible)
				const sleep = await callersOf("Sleep");
				log(`PE Sleep : ${JSON.stringify(sleep.callers)}`);
				expect(sleep.callers.length).toBeGreaterThan(0);
				const scode = await decompile(sleep.callers[0]!.function);
				const stoken = scode.spans.find((span) => scode.code.split("\n")[span.line]!.slice(span.start, span.end) === "Sleep");
				log(`PE : jeton Sleep → ${stoken?.target}`);
				expect(stoken?.target).toBe("/dynamic-function/Sleep");
				let withCallers = 0;
				for (const entry of imports) if ((await callersOf(entry.name)).callers.length > 0) withCallers += 1;
				log(`PE : ${withCallers}/${imports.length} imports avec au moins un appelant`);
				// seul `__C_specific_handler` (référencé par les tables de déroulage, jamais appelé) reste sans appelant
				expect(withCallers).toBe(imports.length - 1);
				const unknown = await callersOf("cet_import_n_existe_pas");
				expect(unknown.callers).toEqual([]);
			} finally {
				await service.shutdown();
			}
		},
		30 * 60_000,
	);
});
