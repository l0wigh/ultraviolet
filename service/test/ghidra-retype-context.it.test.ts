/**
 * « Change type… » au clic droit sur les valeurs du C et de l'asm, **vrai Ghidra** :
 *
 *  1. un **temporaire** du C (`iVar1`) se retype, le C suit, `undo` rétablit ;
 *  2. une **variable de pile désignée par un opérande asm** (`[esp + 0x4]`) se retype par la cible que
 *     porte le jeton : le C de la fonction reflète le nouveau type, l'opérande garde sa cible, `undo` rétablit ;
 *  3. une **donnée désignée par un opérande asm** se retype (`/global/0x…`), `undo` rétablit ;
 *  4. un **paramètre que la base ne connaît pas** (`param_1`, fonction jamais typée, binaire sans debug) se
 *     retype et le C suit ; `undo` rétablit.
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1`) ; tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-retype-context.it.test.ts"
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
interface Disasm {
	instructions: Array<{ address: string; mnemonic: string; operands: string; tokens?: Array<{ text: string; token: string; target?: string }> }>;
}

describe.skipIf(!IT)("retype au clic droit : C et asm (Ghidra réel, UV_GHIDRA_IT=1)", () => {
	const saved = { session: process.env.UV_GHIDRA_SESSION };
	const dir = mkdtempSync(join(tmpdir(), "uv-retype-context-it-"));
	process.env.UV_GHIDRA_SESSION = "1";

	afterAll(() => {
		rmSync(dir, { recursive: true, force: true });
		if (saved.session === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved.session;
	});

	test(
		"temporaire du C, variable de pile et donnée depuis l'asm, paramètre inconnu de la base : le C suit, undo rétablit",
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
				const log = (line: string) => console.error(`[it] ${line}`);
				const decompile = (id: string) => get<Code>(`/api/uv/code/decompile?function=${encodeURIComponent(id)}`);
				const disasm = (id: string) => get<Disasm>(`/api/uv/code/disasm?function=${encodeURIComponent(id)}`);
				const current = (target: string) => get<{ type?: string }>(`/api/uv/edits/current?target=${encodeURIComponent(target)}`);
				const textOf = (c: Code, span: Span): string => c.code.split("\n")[span.line]!.slice(span.start, span.end);
				const lineWith = (c: Code, pattern: RegExp): string => c.code.split("\n").find((line) => pattern.test(line))?.trim() ?? "(absente)";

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
					return (await get<{ functions: Array<{ id: string; name: string }> }>("/api/uv/index/functions")).functions;
				};

				// ============ projet 1 : hello-x86-g (paramètres et locales de pile connus)
				const functions = await importProject("hello-x86-g");
				const find = (name: string) => functions.find((fn) => fn.name === name)!;
				const factorial = find("factorial");
				const main = find("main");
				expect(factorial && main).toBeTruthy();

				// ---- 1. temporaire du C
				const before = await decompile(factorial.id);
				const temp = before.spans.find((span) => span.token === "c.variable" && textOf(before, span) === "iVar1");
				expect(temp?.target).toMatch(/\/local\/iVar1$/);
				expect(lineWith(before, /iVar1;/)).toBe("int iVar1;");
				const retypedTemp = await post("/api/uv/edits", { action: "retype", target: temp!.target, value: "long" });
				expect(retypedTemp.status).toBe(200);
				const afterTemp = await decompile(factorial.id);
				log(`temporaire ${temp!.target} : « ${lineWith(before, /iVar1;/)} » → « ${lineWith(afterTemp, /iVar1;/)} »`);
				expect(lineWith(afterTemp, /iVar1;/)).toBe("long iVar1;");
				expect((await post("/api/uv/edits/undo")).status).toBe(200);
				expect(lineWith(await decompile(factorial.id), /iVar1;/)).toBe("int iVar1;");

				// ---- 2. variable de pile depuis l'asm : `mov ecx,dword ptr [esp + 0x4]` → paramètre `n`
				const listing = await disasm(factorial.id);
				const stackOperand = listing.instructions.flatMap((ins) => (ins.tokens ?? []).map((token) => ({ ins, token }))).find(({ token }) => token.target?.includes("/param/"));
				expect(stackOperand).toBeTruthy();
				const stackTarget = stackOperand!.token.target!;
				log(`asm ${stackOperand!.ins.address} ${stackOperand!.ins.mnemonic} ${stackOperand!.ins.operands} : opérande « ${stackOperand!.token.text} » → ${stackTarget}`);
				expect((await current(stackTarget)).type).toBe("int");
				expect(lineWith(before, /factorial\(/)).toContain("int n");
				const retypedStack = await post("/api/uv/edits", { action: "retype", target: stackTarget, value: "char" });
				expect(retypedStack.status).toBe(200);
				const afterStack = await decompile(factorial.id);
				log(`pile ${stackTarget} : « ${lineWith(before, /factorial\(/)} » → « ${lineWith(afterStack, /factorial\(/)} »`);
				expect(lineWith(afterStack, /factorial\(/)).toContain("char n");
				// l'opérande garde sa cible après l'édition
				const relisted = await disasm(factorial.id);
				expect(relisted.instructions.find((ins) => ins.address === stackOperand!.ins.address)?.tokens?.find((token) => token.target)?.target).toBe(stackTarget);
				expect((await post("/api/uv/edits/undo")).status).toBe(200);
				expect(lineWith(await decompile(factorial.id), /factorial\(/)).toContain("int n");
				expect((await current(stackTarget)).type).toBe("int");

				// ---- locale de pile (non paramètre) depuis l'asm : `mov dword ptr [esp],…` de main
				const mainListing = await disasm(main.id);
				const localOperand = mainListing.instructions.flatMap((ins) => (ins.tokens ?? []).map((token) => ({ ins, token }))).find(({ token }) => token.target?.includes("/local/"));
				expect(localOperand).toBeTruthy();
				const localTarget = localOperand!.token.target!;
				const localBefore = (await current(localTarget)).type;
				expect((await post("/api/uv/edits", { action: "retype", target: localTarget, value: "long" })).status).toBe(200);
				expect((await current(localTarget)).type).toBe("long");
				log(`locale ${localTarget} (${localOperand!.ins.operands}) : ${localBefore} → long`);
				expect((await post("/api/uv/edits/undo")).status).toBe(200);
				expect((await current(localTarget)).type).toBe(localBefore);

				// ---- 3. donnée depuis l'asm : un opérande qui désigne une donnée définie
				const dataOperands = mainListing.instructions
					.flatMap((ins) => (ins.tokens ?? []).map((token) => ({ ins, token })))
					.filter(({ token }) => token.target?.startsWith("/global/"));
				expect(dataOperands.length).toBeGreaterThan(0);
				let tried = 0;
				let retypedData = false;
				for (const { ins, token } of dataOperands) {
					const target = token.target!;
					const type = (await call(`/api/uv/edits/current?target=${encodeURIComponent(target)}`));
					if (type.status !== 200) continue;
					const was = ((await type.json()) as { type?: string }).type ?? "";
					const wanted = was === "int" ? "long" : "int";
					const result = await post("/api/uv/edits", { action: "retype", target, value: wanted });
					tried += 1;
					if (result.status !== 200) {
						log(`donnée ${target} (${ins.operands}) : refus ${result.status} ${result.body?.error?.code ?? ""} — l'entrée ne serait pas proposée`);
						continue;
					}
					expect((await current(target)).type).toBe(wanted);
					log(`donnée ${target} (${ins.address} ${ins.operands}) : ${was} → ${wanted}`);
					expect((await post("/api/uv/edits/undo")).status).toBe(200);
					expect((await current(target)).type).toBe(was);
					retypedData = true;
					break;
				}
				expect(tried).toBeGreaterThan(0);
				expect(retypedData).toBe(true);

				// ============ projet 2 : hello-x86 (sans debug) : `param_1` inconnu de la base
				const stripped = await importProject("hello-x86");
				let committed = 0;
				for (const fn of stripped) {
					const code = await decompile(fn.id);
					const param = code.spans.find((span) => span.token === "c.function_parameter" && textOf(code, span) === "param_1");
					if (!param?.target?.endsWith("/local/param_1")) continue;
					const signatureBefore = lineWith(code, new RegExp(`${fn.name}\\(`));
					expect(signatureBefore).toMatch(/\bparam_1\b/);
					const result = await post("/api/uv/edits", { action: "retype", target: param.target, value: "long" });
					expect(result.status).toBe(200);
					const after = await decompile(fn.id);
					const signatureAfter = lineWith(after, new RegExp(`${fn.name}\\(`));
					log(`param inconnu ${fn.name} ${param.target} : « ${signatureBefore} » → « ${signatureAfter} »`);
					expect(signatureAfter).toContain("long param_1");
					// la base le connaît maintenant : sa cible passe par l'index
					expect(after.spans.find((span) => textOf(after, span) === "param_1" && span.token === "c.function_parameter")?.target).toMatch(/\/param\/0$/);
					expect((await post("/api/uv/edits/undo")).status).toBe(200);
					expect(lineWith(await decompile(fn.id), new RegExp(`${fn.name}\\(`))).not.toContain("long param_1");
					committed += 1;
					break;
				}
				expect(committed).toBe(1);
			} finally {
				await service.shutdown();
			}
		},
		30 * 60_000,
	);
});
