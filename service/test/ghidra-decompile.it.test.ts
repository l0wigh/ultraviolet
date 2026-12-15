/**
 * Test d'intégration de la décompilation à la demande (G2) — **vrai Ghidra**.
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1` pour l'activer) ; il tourne dans le conteneur de test :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-decompile.it.test.ts"
 *
 * Il monte un service **dans le processus** sur un dossier de données jetable (`/tmp`), jamais
 * sur le volume. Il importe `ls-x64` (export allégé : aucun C dans le modèle), ouvre 5 fonctions
 * pas encore décompilées (chacune < 1 s) et compare **le texte du C** à celui de l'ancien export
 * complet (`fixtures/ghidra-decompile/ls-x64-full-export.json`, produit par `ExportModel.java`
 * du G1) pour les 389 fonctions. Le préchauffage est coupé : rien ne décompile en cachette.
 *
 * Une seule fonction diffère, `main`, et la différence n'est pas propre au G2 : l'ancien export
 * rend ce texte-là à l'import, un autre quand le projet est rouvert (noms de variables de pile
 * `uStack_98` / `local_98`, mise en forme d'un appel) ; le C à la demande est celui d'un projet
 * rouvert, comme celui de tout ré-export ou de toute édition de l'ancien chemin.
 */
import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus", "ls-x64");
const REFERENCE = JSON.parse(readFileSync(join(import.meta.dir, "fixtures", "ghidra-decompile", "ls-x64-full-export.json"), "utf8")) as {
	functions: Array<{ entry: string; name: string; size: number; c: string; decompiled: boolean }>;
	reopenExport: { functions: Record<string, string> };
};
const MAX_OPEN_MS = 1_000;

interface FunctionEntry {
	id: string;
	name: string;
	size: number;
}

describe.skipIf(!IT)("décompilation à la demande (Ghidra réel, UV_GHIDRA_IT=1)", () => {
	const saved = { session: process.env.UV_GHIDRA_SESSION, prewarm: process.env.UV_GHIDRA_PREWARM };
	const dir = mkdtempSync(join(tmpdir(), "uv-g2-it-"));
	const projectsDir = join(dir, "projects");
	const services: UltravioletService[] = [];

	process.env.UV_GHIDRA_SESSION = "1"; // le préchargement de test l'a mis à 0
	process.env.UV_GHIDRA_PREWARM = "0"; // aucune décompilation en tâche de fond : on mesure l'ouverture

	afterAll(async () => {
		for (const service of services) await service.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		for (const [key, value] of [
			["UV_GHIDRA_SESSION", saved.session],
			["UV_GHIDRA_PREWARM", saved.prewarm],
		] as const) {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
	});

	const newService = (): UltravioletService => {
		const service = new UltravioletService({
			projectsDir,
			cacheDir: join(dir, "cache"),
			stateFile: join(dir, "state.json"),
			analysisTimeoutMs: 20 * 60_000,
		});
		services.push(service);
		return service;
	};

	const api = (service: UltravioletService) => {
		const app = createApp(service, join(dir, "web"));
		return (path: string, init?: RequestInit) => app.fetch(new Request(`http://127.0.0.1:7777${path}`, init));
	};

	test(
		"export allégé, 5 ouvertures < 1 s, C identique à l'ancien export, cache relu après redémarrage",
		async () => {
			mkdirSync(projectsDir, { recursive: true });
			const serviceA = newService();
			const call = api(serviceA);

			// ---- import
			const form = new FormData();
			form.set("file", new File([readFileSync(CORPUS)], "ls-x64"));
			form.set("engine", "ghidra");
			const importStart = Date.now();
			const created = await call("/api/uv/projects", { method: "POST", body: form });
			expect(created.status).toBe(201);
			const { id } = (await created.json()) as { id: string };
			for (;;) {
				const project = (await (await call(`/api/uv/projects/${id}`)).json()) as { status: string; error?: string };
				if (project.status === "ready") break;
				if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
				if (Date.now() - importStart > 10 * 60_000) throw new Error("import trop long");
				await Bun.sleep(250);
			}
			console.error(`[it] import ready en ${Date.now() - importStart} ms`);

			// ---- le modèle est allégé : aucun C
			const modelPath = join(projectsDir, id, "ghidra", "model.json");
			const raw = JSON.parse(readFileSync(modelPath, "utf8")) as { decompileOnDemand?: boolean; functions: Array<{ c: string; decompiled: boolean; tokens: unknown[] }> };
			expect(raw.decompileOnDemand).toBe(true);
			expect(raw.functions.length).toBe(REFERENCE.functions.length);
			expect(raw.functions.every((fn) => fn.c === "" && fn.decompiled === false && fn.tokens.length === 0)).toBe(true);

			// ---- ouverture du projet : la session démarre en tâche de fond
			expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);
			const status = async () => (await (await call("/api/uv/index/status")).json()) as { decompiled: { done: number; total: number } };
			expect((await status()).decompiled).toEqual({ done: 0, total: REFERENCE.functions.length });

			const functions = ((await (await call("/api/uv/index/functions")).json()) as { functions: FunctionEntry[] }).functions;
			expect(functions.length).toBe(REFERENCE.functions.length);
			// même ordre que l'export complet : on rapproche par rang, et on vérifie les noms
			functions.forEach((fn, index) => expect(fn.name).toBe(REFERENCE.functions[index]!.name));
			const idOf = (index: number) => functions[index]!.id;
			const getC = async (index: number): Promise<{ code: string; ms: number }> => {
				const started = performance.now();
				const response = await call(`/api/uv/code/decompile?function=${encodeURIComponent(idOf(index))}`);
				const ms = performance.now() - started;
				expect(response.status).toBe(200);
				return { code: ((await response.json()) as { code: string }).code, ms };
			};

			// la recherche dit qu'elle est partielle, et ne trouve rien (rien n'est décompilé)
			const before = (await (await call("/api/uv/search?q=iVar1")).json()) as { partial: boolean; results: unknown[] };
			expect(before.partial).toBe(true);
			expect(before.results).toEqual([]);

			// ---- échauffement hors mesure : démarrage de la session (~9 s), puis les 40 plus petites fonctions
			// (ce que le préchauffage a déjà fait quand l'utilisateur clique : la JVM et le décompilateur sont chauds)
			const order = functions.map((_, index) => index).sort((a, b) => REFERENCE.functions[a]!.size - REFERENCE.functions[b]!.size);
			const warmed = order.slice(0, 40);
			const warmStart = performance.now();
			for (const index of warmed) expect((await getC(index)).code).toBe(REFERENCE.functions[index]!.c);
			console.error(`[it] échauffement (démarrage de la session compris) : ${Math.round(performance.now() - warmStart)} ms`);

			// ---- 5 fonctions pas encore décompilées : les plus grosses, hors `main` (voir plus bas)
			const mainIndex = REFERENCE.functions.findIndex((fn) => fn.name === "main");
			const five = order
				.filter((index) => index !== mainIndex)
				.slice(-5)
				.reverse();
			expect(five).toHaveLength(5);
			const timings: Array<{ name: string; size: number; ms: number }> = [];
			for (const index of five) {
				const { code, ms } = await getC(index);
				timings.push({ name: REFERENCE.functions[index]!.name, size: REFERENCE.functions[index]!.size, ms: Math.round(ms) });
				expect(ms).toBeLessThan(MAX_OPEN_MS);
				expect(code).toBe(REFERENCE.functions[index]!.c); // identique au texte près à l'ancien export
			}
			console.error(`[it] 5 ouvertures (ms) : ${timings.map((t) => `${t.name}(${t.size}) ${t.ms}`).join(", ")}`);

			// ---- `main` : la plus longue (878 lignes). Plus d'une seconde, mesurée et bornée ; texte = ancien export rouvert
			const main = await getC(mainIndex);
			console.error(`[it] main (878 lignes) : ${Math.round(main.ms)} ms`);
			expect(main.ms).toBeLessThan(10_000);
			expect(main.code).toBe(REFERENCE.reopenExport.functions[REFERENCE.functions[mainIndex]!.entry]!);

			// ---- toutes les autres : le texte est celui de l'ancien export, une à une
			let identical = 0;
			for (const index of order) {
				if (warmed.includes(index) || five.includes(index) || index === mainIndex) continue;
				const { code } = await getC(index);
				expect(code).toBe(REFERENCE.functions[index]!.c);
				identical += 1;
			}
			console.error(`[it] ${identical + warmed.length + five.length} fonctions identiques à l'ancien export à l'import, main identique à l'ancien export rouvert`);

			// ---- tout est décompilé : statut complet, recherche complète, cache disque complet
			expect((await status()).decompiled).toEqual({ done: REFERENCE.functions.length, total: REFERENCE.functions.length });
			const after = (await (await call("/api/uv/search?q=iVar")).json()) as { partial: boolean; results: unknown[] };
			expect(after.partial).toBe(false);
			expect(after.results.length).toBeGreaterThan(0);
			const decompDir = join(projectsDir, id, "ghidra", "decomp");
			expect(readdirSync(decompDir).filter((name) => name.endsWith(".json")).length).toBe(REFERENCE.functions.length);

			// ---- redémarrage du service : le C est relu sur disque, sans session ni nouvelle décompilation
			await serviceA.shutdown();
			const serviceB = newService();
			const callB = api(serviceB);
			expect((await callB(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);
			const restarted = (await (await callB("/api/uv/index/status")).json()) as { decompiled: { done: number; total: number } };
			expect(restarted.decompiled).toEqual({ done: REFERENCE.functions.length, total: REFERENCE.functions.length });
			const started = performance.now();
			const again = await callB(`/api/uv/code/decompile?function=${encodeURIComponent(idOf(five[0]!))}`);
			const againMs = performance.now() - started;
			expect(((await again.json()) as { code: string }).code).toBe(REFERENCE.functions[five[0]!]!.c);
			expect(againMs).toBeLessThan(MAX_OPEN_MS);
			expect(existsSync(decompDir)).toBe(true);
		},
		15 * 60_000,
	);

	test(
		"une édition invalide le C de la fonction et la session le redécompile à l'état courant",
		async () => {
			for (const earlier of services) await earlier.shutdown(); // libère le `.gpr` du test précédent
			const service = newService();
			const call = api(service);
			const projects = (await (await call("/api/uv/projects")).json()) as Array<{ id: string; name: string }>;
			const project = projects.find((entry) => entry.name === "ls-x64");
			expect(project).toBeDefined(); // laissé par le test précédent, dans le même dossier de données
			expect((await call(`/api/uv/projects/${project!.id}/open`, { method: "POST" })).status).toBe(200);
			const functions = ((await (await call("/api/uv/index/functions")).json()) as { functions: FunctionEntry[] }).functions;
			const target = functions.find((fn) => /^FUN_[0-9a-f]+$/.test(fn.name) && fn.size > 0)!;
			const rename = await call("/api/uv/edits", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ action: "rename", target: target.id, value: "g2_it_renamed" }),
			});
			expect(rename.status).toBe(200);
			const response = await call(`/api/uv/code/decompile?function=${encodeURIComponent(target.id)}`);
			const body = (await response.json()) as { code: string; name: string };
			expect(body.name).toBe("g2_it_renamed");
			expect(body.code).toContain("g2_it_renamed");
		},
		5 * 60_000,
	);
});
