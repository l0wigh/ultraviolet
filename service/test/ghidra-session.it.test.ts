/**
 * Test d'intégration de la session Ghidra persistante — **vrai Ghidra**.
 *
 * Désactivé par défaut (`UV_GHIDRA_IT=1` pour l'activer) ; il tourne dans le
 * conteneur de test, qui a Ghidra :
 *
 *   docker exec -e UV_GHIDRA_IT=1 uv-integ sh -c "cd /app/service && bun test test/ghidra-session.it.test.ts"
 *
 * Il monte un service **dans le processus** sur un dossier de données jetable
 * (`/tmp`), jamais sur le volume du conteneur. Il importe `ls-x64`, fait 10
 * renommages via `POST /api/uv/edits` (p50 < 1 500 ms), puis simule un crash
 * (`kill -9` de la session) et vérifie que les noms sont dans le projet Ghidra :
 * un ré-export complet, lu par un `analyzeHeadless` frais, les relit.
 */
import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { GhidraEngine } from "../src/engines/ghidra-engine";
import { UltravioletService } from "../src/service";

const IT = process.env.UV_GHIDRA_IT === "1";
const CORPUS = join(import.meta.dir, "fixtures", "corpus", "ls-x64");
const MAX_P50_MS = 1_500;

const median = (values: number[]): number => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]!;

interface FunctionEntry {
	id: string;
	name: string;
	size: number;
}

describe.skipIf(!IT)("session Ghidra persistante (Ghidra réel, UV_GHIDRA_IT=1)", () => {
	const saved = { session: process.env.UV_GHIDRA_SESSION };
	const dir = mkdtempSync(join(tmpdir(), "uv-g1-it-"));
	const projectsDir = join(dir, "projects");
	const services: UltravioletService[] = [];

	process.env.UV_GHIDRA_SESSION = "1"; // le préchargement de test l'a mis à 0

	afterAll(async () => {
		for (const service of services) await service.shutdown().catch(() => undefined);
		rmSync(dir, { recursive: true, force: true });
		if (saved.session === undefined) delete process.env.UV_GHIDRA_SESSION;
		else process.env.UV_GHIDRA_SESSION = saved.session;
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

	/** JVM des sessions : `analyzeHeadless` est un script enveloppe, seule la `java` compte. */
	const sessionPids = (): number[] =>
		Bun.spawnSync(["ps", "-eo", "pid=,comm=,args="])
			.stdout.toString()
			.split("\n")
			.map((line) => /^\s*(\d+)\s+(\S+)\s+(.*)$/.exec(line))
			.filter((m): m is RegExpExecArray => m !== null && m[2] === "java" && m[3]!.includes("UvServer.java"))
			.map((m) => Number(m[1]));

	test(
		"10 renommages : p50 < 1 500 ms, présents dans l'index, durables après un crash de la session",
		async () => {
			mkdirSync(projectsDir, { recursive: true });
			const serviceA = newService();
			const call = api(serviceA);

			// ---- import (ls-x64 est dans le corpus du dépôt)
			const form = new FormData();
			form.set("file", new File([readFileSync(CORPUS)], "ls-x64"));
			form.set("engine", "ghidra");
			const created = await call("/api/uv/projects", { method: "POST", body: form });
			expect(created.status).toBe(201);
			const { id } = (await created.json()) as { id: string };
			const importStart = Date.now();
			for (;;) {
				const project = (await (await call(`/api/uv/projects/${id}`)).json()) as { status: string; error?: string };
				if (project.status === "ready") break;
				if (project.status === "failed" || project.status === "cancelled") throw new Error(`import ${project.status}: ${project.error}`);
				if (Date.now() - importStart > 10 * 60_000) throw new Error("import trop long");
				await Bun.sleep(500);
			}
			console.error(`[it] import ready en ${Date.now() - importStart} ms`);

			// ---- ouverture : la session démarre en tâche de fond (~9 s)
			expect((await call(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);
			const listFunctions = async (): Promise<FunctionEntry[]> =>
				((await (await call("/api/uv/index/functions")).json()) as { functions: FunctionEntry[] }).functions;
			const functions = await listFunctions();
			const targets = functions.filter((entry) => /^FUN_[0-9a-f]+$/.test(entry.name) && entry.size > 0).slice(0, 11);
			expect(targets.length).toBe(11);

			const rename = async (target: FunctionEntry, value: string): Promise<number> => {
				const started = performance.now();
				const response = await call("/api/uv/edits", {
					method: "POST",
					headers: { "content-type": "application/json" },
					body: JSON.stringify({ action: "rename", target: target.id, value }),
				});
				const elapsed = performance.now() - started;
				expect(response.status).toBe(200);
				return elapsed;
			};

			// Échauffement hors mesure : attend la fin du démarrage de la session s'il n'est pas terminé.
			await rename(targets[0]!, "it_warmup");
			expect(sessionPids().length).toBe(1); // une session, et une seule

			// ---- 10 renommages mesurés, de 10 fonctions différentes
			const timings: number[] = [];
			const expected: Record<string, string> = { [targets[0]!.id]: "it_warmup" };
			for (let index = 0; index < 10; index++) {
				const target = targets[index + 1]!;
				const value = `it_rename_${index}`;
				timings.push(await rename(target, value));
				expected[target.id] = value;
				// chaque renommage est présent dans l'index tout de suite
				const current = await listFunctions();
				expect(current.find((entry) => entry.id === target.id)?.name).toBe(value);
			}
			const p50 = median(timings);
			console.error(`[it] renommages (ms) : ${timings.map((t) => Math.round(t)).join(", ")} ; p50 = ${Math.round(p50)}`);
			expect(p50).toBeLessThan(MAX_P50_MS);
			expect(sessionPids().length).toBe(1);

			// ---- crash : la session est tuée sans `quit` ni sauvegarde finale
			for (const pid of sessionPids()) process.kill(pid, "SIGKILL");
			await Bun.sleep(500);
			expect(sessionPids()).toEqual([]);
			await serviceA.shutdown();

			// ---- « redémarrage du service » : un service neuf sur les mêmes données
			const serviceB = newService();
			const callB = api(serviceB);
			expect((await callB(`/api/uv/projects/${id}/open`, { method: "POST" })).status).toBe(200);
			const afterRestart = ((await (await callB("/api/uv/index/functions")).json()) as { functions: FunctionEntry[] }).functions;
			for (const [targetId, value] of Object.entries(expected)) {
				expect(afterRestart.find((entry) => entry.id === targetId)?.name).toBe(value);
			}

			// ---- preuve côté Ghidra : l'index ci-dessus vient de `model.json` (patché à chaque édition).
			// Un ré-export complet lit le projet .gpr avec un `analyzeHeadless` frais ; les noms y sont.
			await serviceB.shutdown(); // libère la session de B : le .gpr est à nous
			const engine = new GhidraEngine({
				analyze: process.env.UV_GHIDRA_ANALYZE ?? "/ghidra/support/analyzeHeadless",
				scripts: process.env.UV_GHIDRA_SCRIPTS ?? "/app/ghidra-scripts",
				log: () => undefined,
			});
			const binary = join(projectsDir, id, "ls-x64");
			await engine.reexport(id, binary);
			const model = await engine.model(id, binary);
			expect(model).not.toBeNull();
			const names = new Set((model!.functions as Array<{ name: string }>).map((entry) => entry.name));
			for (const value of Object.values(expected)) expect(names.has(value)).toBe(true);
		},
		15 * 60_000,
	);
});
