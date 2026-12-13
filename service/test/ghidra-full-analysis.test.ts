/**
 * Profondeur d'analyse ghidra (`analysis: "default" | "full"`).
 *
 * Contrat : `docs/CONTRACT-analysis.md`. On teste le trajet complet de
 * l'option — multipart → métadonnées du projet → arguments d'`analyzeHeadless`
 * — sans lancer Ghidra : le moteur est instancié sur des chemins factices.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { GhidraEngine, FULL_ANALYSIS_SCRIPT } from "../src/engines/ghidra-engine";
import { makeHarness, projectJson, uploadRequest, type Harness } from "./helpers";

const harnesses: Harness[] = [];
afterEach(async () => {
	for (const harness of harnesses.splice(0)) {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	}
});

const engine = new GhidraEngine({ analyze: "/ghidra/support/analyzeHeadless", scripts: "/app/ghidra-scripts" });

describe("arguments d'analyzeHeadless selon la profondeur", () => {
	test("default : aucun preScript, la commande d'avant", () => {
		const args = engine.analysisArgs("/data/p/ls", "/data/p/ghidra/model.json");
		expect(args).toEqual([
			"/data/p/ghidra/ghidra-gpr",
			"uv",
			"-scriptPath",
			"/app/ghidra-scripts",
			"-import",
			"/data/p/ls",
			"-postScript",
			"CreateMainFromEntry.java",
			"-postScript",
			"ExportModel.java",
			"/data/p/ghidra/model.json",
			"skipDecompile", // export allégé (G2) : le C est demandé à la session
		]);
		expect(args).not.toContain("-preScript");
	});

	test("full : le preScript des analyseurs, avant l'import", () => {
		const args = engine.analysisArgs("/data/p/ls", "/data/p/ghidra/model.json", "full");
		expect(args).toContain("-preScript");
		expect(args[args.indexOf("-preScript") + 1]).toBe(FULL_ANALYSIS_SCRIPT);
		// `-scriptPath` doit précéder `-preScript`, et l'analyse suivre l'import.
		expect(args.indexOf("-scriptPath")).toBeLessThan(args.indexOf("-preScript"));
		expect(args.indexOf("-preScript")).toBeLessThan(args.indexOf("-import"));
		expect(args).toContain("ExportModel.java");
	});

	test("CreateMainFromEntry passe avant ExportModel, dans les deux modes", () => {
		for (const mode of ["default", "full"] as const) {
			const args = engine.analysisArgs("/data/p/ls", "/data/p/ghidra/model.json", mode);
			const main = args.indexOf("CreateMainFromEntry.java");
			const exportModel = args.indexOf("ExportModel.java");
			expect(main).toBeGreaterThan(-1);
			// Le script est bien un `-postScript` et il précède l'export.
			expect(args[main - 1]).toBe("-postScript");
			expect(main).toBeLessThan(exportModel);
			// Il est postérieur à l'import : il analyse le programme importé.
			expect(args.indexOf("-import")).toBeLessThan(main);
		}
	});

	test("la réouverture ne recrée pas main (pas de migration)", () => {
		const reopen = engine.reopenArgs("/data/p/ls", "/data/p/ghidra/model.json");
		expect(reopen).not.toContain("CreateMainFromEntry.java");
	});

	test("analysis `full` ne s'applique qu'à la création, pas au preScript des éditions", () => {
		const reopen = engine.reopenArgs("/data/p/ls", "/data/p/ghidra/model.json");
		expect(reopen).not.toContain("-preScript");
		expect(reopen).toContain("-noanalysis");
	});
});

describe("option `analysis` à la création de projet", () => {
	test("full est persistée et renvoyée par GET /projects/:id", async () => {
		const harness = makeHarness({ fake: "sleeping", analysisTimeoutMs: 60_000 });
		harnesses.push(harness);
		const response = await harness.service.create(uploadRequest(new Uint8Array([1, 2, 3]), "ls", "ghidra", "full"));
		expect(response.status).toBe(201);
		const created = (await response.json()) as { id: string; analysis?: string };
		expect(created.analysis).toBe("full");
		const stored = (await projectJson(harness.service, created.id)) as { analysis?: string };
		expect(stored.analysis).toBe("full");
	});

	test("sans option, un projet ghidra est `default`", async () => {
		const harness = makeHarness({ fake: "sleeping", analysisTimeoutMs: 60_000 });
		harnesses.push(harness);
		const response = await harness.service.create(uploadRequest(new Uint8Array([1, 2, 3]), "ls", "ghidra"));
		const created = (await response.json()) as { id: string; analysis?: string };
		expect(created.analysis).toBe("default");
	});

	test("une valeur inconnue est refusée en 400 invalid-analysis", async () => {
		const harness = makeHarness({ fake: "sleeping", analysisTimeoutMs: 60_000 });
		harnesses.push(harness);
		const response = await harness.service.create(uploadRequest(new Uint8Array([1]), "ls", "ghidra", "turbo"));
		expect(response.status).toBe(400);
		const body = (await response.json()) as { error: { code: string } };
		expect(body.error.code).toBe("invalid-analysis");
	});

	test("sur rizin l'option est ignorée : le projet reste `default`", async () => {
		const harness = makeHarness({ fake: "sleeping", analysisTimeoutMs: 60_000 });
		harnesses.push(harness);
		const response = await harness.service.create(uploadRequest(new Uint8Array([1, 2, 3]), "ls", "rizin", "full"));
		expect(response.status).toBe(201);
		const created = (await response.json()) as { id: string; analysis?: string };
		expect(created.analysis).toBe("default");
	});
});

describe("délai d'analyse pour `full`", () => {
	test("un projet full a un plancher de 60 min, un projet default garde le sien", async () => {
		const harness = makeHarness({ fake: "sleeping", analysisTimeoutMs: 5_000 });
		harnesses.push(harness);
		const full = (await (
			await harness.service.create(uploadRequest(new Uint8Array([1]), "ls", "ghidra", "full"))
		).json()) as { timeoutMs: number };
		expect(full.timeoutMs).toBe(60 * 60_000);
		const normal = (await (
			await harness.service.create(uploadRequest(new Uint8Array([1]), "ls2", "ghidra"))
		).json()) as { timeoutMs: number };
		expect(normal.timeoutMs).toBe(5_000);
	});
});
