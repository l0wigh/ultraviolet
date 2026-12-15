/**
 * File d'attente, limite de temps et annulation — testées avec un faux analyseur.
 *
 * Ce que l'on prouve, avec un faux `analyzeHeadless` (voir `helpers.ts`) :
 *  - une seule analyse tourne à la fois (la seconde reste `queued`) ;
 *  - une analyse qui ne produit pas de modèle marque `failed` ;
 *  - le timeout marque `failed` ET tue le processus (aucun analyseur fantôme qui continue de consommer le CPU) ;
 *  - l'annulation d'un projet en attente marque `cancelled` sans toucher l'analyse active ;
 *  - l'annulation d'une analyse en cours marque `cancelled` (le service attend la fin de l'analyseur ou le timeout).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { formatTimeout } from "../src/process";
import { isAlive, makeHarness, projectJson, readPids, uploadRequest, waitFor, type Harness } from "./helpers";

const harnesses: Harness[] = [];
const track = (harness: Harness): Harness => {
	harnesses.push(harness);
	return harness;
};

afterEach(async () => {
	for (const harness of harnesses.splice(0)) {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	}
});

const createProject = async (harness: Harness, byte: number, name: string): Promise<string> => {
	const response = await harness.service.create(uploadRequest(new Uint8Array([byte]), name));
	expect(response.status).toBe(201);
	return ((await response.json()) as { id: string }).id;
};

describe("file d'attente", () => {
	test("une seule analyse à la fois : la seconde reste queued", async () => {
		// Court : `shutdown`/`cancel` attendent la fin de l'analyse en cours, donc son timeout.
		const harness = track(makeHarness({ fake: "sleeping", analysisTimeoutMs: 1_500 }));
		const first = await createProject(harness, 1, "one");
		const second = await createProject(harness, 2, "two");

		await waitFor(async () => (await projectJson(harness.service, first)).status === "analyzing");
		const [firstState, secondState] = [
			await projectJson(harness.service, first),
			await projectJson(harness.service, second),
		];
		expect(firstState.status).toBe("analyzing");
		expect(secondState.status).toBe("queued");

		// Aucun instant ne doit montrer deux analyses actives.
		const list = JSON.parse(await (await harness.service.list()).text()) as { status: string }[];
		expect(list.filter((project) => project.status === "analyzing").length).toBe(1);
		// La seconde ne doit pas démarrer à la fin de la première pendant l'arrêt.
		await harness.service.cancel(second);
	});

	test("la file reprend après la fin de la première analyse", async () => {
		const harness = track(makeHarness({ fake: "succeeding" }));
		const first = await createProject(harness, 3, "first");
		const second = await createProject(harness, 4, "second");
		await waitFor(async () => (await projectJson(harness.service, first)).status === "ready");
		await waitFor(async () => (await projectJson(harness.service, second)).status === "ready");
		expect((await projectJson(harness.service, first)).status).toBe("ready");
		expect((await projectJson(harness.service, second)).status).toBe("ready");
	});
});

describe("résultat d'analyse", () => {
	test("succès : ready, avec startedAt, finishedAt et elapsedMs", async () => {
		const harness = track(makeHarness({ fake: "succeeding" }));
		const id = await createProject(harness, 7, "ok");
		await waitFor(async () => (await projectJson(harness.service, id)).status === "ready");
		const project = await projectJson(harness.service, id);
		expect(project.status).toBe("ready");
		expect(project.startedAt).toBeString();
		expect(project.finishedAt).toBeString();
		expect(typeof project.elapsedMs).toBe("number");
	});

	test("échec du moteur : failed, sans modèle produit", async () => {
		const harness = track(makeHarness({ fake: "failing" }));
		const id = await createProject(harness, 8, "boom");
		await waitFor(async () => (await projectJson(harness.service, id)).status === "failed");
		const project = await projectJson(harness.service, id);
		expect(project.status).toBe("failed");
		expect(project.error).toBe("Ghidra analysis failed: model.json was not produced in time.");
		// Le diagnostic de l'analyseur reste lisible dans le log du projet.
		expect(readFileSync(join(harness.projectsDir, id, "ghidra", "analyze.log"), "utf8")).toContain("pipebox exploded");
	});

	test("timeout : failed et processus tué", async () => {
		const harness = track(makeHarness({ fake: "sleeping", analysisTimeoutMs: 400 }));
		const id = await createProject(harness, 9, "slow");
		const projectDir = join(harness.projectsDir, id);

		await waitFor(async () => (await projectJson(harness.service, id)).status === "failed", 5_000);
		const project = await projectJson(harness.service, id);
		expect(project.status).toBe("failed");
		expect(String(project.error)).toStartWith("Ghidra analysis failed");

		// L'analyseur doit être mort : sinon l'analyse suivante tournerait en concurrence avec un fantôme.
		await waitFor(() => readPids(projectDir).length === 1, 2_000);
		await waitFor(() => readPids(projectDir).every((pid) => !isAlive(pid)), 3_000);
	});

	test("annulation d'une analyse en cours : cancelled", async () => {
		const harness = track(makeHarness({ fake: "sleeping", analysisTimeoutMs: 500 }));
		const id = await createProject(harness, 10, "cancel-me");
		const projectDir = join(harness.projectsDir, id);
		await waitFor(() => readPids(projectDir).length === 1, 2_000);

		const response = await harness.service.cancel(id);
		expect(response.status).toBe(200);
		expect((await response.json()) as Record<string, unknown>).toMatchObject({ status: "cancelled" });
	});

	test("annulation d'un projet encore queued : cancelled sans rien tuer", async () => {
		const harness = track(makeHarness({ fake: "sleeping", analysisTimeoutMs: 1_500 }));
		const running = await createProject(harness, 11, "running");
		const queued = await createProject(harness, 12, "queued");
		await waitFor(async () => (await projectJson(harness.service, running)).status === "analyzing");

		const response = await harness.service.cancel(queued);
		expect(response.status).toBe(200);
		expect(await response.json()).toMatchObject({ status: "cancelled" });
		// La première continue : annuler un projet en attente ne touche pas l'actif.
		expect((await projectJson(harness.service, running)).status).toBe("analyzing");
	});
});

describe("formatTimeout", () => {
	test("respecte la formulation du contrat", () => {
		expect(formatTimeout(60_000)).toBe("Analysis timed out after 1 min");
		expect(formatTimeout(30 * 60_000)).toBe("Analysis timed out after 30 min");
		expect(formatTimeout(90_000)).toBe("Analysis timed out after 1.5 min");
	});
});
