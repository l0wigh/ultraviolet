/**
 * File d'attente, limite de temps et annulation — testées avec un faux analyseur.
 *
 * Ce que l'on prouve, indépendamment du moteur :
 *  - une seule analyse tourne à la fois (la seconde reste `queued`) ;
 *  - le timeout marque `failed` avec le message du contrat ET tue le groupe de
 *    processus (aucun analyseur fantôme qui continue de consommer le CPU) ;
 *  - l'annulation d'une analyse en cours marque `cancelled` et tue aussi le groupe.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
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
		const harness = track(makeHarness({ fake: "sleeping", analysisTimeoutMs: 60_000 }));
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

	test("échec du moteur : failed avec la dernière ligne de stderr", async () => {
		const harness = track(makeHarness({ fake: "failing" }));
		const id = await createProject(harness, 8, "boom");
		await waitFor(async () => (await projectJson(harness.service, id)).status === "failed");
		const project = await projectJson(harness.service, id);
		expect(project.status).toBe("failed");
		expect(project.error).toBe("pipebox exploded");
	});

	test("timeout : failed 'timed out' et groupe de processus tué", async () => {
		const harness = track(makeHarness({ fake: "sleeping", analysisTimeoutMs: 400 }));
		const id = await createProject(harness, 9, "slow");
		const projectDir = join(harness.projectsDir, id);

		await waitFor(async () => (await projectJson(harness.service, id)).status === "failed", 5_000);
		const project = await projectJson(harness.service, id);
		expect(project.status).toBe("failed");
		expect(String(project.error)).toStartWith("Analysis timed out after");

		// Parent ET enfant doivent être morts : sinon l'analyse suivante tournerait
		// en concurrence avec un fantôme.
		await waitFor(() => readPids(projectDir).length === 2, 2_000);
		await waitFor(() => readPids(projectDir).every((pid) => !isAlive(pid)), 3_000);
	});

	test("annulation : cancelled immédiat et groupe tué", async () => {
		const harness = track(makeHarness({ fake: "sleeping", analysisTimeoutMs: 60_000 }));
		const id = await createProject(harness, 10, "cancel-me");
		const projectDir = join(harness.projectsDir, id);
		await waitFor(() => readPids(projectDir).length === 2, 2_000);

		const response = await harness.service.cancel(id);
		expect(response.status).toBe(200);
		expect((await response.json()) as Record<string, unknown>).toMatchObject({ status: "cancelled" });

		await waitFor(() => readPids(projectDir).every((pid) => !isAlive(pid)), 3_000);
	});

	test("annulation d'un projet encore queued : cancelled sans rien tuer", async () => {
		const harness = track(makeHarness({ fake: "sleeping", analysisTimeoutMs: 60_000 }));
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
