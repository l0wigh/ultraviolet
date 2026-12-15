/**
 * Projets d'un moteur retiré (contrat du retrait de l'ancien moteur, R1).
 *
 * Un projet importé avant le retrait n'a pas de champ `engine` (ou en porte un
 * qui n'existe plus). Il n'est **pas migré** : il apparaît en échec, ne s'ouvre
 * pas, et se supprime.
 *
 * La détection ne nomme **pas** le moteur : seul `engine === "ghidra"` est
 * vivant, tout le reste (champ absent ou autre valeur) est « retiré ».
 */
import { describe, expect, test } from "bun:test";
import { mkdirSync, writeFileSync } from "node:fs";
import { makeHarness } from "./helpers";

const MESSAGE = "Rizin projects are no longer supported, delete and re-import";

/** Écrit un projet à l'ancienne (`engine` donné, ou absent) et rend le service qui le lit. */
function seedOld(engine?: string): { service: ReturnType<typeof makeHarness>["service"]; id: string } {
	const harness = makeHarness();
	const id = "old0000001";
	mkdirSync(`${harness.projectsDir}/${id}`, { recursive: true });
	writeFileSync(`${harness.projectsDir}/${id}/bin`, new Uint8Array([0x7f, 0x45, 0x4c, 0x46]));
	writeFileSync(
		harness.stateFile,
		JSON.stringify({
			version: 1,
			projects: [
				{
					id,
					name: "bin",
					size: 4,
					sha256: "x",
					status: "ready",
					createdAt: new Date().toISOString(),
					timeoutMs: 1000,
					...(engine ? { engine } : {}),
				},
			],
		}),
	);
	const service = makeHarness({ projectsDir: harness.projectsDir, stateFile: harness.stateFile }).service;
	return { service, id };
}

describe("projet d'un moteur retiré", () => {
	test("projet `engine: \"rizin\"` du volume : failed, 409 engine-removed, supprimable", async () => {
		const { service, id } = seedOld("rizin");
		const [listed] = (await (await service.list()).json()) as Array<{ status: string; error?: string }>;
		expect(listed!.status).toBe("failed");
		expect(listed!.error).toBe(MESSAGE);
		const opened = await service.open(id);
		expect(opened.status).toBe(409);
		const body = (await opened.json()) as { error: { code: string; message: string } };
		expect(body.error.code).toBe("engine-removed");
		expect(body.error.message).toBe(MESSAGE);
		expect((await service.remove(id)).status).toBe(204);
	});

	test("il est listé failed, avec le message du contrat", async () => {
		const { service } = seedOld();
		// `GET /api/uv/projects` rend un **tableau** (forme actuelle, inchangée).
		const body = (await (await service.list()).json()) as Array<{ status: string; error?: string }>;
		const project = body[0]!;
		expect(project.status).toBe("failed");
		expect(project.error).toBe(MESSAGE);
	});

	test("GET /api/uv/projects/:id donne la même vue", async () => {
		const { service, id } = seedOld();
		const body = (await (await service.get(id)).json()) as { status: string; error?: string };
		expect(body.status).toBe("failed");
		expect(body.error).toBe(MESSAGE);
	});

	test("l'ouvrir répond 409 engine-removed", async () => {
		const { service, id } = seedOld();
		const response = await service.open(id);
		expect(response.status).toBe(409);
		const body = (await response.json()) as { error: { code: string; message: string } };
		expect(body.error.code).toBe("engine-removed");
		expect(body.error.message).toBe(MESSAGE);
	});

	test("il se supprime normalement", async () => {
		const { service, id } = seedOld();
		expect((await service.remove(id)).status).toBe(204);
	});

	test("le projet n'est pas réécrit dans le store par la lecture", async () => {
		const harness = makeHarness();
		const id = "old0000002";
		mkdirSync(`${harness.projectsDir}/${id}`, { recursive: true });
		writeFileSync(
			harness.stateFile,
			JSON.stringify({
				version: 1,
				projects: [
					{
						id,
						name: "bin",
						size: 4,
						sha256: "x",
						status: "ready",
						createdAt: new Date().toISOString(),
						timeoutMs: 1000,
					},
				],
			}),
		);
		const service = makeHarness({ projectsDir: harness.projectsDir, stateFile: harness.stateFile }).service;
		await service.list();
		const stored = JSON.parse(
			(await import("node:fs")).readFileSync(harness.stateFile, "utf8"),
		) as { projects: Array<{ engine?: string; status: string }> };
		expect(stored.projects[0]!.engine).toBeUndefined();
		expect(stored.projects[0]!.status).toBe("ready");
	});
});
