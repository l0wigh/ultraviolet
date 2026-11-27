/**
 * Contrat d'import : statut du 201, limites de taille, erreurs de forme.
 *
 * Ces règles sont dans docs/CONTRACT-bloc1.md (« POST /api/uv/projects → 201
 * Project (statut queued) », « 413 au-delà de UV_MAX_UPLOAD_MB ») : elles sont
 * donc testées ici, pas seulement constatées dans le smoke.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { makeHarness, projectJson, uploadRequest, type Harness } from "./helpers";

const harnesses: Harness[] = [];
afterEach(async () => {
	for (const harness of harnesses.splice(0)) {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	}
});

describe("import", () => {
	test("le 201 renvoie le projet au statut queued, même si la file démarre aussitôt", async () => {
		const harness = makeHarness({ fake: "sleeping", analysisTimeoutMs: 60_000 });
		harnesses.push(harness);

		const response = await harness.service.create(uploadRequest(new Uint8Array([1, 2, 3]), "ls"));
		expect(response.status).toBe(201);
		const created = (await response.json()) as { id: string; status: string; sha256: string; size: number };
		expect(created.status).toBe("queued");
		expect(created.size).toBe(3);
		expect(created.sha256).toBe("039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81");

		// La file, elle, l'a bien pris en charge de son côté.
		const stored = await projectJson(harness.service, created.id);
		expect(stored.status).toBe("analyzing");
	});

	test("un fichier trop gros est refusé en 413", async () => {
		const harness = makeHarness({ fake: "succeeding", maxUploadBytes: 16 });
		harnesses.push(harness);

		const response = await harness.service.create(uploadRequest(new Uint8Array(32), "big"));
		expect(response.status).toBe(413);
		expect(await response.json()).toEqual({
			error: { code: "file-too-large", message: "File exceeds the 0 MB limit" },
		});
	});

	test("un fichier vide est refusé en 400", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		harnesses.push(harness);

		const response = await harness.service.create(uploadRequest(new Uint8Array(0), "empty"));
		expect(response.status).toBe(400);
		expect(await response.json()).toMatchObject({ error: { code: "empty-file" } });
	});

	test("un corps non multipart est refusé en 400", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		harnesses.push(harness);

		const response = await harness.service.create(
			new Request("http://127.0.0.1:7777/api/uv/projects", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: '{"file":"nope"}',
			}),
		);
		expect(response.status).toBe(400);
		expect(await response.json()).toMatchObject({ error: { code: "invalid-multipart" } });
	});
});
