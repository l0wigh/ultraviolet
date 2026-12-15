/**
 * `GET /api/uv/health` — le service annonce son moteur (Ghidra) et sa version.
 *
 * Les versions viennent de l'image (`UV_GHIDRA_VERSION`) ;
 * absentes, elles valent `unknown` — le service ne devine rien.
 */
import { describe, expect, test } from "bun:test";
import { makeHarness } from "./helpers";

const health = async (): Promise<{ ok: boolean; version: string; engines: Record<string, unknown> }> => {
	const harness = makeHarness();
	const response = harness.service.health();
	expect(response.status).toBe(200);
	return (await response.json()) as { ok: boolean; version: string; engines: Record<string, unknown> };
};

describe("GET /api/uv/health", () => {
	test("annonce ghidra, et seulement lui", async () => {
		const body = await health();
		expect(body.ok).toBe(true);
		expect(Object.keys(body.engines).sort()).toEqual(["ghidra"]);
	});

	test("versions lues dans l'environnement de l'image", async () => {
		const previous = process.env.UV_GHIDRA_VERSION;
		process.env.UV_GHIDRA_VERSION = "11.4.2";
		try {
			const body = await health();
			expect(body.engines).toEqual({ ghidra: "11.4.2" });
		} finally {
			if (previous === undefined) delete process.env.UV_GHIDRA_VERSION;
			else process.env.UV_GHIDRA_VERSION = previous;
		}
	});

	test("sans variable d'environnement, les versions valent unknown", async () => {
		const previous = process.env.UV_GHIDRA_VERSION;
		delete process.env.UV_GHIDRA_VERSION;
		try {
			const body = await health();
			expect(body.engines).toEqual({ ghidra: "unknown" });
		} finally {
			if (previous !== undefined) process.env.UV_GHIDRA_VERSION = previous;
		}
	});

	test("la réponse ne porte plus de trace du moteur retiré", async () => {
		const body = await health();
		expect(JSON.stringify(body)).not.toMatch(/rev\W?ng/i);
		expect(body).not.toHaveProperty("engine");
	});
});
