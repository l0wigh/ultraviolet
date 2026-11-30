/**
 * S1 — les routes servies par un handler **agnostique du moteur** ne doivent pas
 * être bloquées par le garde-fou 501 de `app.ts` quand le projet actif est
 * ghidra. On teste le garde-fou lui-même, avec un service factice : les handlers
 * réels (lecture de `display.json`, modèle Ghidra) sont couverts ailleurs.
 */
import { describe, expect, test } from "bun:test";
import { createApp } from "../src/app";
import type { UltravioletService } from "../src/service";

const json = (body: unknown): Response =>
	new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });

const app = createApp(
	{
		activeEngine: () => "ghidra",
		displayState: async () => json({ operands: { "0x404070:0:1": "dec" } }),
		setDisplay: async () => json({ operands: { "0x404070:0:1": "dec" } }),
		disasmLines: async (functionParam: string | null) =>
			json({ epoch: 0, engine: "ghidra", function: functionParam, lines: [] }),
		xrefsAddress: async (address: string | null) =>
			json({ epoch: 0, engine: "ghidra", address, refs: [] }),
	} as unknown as UltravioletService,
	"/tmp/uv-web-inutilise",
);

describe("garde-fou 501 en ghidra", () => {
	test("PUT puis GET /api/uv/display répondent 200 (formats de nombres)", async () => {
		const put = await app.fetch(
			new Request("http://127.0.0.1:7777/api/uv/display", {
				method: "PUT",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ key: "0x404070:0:1", format: "dec" }),
			}),
		);
		expect(put.status).toBe(200);
		const get = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/display"));
		expect(get.status).toBe(200);
		const body = (await get.json()) as { operands: Record<string, string> };
		expect(body.operands["0x404070:0:1"]).toBe("dec");
	});

	test("GET /api/uv/xrefs/address répond 200 (panneau Xrefs)", async () => {
		const response = await app.fetch(
			new Request("http://127.0.0.1:7777/api/uv/xrefs/address?address=0x41d838"),
		);
		expect(response.status).toBe(200);
	});

	test("GET /api/uv/disasm/lines répond 200 (contrat DisasmLines)", async () => {
		const response = await app.fetch(
			new Request("http://127.0.0.1:7777/api/uv/disasm/lines?function=/function/0x40e360"),
		);
		expect(response.status).toBe(200);
	});

	test("une route réellement absente reste en 501 (le garde-fou tient)", async () => {
		const response = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/strings"));
		expect(response.status).toBe(501);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe(
			"not-implemented-for-engine",
		);
	});
});
