/**
 * Routes de patching (P1) — sur le faux daemon rev.ng : la couche commune, le
 * Hex, l'export, le `.dif` et le fork ne dépendent d'aucun moteur.
 *
 * Les chemins qui ont besoin de rizin (`invert`, `nop`, `asm`) sont prouvés sur
 * le conteneur (7779) et dans la PR : le service n'expose pas d'injection de
 * moteur rizin.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DaemonHandle } from "../src/engine";
import { initialState, startFakeDaemon } from "./fake-model-daemon";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";

interface Context {
	harness: Harness;
	app: ReturnType<typeof import("../src/app").createApp>;
	projectId: string;
}

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

/**
 * Binaire de test : `/bin/ls`, un vrai ELF — la couche a besoin d'un
 * `AddressMap` pour traduire une adresse en offset de fichier (un fichier de
 * huit octets n'est pas mappable, d'où `404 unmapped-address`).
 */
const BINARY = new Uint8Array(readFileSync("/bin/ls"));
/** Adresse mappée de `/bin/ls` (segment de code) et son offset de fichier. */
const ADDRESS = "0x404870";
const OFFSET = 0x4870;
/** Octets réels du fichier à l'offset 4, pour ne pas coder en dur un binaire. */
const ORIGINAL_HEX = Buffer.from(BINARY.slice(OFFSET, OFFSET + 2)).toString("hex");

async function setup(): Promise<Context> {
	const daemon = startFakeDaemon(initialState());
	const handle: DaemonHandle = {
		pid: 4343,
		exited: new Promise<number>(() => undefined),
		logPath: "/tmp/uv-patches-routes.log",
		stop: async () => undefined,
	};
	const harness = makeHarness({
		fake: "succeeding",
		engineBase: `http://127.0.0.1:${daemon.port}`,
		daemonStarter: (): DaemonHandle => handle,
		daemonWaiter: async () => true,
	});
	const { createApp } = await import("../src/app");
	const app = createApp(harness.service, `${harness.dir}/web`);
	const response = await harness.service.create(uploadRequest(BINARY, "sample"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
	await harness.service.open(id);

	cleanups.push(async () => {
		await harness.service.shutdown();
		daemon.stop();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return { harness, app, projectId: id };
}

const get = (context: Context, path: string) => context.app.fetch(new Request(`http://127.0.0.1:7777${path}`));

const post = (context: Context, path: string, body: unknown) =>
	context.app.fetch(
		new Request(`http://127.0.0.1:7777${path}`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		}),
	);

const del = (context: Context, path: string) =>
	context.app.fetch(new Request(`http://127.0.0.1:7777${path}`, { method: "DELETE" }));

describe("liste et hex", () => {
	test("GET /patches est vide au départ", async () => {
		const context = await setup();
		const response = await get(context, "/api/uv/patches");
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({ patches: [], engineSync: "stale" });
	});

	test("le Hex superpose un patches.json écrit à la main", async () => {
		const context = await setup();
		const patchesPath = join(context.harness.projectsDir, context.projectId, "patches.json");
		writeFileSync(
			patchesPath,
			JSON.stringify({
				format: 1,
				patches: [
					{
						id: "p_test",
						address: ADDRESS,
						offset: OFFSET,
						original: ORIGINAL_HEX,
						patched: "7420",
						kind: "bytes",
						source: "74 20",
						at: "2026-12-01T00:00:00Z",
					},
				],
			}),
		);
		const response = await get(context, "/api/uv/binary/bytes?offset=18544&length=2");
		expect(response.status).toBe(200);
		expect([...new Uint8Array(await response.arrayBuffer())]).toEqual([0x74, 0x20]);
		// Hors plage du patch, les octets du fichier restent intacts.
		const untouched = await get(context, "/api/uv/binary/bytes?offset=0&length=2");
		expect([...new Uint8Array(await untouched.arrayBuffer())]).toEqual([...BINARY.slice(0, 2)]);
	});
});

describe("POST", () => {
	test("dryRun renvoie l'aperçu et n'écrit rien", async () => {
		const context = await setup();
		const response = await post(context, "/api/uv/patches", {
			kind: "bytes",
			address: ADDRESS,
			bytes: "74 20",
			dryRun: true,
		});
		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({
			preview: { address: ADDRESS, original: ORIGINAL_HEX, patched: "7420", size: 2, overwritten: [] },
		});
		const list = (await (await get(context, "/api/uv/patches")).json()) as { patches: unknown[] };
		expect(list.patches).toHaveLength(0);
	});

	test("applique un patch et le renvoie dans la liste", async () => {
		const context = await setup();
		const response = await post(context, "/api/uv/patches", { kind: "bytes", address: ADDRESS, bytes: "7420" });
		expect(response.status).toBe(200);
		const body = (await response.json()) as {
			patch: { offset: number; original: string; patched: string; kind: string };
			engineSync: string;
			effects: { reload: boolean };
		};
		expect(body.patch).toMatchObject({ offset: OFFSET, original: ORIGINAL_HEX, patched: "7420", kind: "bytes" });
		expect(body.engineSync).toBe("stale");
		expect(body.effects.reload).toBe(true);
		// Un patch ne change pas l'analyse : la revue de P1 avait relevé que ce
		// champ restait à `true` en dur.
		expect((body.effects as { functionsChanged: boolean }).functionsChanged).toBe(false);

		const bytes = await get(context, "/api/uv/binary/bytes?offset=18544&length=2");
		expect([...new Uint8Array(await bytes.arrayBuffer())]).toEqual([0x74, 0x20]);
	});

	test("un patch identique au fichier ne stocke rien", async () => {
		const context = await setup();
		const response = await post(context, "/api/uv/patches", { kind: "bytes", address: ADDRESS, bytes: ORIGINAL_HEX });
		expect(response.status).toBe(200);
		const body = (await response.json()) as { patch: unknown; patches: unknown[] };
		expect(body.patch).toBeNull();
		expect(body.patches).toHaveLength(0);
	});

	test("des octets invalides répondent 400 invalid-bytes", async () => {
		const context = await setup();
		const response = await post(context, "/api/uv/patches", { kind: "bytes", address: ADDRESS, bytes: "909" });
		expect(response.status).toBe(400);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("invalid-bytes");
	});

	test("une adresse non mappée répond 404 unmapped-address", async () => {
		const context = await setup();
		const response = await post(context, "/api/uv/patches", { kind: "bytes", address: "0x90000000", bytes: "90" });
		expect(response.status).toBe(404);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("unmapped-address");
	});
});

describe("DELETE", () => {
	test("rétablit les octets d'origine", async () => {
		const context = await setup();
		const created = (await (await post(context, "/api/uv/patches", { kind: "bytes", address: ADDRESS, bytes: "7420" })).json()) as {
			patch: { id: string };
		};
		const response = await del(context, `/api/uv/patches/${created.patch.id}`);
		expect(response.status).toBe(200);
		const body = (await response.json()) as { patches: unknown[] };
		expect(body.patches).toHaveLength(0);
		const bytes = await get(context, "/api/uv/binary/bytes?offset=18544&length=2");
		expect([...new Uint8Array(await bytes.arrayBuffer())]).toEqual([...BINARY.slice(OFFSET, OFFSET + 2)]);
	});

	test("un id inconnu répond 404 patch-not-found", async () => {
		const context = await setup();
		const response = await del(context, "/api/uv/patches/p_nope");
		expect(response.status).toBe(404);
		expect(((await response.json()) as { error: { code: string } }).error.code).toBe("patch-not-found");
	});
});

describe("export et .dif", () => {
	test("l'export contient les octets patchés et un nom de fichier", async () => {
		const context = await setup();
		await post(context, "/api/uv/patches", { kind: "bytes", address: ADDRESS, bytes: "7420" });
		const response = await get(context, "/api/uv/patches/export");
		expect(response.status).toBe(200);
		expect(response.headers.get("content-disposition")).toContain("sample.patched");
		const exported = new Uint8Array(await response.arrayBuffer());
		expect(exported.length).toBe(BINARY.length);
		expect([...exported.slice(OFFSET, OFFSET + 2)]).toEqual([0x74, 0x20]);
		expect([...exported.slice(0, OFFSET)]).toEqual([...BINARY.slice(0, OFFSET)]);
	});

	test("le .dif suit le format d'IDA", async () => {
		const context = await setup();
		await post(context, "/api/uv/patches", { kind: "bytes", address: ADDRESS, bytes: "7420" });
		const response = await get(context, "/api/uv/patches/export?format=dif");
		expect(response.status).toBe(200);
		const text = await response.text();
		expect(text.startsWith("This difference file has been created by Ultraviolet\nsample\n")).toBe(true);
		expect(text).toContain(`${(OFFSET + 0).toString(16).toUpperCase().padStart(8, "0")}: `);
		expect(text.trim().split("\n")).toHaveLength(4);
	});
});

describe("fork", () => {
	test("le nouveau projet contient les octets patchés, sans patches.json", async () => {
		const context = await setup();
		await post(context, "/api/uv/patches", { kind: "bytes", address: ADDRESS, bytes: "7420" });
		const response = await post(context, "/api/uv/patches/fork", { name: "sample-fork" });
		expect(response.status).toBe(201);
		const created = (await response.json()) as { id: string; name: string; engine: string };
		expect(created.name).toBe("sample-fork");
		expect(created.engine).toBe("revng");
		await waitFor(async () => JSON.parse(await (await context.harness.service.get(created.id)).text()).status === "ready");
		await context.harness.service.open(created.id);

		const bytes = await get(context, "/api/uv/binary/bytes?offset=18544&length=2");
		expect([...new Uint8Array(await bytes.arrayBuffer())]).toEqual([0x74, 0x20]);
		const list = (await (await get(context, "/api/uv/patches")).json()) as { patches: unknown[] };
		expect(list.patches).toHaveLength(0);
	});
});
