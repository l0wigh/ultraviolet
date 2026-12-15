/**
 * Routes de patching (P1) — sur un projet **ghidra** avec un faux
 * `analyzeHeadless` (il écrit un `model.json` réduit) : la couche commune, le
 * Hex, l'export et le `.dif` ne dépendent d'aucun moteur réel.
 *
 * Les chemins qui ont besoin de Ghidra (`invert`, `nop`, `asm`) sont prouvés
 * sur le conteneur (7779) et dans la PR.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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

/**
 * Modèle Ghidra réduit : une fonction à `ADDRESS` (image `0x400000`, comme
 * `/bin/ls` lu ici).
 */
const MODEL = {
	program: "sample",
	modelVersion: 12,
	imageBase: "0x400000",
	functions: [
		{
			entry: "00404870",
			name: "target",
			size: 0x10,
			signature: "void target(void)",
			c: "void target(void){}",
			tokens: [],
			params: [],
			locals: [],
			highvars: [],
		},
	],
	imports: [],
	exports: [],
	segments: [],
	strings: [],
	names: [],
	literals: [],
	calls: [],
	xrefs: [],
	disasm: [],
};

async function setup(): Promise<Context> {
	// Faux `analyzeHeadless` : écrit le modèle (dernier argument) puis sort.
	const scratch = mkdtempSync(join(tmpdir(), "uv-patches-"));
	const fake = join(scratch, "analyze.sh");
	const fixturePath = join(scratch, "model.json");
	writeFileSync(fixturePath, JSON.stringify(MODEL));
	// Le script `ApplyEdit` répond par la ligne de succès d'un patch d'octets ;
	// `ExportModel` recopie le modèle (le chemin du modèle est son dernier argument).
	writeFileSync(
		fake,
		[
			"#!/bin/sh",
			'for a; do if [ "$p" = ExportModel.java ]; then model="$a"; fi; p="$a"; done',
			`case "$*" in *ApplyEdit.java*) echo "ApplyEdit: UV-PATCH 00404870 2" ;; esac`,
			`case "$*" in *ExportModel.java*) mkdir -p "$(dirname "$model")"; cat "${fixturePath}" > "$model" ;; esac`,
			"exit 0",
			"",
		].join("\n"),
	);
	chmodSync(fake, 0o755);
	const previous = process.env.UV_GHIDRA_ANALYZE;
	process.env.UV_GHIDRA_ANALYZE = fake;
	const harness = makeHarness();
	// `makeHarness` pointe sur son propre faux analyseur : on impose celui de ce fichier.
	process.env.UV_GHIDRA_ANALYZE = fake;
	const { createApp } = await import("../src/app");
	const app = createApp(harness.service, `${harness.dir}/web`);
	cleanups.push(async () => {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
		rmSync(scratch, { recursive: true, force: true });
		if (previous === undefined) delete process.env.UV_GHIDRA_ANALYZE;
		else process.env.UV_GHIDRA_ANALYZE = previous;
	});
	const response = await harness.service.create(uploadRequest(BINARY, "sample", "ghidra"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
	await harness.service.open(id);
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
		const body = (await response.json()) as { patches: unknown[] };
		// `engineSync` disparaît avec le moteur (le champ ne valait `stale` que
		// pour lui) : on n'affirme plus que sur la liste.
		expect(body.patches).toEqual([]);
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
		// `overwritten` vient du listing linéaire (session Ghidra) : absente ici,
		// le champ est vide mais l'aperçu reste possible.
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
			effects: { reload: boolean; functionsChanged: boolean };
		};
		expect(body.patch).toMatchObject({ offset: OFFSET, original: ORIGINAL_HEX, patched: "7420", kind: "bytes" });
		expect(body.effects.reload).toBe(true);
		// Un patch ne change pas l'analyse : la revue de P1 avait relevé que ce
		// champ restait à `true` en dur.
		expect(body.effects.functionsChanged).toBe(false);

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
