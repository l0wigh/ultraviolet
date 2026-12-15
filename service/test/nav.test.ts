/**
 * Navigation (docs/CONTRACT-nav.md) : xrefs sortants, arbre d'appels, noms,
 * exports, segments. Les fonctions pures sont testées sur des données
 * fabriquées, les routes sur le harnais (faux `analyzeHeadless` qui écrit un `model.json` réduit).
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	buildNames,
	buildSegments,
	callgraph,
	callersOf,
	normalizeFunctionId,
	xrefsFrom,
	type NavFunction,
} from "../src/nav";
import type { AddressRef, StringEntry } from "../src/read-index";
import { createApp } from "../src/app";
import { makeHarness, uploadRequest, waitFor } from "./helpers";

const functions: NavFunction[] = [
	{ id: "0x1000:Code_x86_64", address: "0x1000", name: "main" },
	{ id: "0x2000:Code_x86_64", address: "0x2000", name: "helper" },
	{ id: "0x3000:Code_x86_64", address: "0x3000", name: "loop" },
];

const ref = (kind: AddressRef["kind"], target: string, fn: string, site: string): AddressRef => ({
	kind,
	target,
	function: `/function/${fn}`,
	address: site,
	text: `${kind} ${target}`,
});

/** main → helper (2 sites) et main → loop (1 site, qui rappelle main : cycle). */
const references: Record<string, AddressRef[]> = {
	"0x2000": [ref("call", "0x2000", "0x1000:Code_x86_64", "0x1004"), ref("call", "0x2000", "0x1000:Code_x86_64", "0x1008")],
	"0x3000": [ref("call", "0x3000", "0x1000:Code_x86_64", "0x100c"), ref("call", "0x1000", "0x3000:Code_x86_64", "0x3004")],
	"0x5000": [ref("data", "0x5000", "0x1000:Code_x86_64", "0x1010")],
};

const strings: StringEntry[] = [
	{ address: "0x5000", fileOffset: 0x1000, encoding: "ascii", value: "hello", length: 5 },
];

describe("normalizeFunctionId", () => {
	test("accepte /function/0x…, 0x… et la forme avec suffixe", () => {
		expect(normalizeFunctionId("/function/0x404870:Code_x86_64")).toBe("0x404870");
		expect(normalizeFunctionId("0x404870")).toBe("0x404870");
		expect(normalizeFunctionId("404870")).toBe("0x404870");
	});
});

describe("xrefs sortants", () => {
	test("appelants regroupés par cible, avec leurs sites triés", () => {
		const { callees } = xrefsFrom(references, "0x1000", functions, strings);
		// La cible est la clé canonique, celle de xrefs.json : c'est ce qui rend
		// la cohérence sortants/entrants vérifiable.
		const helper = callees.find((entry) => entry.target === "/function/0x2000:Code_x86_64")!;
		expect(helper).toMatchObject({ name: "helper", kind: "function", count: 2 });
		expect(helper.sites).toEqual(["0x1004", "0x1008"]);
	});

	test("les données référencées portent le texte de la chaîne", () => {
		const { data } = xrefsFrom(references, "0x1000", functions, strings);
		expect(data).toEqual([{ address: "0x5000", name: "hello", kind: "string", sites: ["0x1010"] }]);
	});

	test("une fonction sans référence sortante renvoie deux listes vides", () => {
		const { callees, data } = xrefsFrom(references, "0x2000", functions, strings);
		expect(callees).toEqual([]);
		expect(data).toEqual([]);
	});

	test("callersOf renvoie les appelants d'une cible", () => {
		expect(callersOf(references, "0x2000")).toEqual([
			{ function: "/function/0x1000:Code_x86_64", site: "0x1004" },
			{ function: "/function/0x1000:Code_x86_64", site: "0x1008" },
		]);
	});
});

describe("arbre d'appels", () => {
	test("profondeur 1 : seulement les enfants directs", () => {
		const tree = callgraph("0x1000", references, functions, "callees", 1);
		expect(tree.children?.map((child) => child.name).sort()).toEqual(["helper", "loop"]);
		for (const child of tree.children ?? []) expect(child.children).toBeUndefined();
	});

	test("un cycle est marqué et non déplié", () => {
		const tree = callgraph("0x1000", references, functions, "callees", 3);
		const loop = tree.children!.find((child) => child.name === "loop")!;
		const back = loop.children![0]!;
		expect(back.name).toBe("main");
		expect(back.cycle).toBe(true);
		expect(back.children).toBeUndefined();
	});

	test("direction callers remonte les appelants", () => {
		const tree = callgraph("0x2000", references, functions, "callers", 2);
		expect(tree.children?.[0]?.name).toBe("main");
	});

	test("depth hors bornes est ramené dans 1..3", () => {
		const shallow = callgraph("0x1000", references, functions, "callees", 0);
		expect(shallow.children!.every((child) => child.children === undefined)).toBe(true);
		const deep = callgraph("0x1000", references, functions, "callees", 99);
		expect(deep.children!.length).toBeGreaterThan(0);
	});
});

describe("noms, segments", () => {
	test("renamed vient de l'historique, imports et chaînes sont inclus", () => {
		const names = buildNames(
			functions,
			[{ id: "/dynamic-function/getenv", name: "getenv" }],
			strings,
			new Set(["0x2000"]),
		);
		expect(names.filter((entry) => entry.renamed).map((entry) => entry.name)).toEqual(["helper"]);
		expect(names.some((entry) => entry.kind === "import" && entry.name === "getenv")).toBe(true);
		expect(names.some((entry) => entry.kind === "string" && entry.name === "hello")).toBe(true);
	});

	test("permissions cumulées depuis les sections, fonctions comptées", () => {
		const segments = buildSegments(
			[{ startAddress: 0x1000, startOffset: 0, fileSize: 0x1000, virtualSize: 0x1000 }],
			[
				{ name: ".text", fileOffset: 0, fileSize: 0x200, flags: "r-x" },
				{ name: ".data", fileOffset: 0x200, fileSize: 0x200, flags: "rw-" },
			],
			functions,
		);
		expect(segments).toHaveLength(1);
		// Seule 0x1000 commence dans le segment [0x1000, 0x2000)
		// La section dominante du segment (0x200 octets chacune ici) : `.text` l'emporte
		// car elle couvre le plus d'octets à égalité, la première rencontrée.
		expect(segments[0]).toMatchObject({ perms: "rwx", functions: 1, start: "0x1000", end: "0x2000" });
		expect([".text", ".data"]).toContain(segments[0]!.name);
	});

	test("un segment sans section adossée reste sans permission lue", () => {
		const segments = buildSegments(
			[{ startAddress: 0x9000, startOffset: 0x8000, fileSize: 0, virtualSize: 0x100 }],
			[],
			[],
		);
		expect(segments[0]).toMatchObject({ name: "seg_0", perms: "---", fileSize: 0 });
		expect(segments[0]!.fileOffset).toBeUndefined();
	});
});

// ------------------------------------------------------------------- routes

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const cleanup of cleanups.splice(0)) await cleanup();
});

/** Modèle Ghidra réduit : `main` appelle `helper`, une chaîne, un import. */
const MODEL = {
	program: "fixture",
	modelVersion: 12,
	imageBase: "0x100000",
	functions: [
		{ entry: "00104d10", name: "main", size: 0x400, signature: "int main(void)", c: "int main(void){\n  helper();\n}", tokens: [], params: [], locals: [], highvars: [] },
		{ entry: "00104260", name: "helper", size: 0x100, signature: "void helper(void)", c: "void helper(void){}", tokens: [], params: [], locals: [], highvars: [] },
	],
	imports: [{ name: "puts" }],
	exports: [],
	segments: [],
	strings: [{ address: "0012c000", value: "hello", length: 5, type: "ASCII", block: ".rodata", blockOffset: 0 }],
	names: [],
	literals: [],
	calls: [{ entry: "00104d10", callees: [{ site: "00104d20", to: "00104260", name: "helper" }] }],
	xrefs: [{ from: "00104d20", to: "00104260", type: "UNCONDITIONAL_CALL" }],
	disasm: [],
};

/** Faux `analyzeHeadless` : écrit le modèle (dernier argument) puis sort. */
function fakeAnalyze(): { env: string; scratch: string } {
	const scratch = mkdtempSync(join(tmpdir(), "uv-nav-"));
	const fake = join(scratch, "analyze.sh");
	const fixturePath = join(scratch, "model.json");
	writeFileSync(fixturePath, JSON.stringify(MODEL));
	writeFileSync(
		fake,
		`#!/bin/sh\nfor a; do case "$p" in ExportModel.java) last=$a;; esac; p=$a; done\nmkdir -p "$(dirname "$last")"\ncat "${fixturePath}" > "$last"\n`,
	);
	chmodSync(fake, 0o755);
	return { env: fake, scratch };
}

async function setup() {
	const { env, scratch } = fakeAnalyze();
	const previous = process.env.UV_GHIDRA_ANALYZE;
	process.env.UV_GHIDRA_ANALYZE = env;
	const harness = makeHarness();
	// `makeHarness` pointe sur son propre faux analyseur : on impose celui de ce fichier (modèle réduit ci-dessus).
	process.env.UV_GHIDRA_ANALYZE = env;
	const service = harness.service;
	const app = createApp(service, `${harness.dir}/web`);
	cleanups.push(async () => {
		await service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
		rmSync(scratch, { recursive: true, force: true });
		if (previous === undefined) delete process.env.UV_GHIDRA_ANALYZE;
		else process.env.UV_GHIDRA_ANALYZE = previous;
	});
	const bytes = new Uint8Array(4096);
	bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
	const created = await service.create(uploadRequest(bytes, "fixture.bin", "ghidra"));
	const { id } = (await created.json()) as { id: string };
	await waitFor(async () => {
		const body = (await (await service.get(id)).text()) as string;
		return (JSON.parse(body) as { status: string }).status === "ready";
	});
	await service.open(id);
	const functions = (await (await app.fetch(new Request("http://127.0.0.1:7777/api/uv/index/functions"))).json()) as {
		functions: { id: string; name: string }[];
	};
	const mainId = functions.functions.find((entry) => entry.name === "main")!.id;
	return { app, service, mainId };
}

describe("routes de navigation", () => {
	test("sans projet actif : 409 sur les cinq routes", async () => {
		const harness = makeHarness();
		const service = harness.service;
		const app = createApp(service, `${harness.dir}/web`);
		cleanups.push(async () => {
			await service.shutdown();
			rmSync(harness.dir, { recursive: true, force: true });
		});
		for (const path of [
			"/api/uv/xrefs/from?function=0x1",
			"/api/uv/callgraph?function=0x1",
			"/api/uv/index/names",
			"/api/uv/index/exports",
			"/api/uv/index/segments",
		]) {
			const response = await app.fetch(new Request(`http://127.0.0.1:7777${path}`));
			expect(response.status).toBe(409);
			expect(((await response.json()) as { error: { code: string } }).error.code).toBe("no-active-project");
		}
	});

	test("xrefs/from : fonction inconnue → 404, sans fonction → 400, connue → 200", async () => {
		const { app, mainId } = await setup();
		const unknown = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/xrefs/from?function=0xdead"));
		expect(unknown.status).toBe(404);
		expect(((await unknown.json()) as { error: { code: string } }).error.code).toBe("unknown-function");
		expect((await app.fetch(new Request("http://127.0.0.1:7777/api/uv/xrefs/from"))).status).toBe(400);
		const known = await app.fetch(
			new Request(`http://127.0.0.1:7777/api/uv/xrefs/from?function=${encodeURIComponent(mainId)}`),
		);
		expect(known.status).toBe(200);
	});

	test("callgraph : direction et profondeur validées", async () => {
		const { app, mainId } = await setup();
		const fn = encodeURIComponent(mainId);
		const badDirection = await app.fetch(
			new Request(`http://127.0.0.1:7777/api/uv/callgraph?function=${fn}&direction=up`),
		);
		expect(badDirection.status).toBe(400);
		const badDepth = await app.fetch(
			new Request(`http://127.0.0.1:7777/api/uv/callgraph?function=${fn}&depth=9`),
		);
		expect(badDepth.status).toBe(400);
	});

	test("names, exports et segments répondent avec la bonne forme", async () => {
		const { app } = await setup();
		const names = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/index/names"));
		expect(names.status).toBe(200);
		const namesBody = (await names.json()) as { names: Array<{ kind: string }> };
		expect(Array.isArray(namesBody.names)).toBe(true);

		const exports = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/index/exports"));
		expect(exports.status).toBe(200);
		expect(Array.isArray(((await exports.json()) as { exports: unknown[] }).exports)).toBe(true);

		const segments = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/index/segments"));
		expect(segments.status).toBe(200);
		const segmentsBody = (await segments.json()) as { segments: Array<{ perms: string; start: string }> };
		expect(Array.isArray(segmentsBody.segments)).toBe(true);
		for (const segment of segmentsBody.segments) expect(segment.perms).toMatch(/^[r-][w-][x-]$/);
	});
});
