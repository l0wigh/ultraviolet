/**
 * Navigation ghidra (bloc C) — tests déterministes sur un `model.json` réduit.
 *
 * Les formes de sortie sont celles des autres moteurs
 * (`service/src/nav.ts`, `service/src/read-index.ts`) : `XrefEntry`,
 * `CalleeEntry`, `DataRefEntry`, `CallNode`, `SearchHit`. Les adresses Ghidra
 * sont rebasées par `AddressMap` comme partout ailleurs.
 */
import { describe, expect, test } from "bun:test";
import type { AddressMap } from "../src/engines/address-map";
import {
	ghidraAddressRefs,
	ghidraCallNode,
	ghidraCallees,
	ghidraCallers,
	ghidraSectionAt,
	ghidraStringUses,
	parseGhidraModel,
	searchGhidraModel,
	type GhidraModel,
} from "../src/engines/ghidra-model";

/** `imageBase` 0x100000, `map.base` 0x400000 : `+0x300000` comme sur /bin/ls. */
const map: AddressMap = {
	delta: 0x300000,
	base: 0x400000,
	format: "elf",
	toCanonical: (address) => address + 0x300000,
	toEngine: (address) => address - 0x300000,
	toFileOffset: () => null,
	toCanonicalFromOffset: () => null,
};

/** Deux fonctions : `main` (0x404d10) appelle `helper` (0x404260) et lit une chaîne. */
const FIXTURE = {
	program: "ls",
	modelVersion: 12,
	imageBase: "0x100000",
	functions: [
		{
			entry: "00104d10",
			name: "main",
			size: 0x400,
			signature: "int main(int argc, char **argv)",
			c: "int main(int argc,char **argv){\n  helper(1);\n  puts(\"--help\");\n  return 0;\n}",
			tokens: [],
			params: [],
			locals: [],
			highvars: [],
		},
		{
			entry: "00104260",
			name: "helper",
			size: 0x100,
			signature: "void helper(int value)",
			c: "void helper(int value){\n  value = value + 1;\n}",
			tokens: [],
			params: [],
			locals: [],
			highvars: [],
		},
		{
			entry: "00104300",
			name: "lonely",
			size: 0x40,
			signature: "void lonely(void)",
			c: "void lonely(void){}",
			tokens: [],
			params: [],
			locals: [],
			highvars: [],
		},
	],
	imports: [{ name: "puts" }],
	exports: [],
	segments: [],
	strings: [{ address: "0012c000", value: "--help", length: 6, type: "ASCII", block: ".rodata", blockOffset: 0 }],
	names: [],
	literals: [],
	calls: [
		{ entry: "00104d10", callees: [{ site: "00104d20", to: "00104260", name: "helper" }] },
		{ entry: "00104d10", callees: [{ site: "00104d28", to: "00104060", name: "puts", indirect: true }] },
	],
	xrefs: [
		{ from: "00104d20", to: "00104260", type: "UNCONDITIONAL_CALL" },
		{ from: "00104d28", to: "0012c000", type: "READ" },
	],
	disasm: [],
};

const model = (): GhidraModel => {
	const parsed = parseGhidraModel(JSON.stringify(FIXTURE));
	if (!parsed) throw new Error("fixture illisible");
	return parsed;
};

describe("ghidra — appelants (`xrefs?target=`)", () => {
	test("une fonction appelée apparaît avec ses sites rebasés", () => {
		const callers = ghidraCallers(model(), map, 0x404260);
		expect(callers).toHaveLength(1);
		expect(callers[0]).toMatchObject({
			function: "/function/0x404d10:ram",
			name: "main",
			count: 1,
		});
		expect(callers[0]?.lines).toBeUndefined();
	});

	test("une fonction jamais appelée n'a aucun appelant", () => {
		expect(ghidraCallers(model(), map, 0x404300)).toEqual([]);
	});

	test("les chaînes : fonctions qui les utilisent", () => {
		const uses = ghidraStringUses(model(), map, 0x42c000);
		expect(uses).toHaveLength(1);
		expect(uses[0]).toMatchObject({ function: "/function/0x404d10:ram", name: "main", count: 1 });
		expect(ghidraStringUses(model(), map, 0x42c800)).toEqual([]);
	});
});

describe("ghidra — appels sortants (`xrefs/from`)", () => {
	test("sépare les callees des références de données", () => {
		const { callees, data } = ghidraCallees(model(), map, "0x404d10");
		expect(callees.map((entry) => entry.target).sort()).toEqual([
			"/dynamic-function/puts",
			"/function/0x404260:ram",
		]);
		expect(callees[0]).toMatchObject({ name: "helper", kind: "function", count: 1, sites: ["0x404d20"] });
		// `main` référence aussi la chaîne `--help` : elle sort en `data`
		expect(data).toMatchObject([{ address: "0x42c000", kind: "string", name: "--help", sites: ["0x404d28"] }]);
	});

	test("un import appelé sort en `kind: \"import\"`, sans cible de fonction", () => {
		const { callees } = ghidraCallees(model(), map, "0x404d10");
		const imported = callees.find((entry) => entry.kind === "import");
		expect(imported?.name).toBe("puts");
		expect(imported?.indirect).toBe(true);
	});

	test("référence à une chaîne : `data` avec `kind: \"string\"`", () => {
		const modelWithStringUse = model();
		modelWithStringUse.calls = [
			{ entry: "00104260", callees: [] },
		];
		modelWithStringUse.xrefs = [{ from: "00104280", to: "0012c000", type: "READ" }];
		const { data } = ghidraCallees(modelWithStringUse, map, "0x404260");
		expect(data).toHaveLength(1);
		expect(data[0]).toMatchObject({ address: "0x42c000", kind: "string", sites: ["0x404280"] });
	});

	test("fonction inconnue : aucun appel sortant", () => {
		expect(ghidraCallees(model(), map, "0x999999")).toEqual({ callees: [], data: [] });
	});
});

describe("ghidra — callgraph", () => {
	test("descendants sur un niveau", () => {
		const root = ghidraCallNode(model(), map, "0x404d10", "callees", 1);
		expect(root.name).toBe("main");
		expect(root.children?.map((child) => child.name).sort()).toEqual(["helper", "puts"]);
	});

	test("appelants sur un niveau", () => {
		const root = ghidraCallNode(model(), map, "0x404260", "callers", 1);
		expect(root.name).toBe("helper");
		expect(root.children?.map((child) => child.name)).toEqual(["main"]);
	});

	test("un cycle est marqué, pas parcouru à l'infini", () => {
		const cyclic = model();
		cyclic.calls = [
			{ entry: "00104d10", callees: [{ site: "00104d20", to: "00104260", name: "helper" }] },
			{ entry: "00104260", callees: [{ site: "00104270", to: "00104d10", name: "main" }] },
		];
		const root = ghidraCallNode(cyclic, map, "0x404d10", "callees", 3);
		const child = root.children?.find((node) => node.name === "helper");
		const back = child?.children?.find((node) => node.name === "main");
		expect(back?.cycle).toBe(true);
	});

	test("profondeur 2 : petits-enfants présents", () => {
		const deep = model();
		deep.functions.push({
			entry: "00104400",
			name: "leaf",
			size: 0x20,
			signature: "void leaf(void)",
			c: "void leaf(void){}",
			tokens: [],
			params: [],
			locals: [],
			highvars: [],
		});
		deep.calls = [
			{ entry: "00104d10", callees: [{ site: "00104d20", to: "00104260", name: "helper" }] },
			{ entry: "00104260", callees: [{ site: "00104270", to: "00104400", name: "leaf" }] },
		];
		const root = ghidraCallNode(deep, map, "0x404d10", "callees", 2);
		const helper = root.children?.find((node) => node.name === "helper");
		expect(helper?.children?.map((node) => node.name)).toEqual(["leaf"]);
	});
});

describe("ghidra — recherche", () => {
	test("cherche dans le C, insensible à la casse, avec la ligne", () => {
		const hits = searchGhidraModel(model(), map, "HELPER", 10);
		expect(hits[0]).toMatchObject({
			function: "/function/0x404d10:ram",
			name: "main",
			line: 2,
			text: "helper(1);",
		});
	});

	test("la limite tronque et le drapeau suit", () => {
		const hits = searchGhidraModel(model(), map, "e", 1);
		expect(hits).toHaveLength(1);
		expect(searchGhidraModel(model(), map, "zzz", 10)).toEqual([]);
	});

	test("la recherche ignore le C vide", () => {
		const empty = model();
		empty.functions[1]!.c = "";
		expect(searchGhidraModel(empty, map, "helper", 10).map((hit) => hit.name)).toEqual(["main"]);
	});
});

describe("ghidra — cohérence appelants / callees", () => {
	test("B est dans les callees de A si et seulement si A est appelant de B", () => {
		const fixture = model();
		fixture.calls = [
			{ entry: "00104d10", callees: [{ site: "00104d20", to: "00104260", name: "helper" }] },
			{ entry: "00104260", callees: [{ site: "00104270", to: "00104300", name: "lonely" }] },
		];
		const functions = fixture.functions.map((fn) => ({
			address: `0x${(Number.parseInt(fn.entry, 16) - 0x100000 + 0x400000).toString(16)}`,
			name: fn.name,
		}));
		for (const a of functions) {
			const { callees } = ghidraCallees(fixture, map, a.address);
			for (const callee of callees) {
				if (callee.kind !== "function") continue;
				const calleeAddress = Number.parseInt(callee.target.slice("/function/".length), 16);
				const callers = ghidraCallers(fixture, map, calleeAddress);
				expect(callers.some((entry) => entry.function === `/function/${a.address}:ram`)).toBe(true);
			}
		}
	});
});

/* --- Routes : câblage `service.ts` (projet ghidra réel, analyse simulée) --- */
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { waitFor } from "./helpers";

describe("ghidra — routes de navigation", () => {
	test("xrefs, xrefs/from, callgraph et search répondent au format du contrat", async () => {
		// Faux `analyzeHeadless` : écrit le `model.json` attendu, puis sort. Rien
		// n'est analysé, mais le service suit exactement le chemin réel.
		const scratch = mkdtempSync(join(tmpdir(), "uv-ghidra-nav-"));
		const fake = join(scratch, "analyze.sh");
		const fixturePath = join(scratch, "model.json");
		writeFileSync(fixturePath, JSON.stringify(FIXTURE));
		// Le modèle est le **dernier** argument d'`analyzeHeadless` (les scripts
    // post-import s'insèrent avant lui) : on le prend donc ainsi plutôt qu'en
    // position fixe, sinon l'ajout d'un `-postScript` casse la fixture.
		writeFileSync(
			fake,
			`#!/bin/sh\nfor a; do case "$p" in ExportModel.java) last=$a;; esac; p=$a; done\nmkdir -p "$(dirname "$last")"\ncat "${fixturePath}" > "$last"\n`,
		);
		chmodSync(fake, 0o755);
		const previous = process.env.UV_GHIDRA_ANALYZE;
		process.env.UV_GHIDRA_ANALYZE = fake;

		const { makeHarness, uploadRequest } = await import("./helpers");
		const harness = makeHarness();
		// `makeHarness` pointe sur son propre faux analyseur : on impose celui de ce test.
		process.env.UV_GHIDRA_ANALYZE = fake;
		const { createApp } = await import("../src/app");
		const app = createApp(harness.service, `${harness.dir}/web`);
		try {
			const created = await harness.service.create(uploadRequest(new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), "ls", "ghidra"));
			const { id } = (await created.json()) as { id: string };
			await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
			await harness.service.open(id);

			const functions = (await (await app.fetch(new Request("http://127.0.0.1:7777/api/uv/index/functions"))).json()) as {
				functions: { id: string; name: string }[];
			};
			const main = functions.functions.find((fn) => fn.name === "main");
			const helper = functions.functions.find((fn) => fn.name === "helper");
			expect(main && helper).toBeTruthy();
			if (!main || !helper) return;

			const rawXrefs = await (
				await app.fetch(new Request(`http://127.0.0.1:7777/api/uv/xrefs?target=${encodeURIComponent(helper.id)}`))
			).text();
			const callers = JSON.parse(rawXrefs) as { engine?: string; target: string; callers: { function: string; name: string }[] };
			expect(callers.engine).toBe("ghidra");
			expect(callers.callers.map((entry) => entry.name)).toEqual(["main"]);

			const strings = (await (
				await app.fetch(new Request("http://127.0.0.1:7777/api/uv/index/strings"))
			).json()) as { strings: { address: string }[] };
			const uses = (await (
				await app.fetch(new Request(`http://127.0.0.1:7777/api/uv/xrefs?target=${encodeURIComponent(`/string/${strings.strings[0]!.address}`)}`))
			).json()) as { callers: { name: string }[] };
			expect(uses.callers.map((entry) => entry.name)).toEqual(["main"]);

			const from = (await (
				await app.fetch(new Request(`http://127.0.0.1:7777/api/uv/xrefs/from?function=${encodeURIComponent(main.id)}`))
			).json()) as { callees: { name: string; kind: string }[]; data: { kind: string }[] };
			expect(from.callees.map((entry) => entry.name).sort()).toEqual(["helper", "puts"]);
			expect(from.data).toHaveLength(1);

			const graph = (await (
				await app.fetch(
					new Request(`http://127.0.0.1:7777/api/uv/callgraph?function=${encodeURIComponent(main.id)}&direction=callees&depth=1`),
				)
			).json()) as { root: { name: string; children?: { name: string }[] } };
			expect(graph.root.name).toBe("main");
			expect(graph.root.children?.map((child) => child.name).sort()).toEqual(["helper", "puts"]);

			const search = (await (
				await app.fetch(new Request("http://127.0.0.1:7777/api/uv/search?q=helper&limit=10"))
			).json()) as { query: string; results: { name: string; line: number }[]; truncated: boolean };
			expect(search.query).toBe("helper");
			expect(search.results[0]).toMatchObject({ name: "main", line: 2 });
			expect(search.truncated).toBe(false);
			expect((await app.fetch(new Request("http://127.0.0.1:7777/api/uv/search?q=h"))).status).toBe(400);
		} finally {
			await harness.service.shutdown();
			rmSync(harness.dir, { recursive: true, force: true });
			if (previous === undefined) delete process.env.UV_GHIDRA_ANALYZE;
			else process.env.UV_GHIDRA_ANALYZE = previous;
			rmSync(scratch, { recursive: true, force: true });
		}
	});
});

// ---------------------------------------------------------------------------
// S1.2 — `GET /xrefs/address` pour ghidra : références **vers** une adresse, au
// format `AddressRef` commun (le panneau Xrefs de l'interface n'a rien à
// savoir du moteur).
// ---------------------------------------------------------------------------
describe("ghidraAddressRefs", () => {
	const parsed = parseGhidraModel(JSON.stringify(FIXTURE))!;
	// `00104260` (helper) et `0012c000` (chaîne) ramenés dans l'espace service.
	const serviceAddress = (raw: number) => raw - 0x100000 + 0x400000;

	test("un appel référent donne kind=call, site rebasé et fonction propriétaire", () => {
		const refs = ghidraAddressRefs(parsed, map, serviceAddress(0x104260));
		expect(refs.length).toBe(1);
		expect(refs[0]!.kind).toBe("call");
		expect(refs[0]!.target).toBe(`0x${serviceAddress(0x104260).toString(16)}`);
		expect(refs[0]!.address).toBe(`0x${serviceAddress(0x104d20).toString(16)}`);
		// Le site est dans `main` (0x404d10) : sa cible d'édition est son id.
		expect(refs[0]!.function).toContain("0x404d10");
	});

	test("une référence de données donne kind=data", () => {
		const refs = ghidraAddressRefs(parsed, map, serviceAddress(0x12c000));
		expect(refs.length).toBe(1);
		expect(refs[0]!.kind).toBe("data");
	});

	test("le texte de l'instruction vient du désassemblage, vide s'il est absent", () => {
		// `FIXTURE.disasm` est vide : aucun texte inventé.
		const refs = ghidraAddressRefs(parsed, map, serviceAddress(0x104260));
		expect(refs[0]!.text).toBe("");
	});

	test("une adresse sans référence donne une liste vide", () => {
		expect(ghidraAddressRefs(parsed, map, 0x400000)).toEqual([]);
	});
});

describe("ghidraSectionAt", () => {
	const parsed = parseGhidraModel(
		JSON.stringify({
			...FIXTURE,
			segments: [
				{ name: ".text", start: "00100000", end: "0013ffff", size: 0x40000, r: true, w: false, x: true, initialized: true },
				{ name: ".rodata", start: "00140000", end: "0014ffff", size: 0x10000, r: true, w: false, x: false, initialized: true },
			],
		}),
	)!;

	test("une adresse d'instruction tombe dans `.text`", () => {
		expect(ghidraSectionAt(parsed, map, 0x404000)).toBe(".text");
	});

	test("une adresse hors segment ne rend pas de section inventée", () => {
		expect(ghidraSectionAt(parsed, map, 0x900000)).toBe("");
	});
});
