/**
 * Routes binaires ghidra (bloc D) — `binary/info`, `binary/bytes`,
 * `binary/locate`, `resolve`.
 *
 * Deux niveaux : les lecteurs (`ghidraResolve`, `ghidraSegmentAt`,
 * `ghidraFunctionAt`, `ghidraStringAt`) sur un modèle réduit, puis les routes
 * réelles du service sur un projet ghidra — dont un cas **vérifié contre le
 * binaire** : les octets relus doivent être ceux du fichier à l'offset donné.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import type { AddressMap } from "../src/engines/address-map";
import {
	ghidraFunctionAt,
	ghidraResolve,
	ghidraSegmentAt,
	ghidraStringAt,
	parseGhidraModel,
	type GhidraModel,
} from "../src/engines/ghidra-model";

const map: AddressMap = {
	delta: 0x300000,
	base: 0x400000,
	format: "elf",
	toCanonical: (address) => address + 0x300000,
	toEngine: (address) => address - 0x300000,
	toFileOffset: (address) => address - 0x400000,
	toCanonicalFromOffset: (offset) => offset + 0x400000,
};

const FIXTURE = {
	program: "ls",
	modelVersion: 13,
	imageBase: "0x100000",
	format: "Executable and Linking Format (ELF)",
	language: "x86:LE:64:default",
	functions: [
		{ entry: "00104d10", name: "main", size: 0x100, signature: "", c: "", tokens: [], params: [], locals: [] },
		{ entry: "00104260", name: "helper", size: 0x40, signature: "", c: "", tokens: [], params: [], locals: [] },
	],
	imports: [{ name: "puts", library: "<EXTERNAL>" }],
	exports: [],
	segments: [
		{ name: ".text", start: "00104000", end: "00104fff", size: 0x1000, r: true, w: false, x: true, initialized: true, perms: "r-x" },
		{ name: ".rodata", start: "0012c000", end: "0012cfff", size: 0x1000, r: true, w: false, x: false, initialized: true, perms: "r--" },
	],
	strings: [{ address: "0012c000", value: "--help", length: 6, type: "TerminatedCString", block: ".rodata", blockOffset: 0 }],
	names: [],
	literals: [],
	calls: [],
	xrefs: [],
	disasm: [],
};

const model = (): GhidraModel => parseGhidraModel(JSON.stringify(FIXTURE))!;

describe("ghidra — resolve", () => {
	test("nom de fonction → identifiant et adresse rebasée", () => {
		expect(ghidraResolve(model(), map, "helper")).toMatchObject({
			kind: "function",
			function: "/function/0x404260:ram",
			address: "0x404260",
			name: "helper",
		});
	});

	test("adresse d'entrée → fonction, adresse interne → instruction", () => {
		expect(ghidraResolve(model(), map, "0x404d10").kind).toBe("function");
		expect(ghidraResolve(model(), map, "0x404d20")).toMatchObject({
			kind: "instruction",
			function: "/function/0x404d10:ram",
		});
	});

	test("adresse hors fonction mais dans un segment → data", () => {
		expect(ghidraResolve(model(), map, "0x42c004")).toMatchObject({ kind: "data", address: "0x42c004", segment: "0x42c000" });
	});

	test("import par nom, et inconnu", () => {
		expect(ghidraResolve(model(), map, "puts").name).toBe("puts");
		expect(ghidraResolve(model(), map, "zzz")).toEqual({ q: "zzz", kind: "none" });
	});
});

describe("ghidra — helpers de locate", () => {
	test("segment, fonction et chaîne à une adresse", () => {
		expect(ghidraSegmentAt(model(), map, 0x404d20)).toMatchObject({ name: ".text", start: 0x404000, end: 0x404fff });
		expect(ghidraFunctionAt(model(), map, 0x404d20)).toMatchObject({ id: "/function/0x404d10:ram", entry: 0x404d10 });
		expect(ghidraStringAt(model(), map, 0x42c002)).toEqual({ address: "0x42c000", value: "--help" });
	});

	test("hors segment ou hors chaîne : rien", () => {
		expect(ghidraSegmentAt(model(), map, 0x1000)).toBeNull();
		expect(ghidraFunctionAt(model(), map, 0x42c000)).toBeNull();
		expect(ghidraStringAt(model(), map, 0x42c100)).toBeNull();
	});
});

/* --- routes réelles, binaire réel (/bin/ls) -------------------------------- */

import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { waitFor, makeHarness, uploadRequest } from "./helpers";

const LS = "/bin/ls";

describe("ghidra — routes binaires (binaire réel)", () => {
	test("info, locate et bytes répondent, octets vérifiés contre le fichier", async () => {
		const binary = readFileSync(LS);
		const scratch = mkdtempSync(join(tmpdir(), "uv-ghidra-bin-"));
		const fake = join(scratch, "analyze.sh");
		// `imageBase: 0x0` : les adresses du modèle sont celles du fichier, donc
		// les adresses du service sont exactement `vaddr + base` de l'AddressMap.
		const fixture = {
			...FIXTURE,
			imageBase: "0x0",
			segments: [{ name: ".text", start: "0x4d10", end: "0x4dff", size: 0x100, r: true, w: false, x: true, initialized: true, perms: "r-x" }],
			strings: [{ address: "0x0", value: "ELF", length: 3, type: "TerminatedCString", block: "LOAD", blockOffset: 0 }],
		};
		const fixturePath = join(scratch, "model.json");
		writeFileSync(fixturePath, JSON.stringify(fixture));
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

		const harness = makeHarness();
		// `makeHarness` pointe sur son propre faux analyseur : on impose celui de ce test.
		process.env.UV_GHIDRA_ANALYZE = fake;
		const { createApp } = await import("../src/app");
		const app = createApp(harness.service, `${harness.dir}/web`);
		try {
			const created = await harness.service.create(uploadRequest(new Uint8Array(binary), "ls", "ghidra"));
			const { id } = (await created.json()) as { id: string };
			await waitFor(async () => JSON.parse(await (await harness.service.get(id)).text()).status === "ready");
			await harness.service.open(id);

			const info = (await (await app.fetch(new Request("http://127.0.0.1:7777/api/uv/binary/info"))).json()) as {
				format: string;
				language?: string;
				imageBase?: string;
				size: number;
				sections: { name: string; perms: string }[];
				segments: { flags: string }[];
			};
			expect(info.size).toBe(binary.byteLength);
			expect(info.language).toBe("x86:LE:64:default");
			expect(info.imageBase).toBe("0x0");
			expect(info.sections[0]).toMatchObject({ name: ".text", perms: "r-x" });
			expect(info.segments[0]?.flags).toBe("r-x");

			// Adresse du service = vaddr (0x4d10) + base de l'AddressMap (0x400000).
			const textAddress = `0x${(0x4d10 + 0x400000).toString(16)}`;
			const locate = (await (
				await app.fetch(new Request(`http://127.0.0.1:7777/api/uv/binary/locate?address=${textAddress}`))
			).json()) as { offset: number; address: string; segment: string | null; function: unknown };
			expect(locate.address).toBe(textAddress);
			expect(locate.offset).toBeGreaterThan(0);
			expect(locate.offset).toBeLessThan(binary.byteLength);

			const bytes = Buffer.from(
				await (await app.fetch(new Request(`http://127.0.0.1:7777/api/uv/binary/bytes?offset=${locate.offset}&length=16`))).arrayBuffer(),
			);
			// Octets du fichier à cet offset : la source de vérité.
			expect([...bytes]).toEqual([...binary.subarray(locate.offset, locate.offset + 16)]);

			const resolved = (await (
				await app.fetch(new Request("http://127.0.0.1:7777/api/uv/resolve?q=main"))
			).json()) as { kind: string; name?: string };
			expect(["function", "none"]).toContain(resolved.kind);
		} finally {
			await harness.service.shutdown();
			rmSync(harness.dir, { recursive: true, force: true });
			if (previous === undefined) delete process.env.UV_GHIDRA_ANALYZE;
			else process.env.UV_GHIDRA_ANALYZE = previous;
			rmSync(scratch, { recursive: true, force: true });
		}
	});
});
