/**
 * G5 — catalogue des langages Ghidra : lecture des `.ldefs` de l'installation (jamais de liste figée),
 * et `GET /api/uv/languages`.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createApp } from "../src/app";
import { isTestedLanguage, LanguageCatalog, parseLdefs } from "../src/engines/ghidra-languages";
import { makeHarness, type Harness } from "./helpers";

const HOME = join(import.meta.dir, "fixtures", "ghidra-home");

describe("parseLdefs", () => {
	test("une entrée : processeur, endian, taille, variante, description décodée, compilateurs", () => {
		const xml = `<language_definitions>
  <language processor="ARM" endian="little" size="32" variant="v8" version="1.0" id="ARM:LE:32:v8">
    <description>ARM &amp; Thumb</description>
    <compiler name="default" spec="ARM.cspec" id="default"/>
  </language>
</language_definitions>`;
		expect(parseLdefs(xml)).toEqual([
			{
				id: "ARM:LE:32:v8",
				processor: "ARM",
				endian: "LE",
				size: 32,
				variant: "v8",
				description: "ARM & Thumb",
				compilers: [{ id: "default", name: "default" }],
				tested: true,
			},
		]);
	});

	test("big endian, commentaires ignorés, langage `deprecated` écarté, XML invalide : liste vide", () => {
		const xml = `<language_definitions><!-- <language id="X:LE:8:y" processor="X" endian="little" size="8" variant="y"></language> -->
  <language processor="MIPS" endian="big" size="32" variant="default" id="MIPS:BE:32:default"><description>m</description></language>
  <language processor="Z80" endian="little" size="16" variant="default" deprecated="true" id="Z80:LE:16:default"><description>z</description></language>
</language_definitions>`;
		const parsed = parseLdefs(xml);
		expect(parsed.map((entry) => entry.id)).toEqual(["MIPS:BE:32:default"]);
		expect(parsed[0]!.endian).toBe("BE");
		expect(parsed[0]!.compilers).toEqual([]);
		expect(parseLdefs("pas du xml")).toEqual([]);
	});
});

describe("tested : x86 32/64, ARM 32 LE, AARCH64 64 LE seulement", () => {
	test.each([
		["x86:LE:32:default", true],
		["x86:LE:64:default", true],
		["ARM:LE:32:v8", true],
		["ARM:LE:32:Cortex", true],
		["AARCH64:LE:64:v8A", true],
		["x86:LE:16:Real Mode", false],
		["ARM:BE:32:v8", false],
		["AARCH64:BE:64:v8A", false],
		["AARCH64:LE:32:ilp32", false],
		["MIPS:BE:32:default", false],
		["PowerPC:BE:32:default", false],
	])("%s → %p", (id, expected) => {
		expect(isTestedLanguage(id)).toBe(expected);
	});
});

describe("LanguageCatalog (mini .ldefs de test/fixtures/ghidra-home)", () => {
	test("lit Ghidra/Processors/*/data/languages/*.ldefs, tested d'abord puis processor, size, variant", () => {
		const catalog = new LanguageCatalog(() => HOME);
		const list = catalog.list()!;
		expect(list.map((entry) => `${entry.tested ? "T" : "-"} ${entry.id}`)).toEqual([
			"T AARCH64:LE:64:v8A",
			"T ARM:LE:32:v8",
			"T x86:LE:32:default",
			"T x86:LE:64:default",
			"- ARM:BE:32:v8",
			"- MIPS:BE:32:default",
			"- x86:LE:16:Real Mode",
		]);
		// `ARM:LE:32:v4` est marqué deprecated : Ghidra ne l'importe plus, on ne le propose pas.
		expect(list.some((entry) => entry.id === "ARM:LE:32:v4")).toBe(false);
		const x64 = catalog.find("x86:LE:64:default")!;
		expect(x64).toMatchObject({ processor: "x86", endian: "LE", size: 64, variant: "default", description: "Intel/AMD 64-bit x86" });
		expect(x64.compilers).toEqual([
			{ id: "gcc", name: "gcc" },
			{ id: "windows", name: "Visual Studio" },
		]);
	});

	test("cache mémoire : un second appel ne relit pas le disque", () => {
		const home = mkdtempSync(join(tmpdir(), "uv-ldefs-"));
		try {
			const dir = join(home, "Ghidra", "Processors", "ARM", "data", "languages");
			mkdirSync(dir, { recursive: true });
			const file = join(dir, "ARM.ldefs");
			const entry = (id: string) => `<language_definitions><language processor="ARM" endian="little" size="32" variant="v8" id="${id}"><description>d</description></language></language_definitions>`;
			writeFileSync(file, entry("ARM:LE:32:v8"));
			const catalog = new LanguageCatalog(() => home);
			expect(catalog.list()!.map((item) => item.id)).toEqual(["ARM:LE:32:v8"]);
			writeFileSync(file, entry("ARM:LE:32:other"));
			expect(catalog.list()!.map((item) => item.id)).toEqual(["ARM:LE:32:v8"]);
		} finally {
			rmSync(home, { recursive: true, force: true });
		}
	});

	test("dossier absent : null (et on retente la fois suivante, rien n'est mis en cache)", () => {
		let home = join(tmpdir(), "uv-ldefs-does-not-exist");
		const catalog = new LanguageCatalog(() => home);
		expect(catalog.list()).toBeNull();
		expect(catalog.find("ARM:LE:32:v8")).toBeUndefined();
		home = HOME;
		expect(catalog.list()).not.toBeNull();
	});
});

const harnesses: Harness[] = [];
afterEach(async () => {
	for (const harness of harnesses.splice(0)) {
		await harness.service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	}
});

describe("GET /api/uv/languages", () => {
	test("renvoie la liste du catalogue (dossier surchargé par l'option du service)", async () => {
		const harness = makeHarness({ ghidraHome: HOME });
		harnesses.push(harness);
		const app = createApp(harness.service, "/nonexistent");
		const response = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/languages"));
		expect(response.status).toBe(200);
		const body = (await response.json()) as Array<Record<string, unknown>>;
		expect(body).toHaveLength(7);
		expect(body[0]).toEqual({
			id: "AARCH64:LE:64:v8A",
			processor: "AARCH64",
			endian: "LE",
			size: 64,
			variant: "v8A",
			description: "Generic ARM v8.5-A LE instructions, LE data, missing some 8.5 features",
			compilers: [
				{ id: "default", name: "default" },
				{ id: "golang", name: "golang" },
			],
			tested: true,
		});
		expect(body.filter((entry) => entry.tested === true)).toHaveLength(4);
	});

	test("installation introuvable : 503 languages-unavailable (message anglais)", async () => {
		const harness = makeHarness({ ghidraHome: join(tmpdir(), "uv-ldefs-missing") });
		harnesses.push(harness);
		const app = createApp(harness.service, "/nonexistent");
		const response = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/languages"));
		expect(response.status).toBe(503);
		const body = (await response.json()) as { error: { code: string; message: string } };
		expect(body.error.code).toBe("languages-unavailable");
		expect(body.error.message).toBe("The Ghidra language definitions (.ldefs) were not found.");
	});

	test("seule la méthode GET est acceptée", async () => {
		const harness = makeHarness({ ghidraHome: HOME });
		harnesses.push(harness);
		const app = createApp(harness.service, "/nonexistent");
		const response = await app.fetch(new Request("http://127.0.0.1:7777/api/uv/languages", { method: "POST" }));
		expect(response.status).toBe(405);
	});
});
