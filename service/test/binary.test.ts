/**
 * Hex viewer (docs/CONTRACT-hex.md) : parseurs d'en-têtes, plages d'octets,
 * correspondance adresse ↔ offset, étendue des fonctions.
 *
 * Les binaires ELF et PE sont **fabriqués** ici (octet par octet) : ils ne
 * dépendent d'aucun fichier de l'hôte et chaque champ lu par le parseur y est
 * écrit explicitement.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
	detectFormat,
	parseElfSections,
	parsePeSections,
	parseSections,
	readRange,
	segmentForAddress,
	segmentForOffset,
} from "../src/binary";
import { createApp } from "../src/app";
import { extractBlockRanges, extractInstructionAddresses } from "../src/read-index";
import { makeHarness, uploadRequest, waitFor, type Harness } from "./helpers";

/** Écrit des valeurs dans un tampon, sans dépendre de l'endianness de l'hôte. */
function writer(bytes: Uint8Array) {
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	return {
		u8: (offset: number, value: number): void => view.setUint8(offset, value),
		u16: (offset: number, value: number): void => view.setUint16(offset, value, true),
		u32: (offset: number, value: number): void => view.setUint32(offset, value, true),
		u64: (offset: number, value: number): void => view.setBigUint64(offset, BigInt(value), true),
		ascii: (offset: number, text: string): void => {
			for (let index = 0; index < text.length; index += 1) view.setUint8(offset + index, text.charCodeAt(index));
		},
	};
}

const ELF64_SIZE = 4096;
const ELF64_TEXT_ADDRESS = 0x400200;
const ELF64_BSS_ADDRESS = 0x402000;

/**
 * ELF64 avec `.text` (PROGBITS, ALLOC|EXEC) et `.bss` (NOBITS), plus un
 * `PT_LOAD` qui charge le fichier à `0x400000` : sans en-tête de programme, la
 * carte d'adresses ne sait pas traduire une adresse en offset (base 0), et ni
 * les chaînes ni `locate` ne peuvent répondre.
 */
function elf64Fixture(): Uint8Array {
	const bytes = new Uint8Array(ELF64_SIZE);
	const out = writer(bytes);
	out.ascii(0, "\x7fELF");
	out.u8(4, 2); // ELFCLASS64
	out.u8(5, 1); // little-endian
	out.u64(0x20, 0x40); // e_phoff
	out.u64(0x28, 0x100); // e_shoff
	out.u16(0x36, 56); // e_phentsize
	out.u16(0x38, 1); // e_phnum
	out.u16(0x3a, 64); // e_shentsize
	out.u16(0x3c, 4); // e_shnum
	out.u16(0x3e, 3); // e_shstrndx
	// segment 0 : PT_LOAD, R+X, fichier entier chargé à 0x400000
	const ph = 0x40;
	out.u32(ph, 1); // PT_LOAD
	out.u32(ph + 4, 5); // PF_R | PF_X
	out.u64(ph + 8, 0); // p_offset
	out.u64(ph + 0x10, 0x400000); // p_vaddr
	out.u64(ph + 0x18, 0x400000); // p_paddr
	out.u64(ph + 0x20, ELF64_SIZE); // p_filesz
	out.u64(ph + 0x28, ELF64_SIZE); // p_memsz
	out.u64(ph + 0x30, 0x1000); // p_align
	// table des noms
	out.ascii(0x300, "\0.text\0.bss\0.shstrtab\0");
	// section 1 : .text
	const text = 0x100 + 64;
	out.u32(text, 1); // sh_name
	out.u32(text + 4, 1); // SHT_PROGBITS
	out.u64(text + 8, 0x6); // ALLOC | EXECINSTR
	out.u64(text + 0x10, ELF64_TEXT_ADDRESS);
	out.u64(text + 0x18, 0x200);
	out.u64(text + 0x20, 0x40);
	// section 2 : .bss (aucun octet dans le fichier)
	const bss = 0x100 + 128;
	out.u32(bss, 7);
	out.u32(bss + 4, 8); // SHT_NOBITS
	out.u64(bss + 8, 0x3); // WRITE | ALLOC
	out.u64(bss + 0x10, ELF64_BSS_ADDRESS);
	out.u64(bss + 0x18, 0x240);
	out.u64(bss + 0x20, 0x100);
	// section 3 : .shstrtab
	const names = 0x100 + 192;
	out.u32(names, 12);
	out.u32(names + 4, 3);
	out.u64(names + 0x18, 0x300);
	out.u64(names + 0x20, 0x1a);
	out.ascii(0x400, "HELLO_WORLD"); // repérable par l'index Strings
	return bytes;
}

/** ELF32 (ELFCLASS32) avec une seule section `.text`. */
function elf32Fixture(): Uint8Array {
	const bytes = new Uint8Array(1024);
	const out = writer(bytes);
	out.ascii(0, "\x7fELF");
	out.u8(4, 1); // ELFCLASS32
	out.u8(5, 1);
	out.u32(0x20, 0x80); // e_shoff
	out.u16(0x2e, 40); // e_shentsize
	out.u16(0x30, 3); // e_shnum
	out.u16(0x32, 2); // e_shstrndx
	out.ascii(0x200, "\0.text\0.shstrtab\0");
	const text = 0x80 + 40;
	// section 2 : table des noms de sections
	const names = 0x80 + 80;
	out.u32(names, 7);
	out.u32(names + 4, 3);
	out.u32(names + 0x10, 0x200);
	out.u32(names + 0x14, 16);
	out.u32(text, 1);
	out.u32(text + 4, 1);
	out.u32(text + 8, 0x6);
	out.u32(text + 0xc, 0x8048000);
	out.u32(text + 0x10, 0x100);
	out.u32(text + 0x14, 0x20);
	return bytes;
}

/** PE32+ (magic 0x20b) avec `.text` (lecture+exécution) et `.data` (lecture+écriture). */
function pe32PlusFixture(): Uint8Array {
	const bytes = new Uint8Array(2048);
	const out = writer(bytes);
	out.ascii(0, "MZ");
	out.u32(0x3c, 0x80); // e_lfanew
	out.u32(0x80, 0x00004550); // "PE\0\0"
	out.u16(0x80 + 6, 2); // NumberOfSections
	out.u16(0x80 + 20, 0xf0); // SizeOfOptionalHeader
	const optional = 0x80 + 24;
	out.u16(optional, 0x20b); // PE32+
	out.u64(optional + 24, 0x140000000); // ImageBase
	const table = optional + 0xf0;
	out.ascii(table, ".text");
	out.u32(table + 8, 0x100); // VirtualSize
	out.u32(table + 12, 0x1000); // VirtualAddress
	out.u32(table + 16, 0x200); // SizeOfRawData
	out.u32(table + 20, 0x400); // PointerToRawData
	out.u32(table + 36, 0x60000020); // code | execute | read
	const data = table + 40;
	out.ascii(data, ".data");
	out.u32(data + 8, 0x100);
	out.u32(data + 12, 0x2000);
	out.u32(data + 16, 0x200);
	out.u32(data + 20, 0x600);
	out.u32(data + 36, 0xc0000040); // initialized data | read | write
	return bytes;
}

/** PE32 (magic 0x10b), ImageBase sur 32 bits. */
function pe32Fixture(): Uint8Array {
	const bytes = new Uint8Array(2048);
	const out = writer(bytes);
	out.ascii(0, "MZ");
	out.u32(0x3c, 0x40);
	out.u32(0x40, 0x00004550);
	out.u16(0x40 + 6, 1);
	out.u16(0x40 + 20, 0xe0);
	const optional = 0x40 + 24;
	out.u16(optional, 0x10b);
	out.u32(optional + 28, 0x400000);
	const table = optional + 0xe0;
	out.ascii(table, ".text");
	out.u32(table + 8, 0x80);
	out.u32(table + 12, 0x1000);
	out.u32(table + 16, 0x200);
	out.u32(table + 20, 0x200);
	out.u32(table + 36, 0x60000020);
	return bytes;
}

const cleanups: Array<() => void> = [];
afterEach(() => {
	for (const cleanup of cleanups.splice(0)) cleanup();
});

interface Context {
	harness: Harness;
	projectId: string;
	app: ReturnType<typeof createApp>;
}

/**
 * Modèle Ghidra (`model.json`) de l'ELF fabriqué ci-dessus : ce sont ses blocs mémoire que la route sert, les
 * en-têtes du fichier ne servant plus qu'au format. `imageBase` égale celle du `PT_LOAD` : pas de décalage.
 * La chaîne est à l'adresse de `HELLO_WORLD` dans cet ELF.
 */
const MODEL = {
	modelVersion: 13,
	program: "elf64.bin",
	imageBase: "0x400000",
	format: "Executable and Linking Format (ELF)",
	language: "x86:LE:64:default",
	functions: [],
	imports: [],
	exports: [],
	segments: [
		{ name: ".text", start: "0x400200", end: "0x40023f", size: 0x40, r: true, w: false, x: true, initialized: true, perms: "r-x" },
		{ name: ".bss", start: "0x402000", end: "0x4020ff", size: 0x100, r: true, w: true, x: false, initialized: false, perms: "rw-" },
	],
	strings: [
		{ address: "0x400400", value: "HELLO_WORLD", length: 11, type: "TerminatedCString", block: ".rodata", blockOffset: 0 },
	],
	names: [],
	literals: [],
	calls: [],
	xrefs: [],
	disasm: [],
};

/** Faux `analyzeHeadless` : recopie le modèle ci-dessus à l'emplacement que le service attend (dernier `ExportModel.java`). */
function fakeAnalyze(dir: string): string {
	const model = join(dir, "model-fixture.json");
	writeFileSync(model, JSON.stringify(MODEL));
	const path = join(dir, "fake-analyze.sh");
	writeFileSync(
		path,
		[
			"#!/bin/sh",
			'for arg in "$@"; do if [ "$p" = ExportModel.java ]; then out="$arg"; fi; p="$arg"; done',
			`mkdir -p "$(dirname "$out")" && cp ${JSON.stringify(model)} "$out"`,
			"exit 0",
			"",
		].join("\n"),
	);
	chmodSync(path, 0o755);
	return path;
}

async function setupBinary(): Promise<Context> {
	const harness = makeHarness({ analysisTimeoutMs: 5_000 });
	process.env.UV_GHIDRA_ANALYZE = fakeAnalyze(harness.dir);
	const service = harness.service;
	const context: Context = {
		harness,
		projectId: "",
		app: createApp(service, `${harness.dir}/web`),
	};
	const response = await service.create(uploadRequest(elf64Fixture(), "elf64.bin"));
	const { id } = (await response.json()) as { id: string };
	await waitFor(async () => {
		const body = await (await service.get(id)).text();
		return (JSON.parse(body) as { status: string }).status === "ready";
	});
	context.projectId = id;
	await service.open(id);

	cleanups.push(async () => {
		await service.shutdown();
		rmSync(harness.dir, { recursive: true, force: true });
	});
	return context;
}

const get = (context: Context, path: string) => context.app.fetch(new Request(`http://127.0.0.1:7777${path}`));

describe("format et sections", () => {
	test("ELF64 : sections triées par offset, adresse et droits, .bss sans octets", () => {
		const bytes = elf64Fixture();
		expect(detectFormat(bytes)).toBe("ELF64");
		const sections = parseElfSections(bytes);
		expect(sections.map((section) => section.name)).toEqual([".text", ".bss", ".shstrtab"]);
		const text = sections.find((section) => section.name === ".text")!;
		expect(text).toEqual({
			name: ".text",
			fileOffset: 0x200,
			fileSize: 0x40,
			address: "0x400200",
			flags: "r-x",
		});
		const bss = sections.find((section) => section.name === ".bss")!;
		expect(bss.fileSize).toBe(0); // SHT_NOBITS : rien dans le fichier
		expect(bss.address).toBe("0x402000");
		expect(bss.flags).toBe("rw-");
		const names = sections.find((section) => section.name === ".shstrtab")!;
		expect(names.address).toBeNull(); // non chargée
		expect(names.flags).toBe("---");
	});

	test("ELF32 : table de sections 32 bits", () => {
		const bytes = elf32Fixture();
		expect(detectFormat(bytes)).toBe("ELF32");
		const sections = parseElfSections(bytes);
		expect(sections.map((section) => section.name)).toEqual([".text", ".shstrtab"]);
		expect(sections[0]).toEqual({
			name: ".text",
			fileOffset: 0x100,
			fileSize: 0x20,
			address: "0x8048000",
			flags: "r-x",
		});
	});

	test("PE32+ : adresses absolues (ImageBase 0x140000000)", () => {
		const bytes = pe32PlusFixture();
		expect(detectFormat(bytes)).toBe("PE32+");
		const sections = parsePeSections(bytes);
		expect(sections.map((section) => [section.name, section.address, section.flags])).toEqual([
			[".text", "0x140001000", "r-x"],
			[".data", "0x140002000", "rw-"],
		]);
		expect(sections[0]).toMatchObject({ fileOffset: 0x400, fileSize: 0x200 });
	});

	test("PE32 : ImageBase sur 32 bits", () => {
		const bytes = pe32Fixture();
		expect(detectFormat(bytes)).toBe("PE32");
		const sections = parsePeSections(bytes);
		expect(sections).toEqual([
			{ name: ".text", fileOffset: 0x200, fileSize: 0x200, address: "0x401000", flags: "r-x" },
		]);
	});

	test("format inconnu et Mach-O : aucune section, sans invention", () => {
		const raw = new Uint8Array(64);
		expect(detectFormat(raw)).toBe("unknown");
		expect(parseSections(raw)).toEqual([]);
		const macho = new Uint8Array(64);
		macho[0] = 0xcf;
		macho[1] = 0xfa;
		macho[2] = 0xed;
		macho[3] = 0xfe;
		expect(detectFormat(macho)).toBe("Mach-O 64");
		expect(parseSections(macho)).toEqual([]);
		expect(parseSections(elf64Fixture()).length).toBeGreaterThan(0);
	});
});

describe("routes du hex viewer", () => {
	test("info : format, sections triées, segments du modèle", async () => {
		const context = await setupBinary();
		const response = await get(context, "/api/uv/binary/info");
		expect(response.status).toBe(200);
		const body = (await response.json()) as {
			name: string;
			size: number;
			sha256: string;
			format: string;
			sections: Array<{ name: string; fileOffset: number; fileSize: number; address?: string; perms: string }>;
			segments: Array<{ address: string; memorySize: number; fileOffset: number; fileSize: number; flags: string }>;
		};
		expect(body.name).toBe("elf64.bin");
		expect(body.size).toBe(ELF64_SIZE);
		expect(body.format).toBe("Executable and Linking Format (ELF)"); // format du modèle Ghidra
		expect(body.sha256).toMatch(/^[0-9a-f]{64}$/);
		// Blocs mémoire **de Ghidra** : triés par adresse, avec leurs permissions `perms` ; la table des noms de
		// sections, non chargée, n'en fait pas partie.
		expect(body.sections.map((section) => section.name)).toEqual([".text", ".bss"]);
		const text = body.sections.find((section) => section.name === ".text")!;
		expect(text).toEqual({ name: ".text", fileOffset: 0x200, fileSize: 0x40, address: "0x400200", perms: "r-x" });
		const bss = body.sections.find((section) => section.name === ".bss")!;
		expect(bss.fileSize).toBe(0); // SHT_NOBITS : rien dans le fichier
		expect(bss.address).toBe("0x402000");
		expect(bss.perms).toBe("rw-");
		// Les segments reprennent les mêmes blocs.
		expect(body.segments).toEqual([
			{ address: "0x400200", memorySize: 0x40, fileOffset: 0x200, fileSize: 0x40, flags: "r-x" },
			{ address: "0x402000", memorySize: 0x100, fileOffset: 0, fileSize: 0, flags: "rw-" },
		]);
	});

	test("bytes : plages, bornes, fin de fichier et refus", async () => {
		const context = await setupBinary();
		const first = await get(context, "/api/uv/binary/bytes?offset=0&length=16");
		expect(first.status).toBe(200);
		expect(first.headers.get("content-type")).toBe("application/octet-stream");
		const head = new Uint8Array(await first.arrayBuffer());
		expect(head.byteLength).toBe(16);
		expect([...head.slice(0, 4)]).toEqual([0x7f, 0x45, 0x4c, 0x46]);

		const string = await get(context, "/api/uv/binary/bytes?offset=1024&length=11");
		expect(new TextDecoder().decode(await string.arrayBuffer())).toBe("HELLO_WORLD");

		// Tronquée à la fin du fichier, jamais d'erreur pour un dépassement de fin.
		const tail = await get(context, `/api/uv/binary/bytes?offset=${ELF64_SIZE - 6}&length=64`);
		expect(tail.status).toBe(200);
		expect((await tail.arrayBuffer()).byteLength).toBe(6);

		for (const query of [
			`offset=${ELF64_SIZE}&length=1`, // premier octet hors du fichier
			"offset=-1&length=1",
			"offset=0&length=0",
			"offset=0&length=65537", // plafond de 64 Kio
			"offset=abc&length=1",
			"offset=0&length=1.5",
		]) {
			const refused = await get(context, `/api/uv/binary/bytes?${query}`);
			expect(refused.status).toBe(400);
			const body = (await refused.json()) as { error: { code: string } };
			expect(body.error.code).toBe("invalid-range");
		}
	});

	test("locate : adresse ↔ offset, section, chaîne, .bss non adossée", async () => {
		const context = await setupBinary();
		const byAddress = await get(context, "/api/uv/binary/locate?address=0x400210");
		expect(byAddress.status).toBe(200);
		expect(await byAddress.json()).toEqual({
			offset: 0x210,
			address: "0x400210",
			section: ".text",
			function: null, // aucune étendue de fonction dans le faux modèle
			string: null,
		});

		const byOffset = await get(context, "/api/uv/binary/locate?offset=512");
		expect(await byOffset.json()).toEqual({
			offset: 512,
			address: "0x400200",
			section: ".text",
			function: null,
			string: null,
		});

		// Chaîne de l'index Strings (offset 0x400) : couverte par la chaîne.
		const overString = await get(context, "/api/uv/binary/locate?address=0x400402");
		const covered = (await overString.json()) as { string: { address: string; value: string } | null };
		expect(covered.string).toEqual({ address: "0x400400", value: "HELLO_WORLD" });

		// Adresse sans octets dans le fichier (.bss, au-delà du segment).
		const unmapped = await get(context, "/api/uv/binary/locate?address=0x402000");
		expect(unmapped.status).toBe(404);
		expect(((await unmapped.json()) as { error: { code: string } }).error.code).toBe("unmapped-address");

		expect((await get(context, "/api/uv/binary/locate?offset=4096")).status).toBe(400);
		expect((await get(context, "/api/uv/binary/locate?address=zzz")).status).toBe(400);
		expect((await get(context, "/api/uv/binary/locate")).status).toBe(400);
		// Aller-retour adresse → offset → adresse.
		const roundTrip = (await (
			await get(context, `/api/uv/binary/locate?address=0x400fff`)
		).json()) as { offset: number };
		const back = (await (
			await get(context, `/api/uv/binary/locate?offset=${roundTrip.offset}`)
		).json()) as { address: string };
		expect(back.address).toBe("0x400fff");
	});
});

describe("plages d'octets", () => {
	test("readRange tronque à la fin du fichier et ne lit pas au-delà", () => {
		const path = join(import.meta.dir, "..", ".tmp-range.bin");
		writeFileSync(path, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
		cleanups.push(() => rmSync(path, { force: true }));
		expect([...readRange(path, 0, 4)]).toEqual([1, 2, 3, 4]);
		expect([...readRange(path, 6, 10)]).toEqual([7, 8]); // tronqué
		expect([...readRange(path, 8, 10)]).toEqual([]); // offset = taille
	});

	test("segmentForAddress / segmentForOffset : bornes et hors-segment", () => {
		const segments = [
			{ address: "0x400000", memorySize: 4096, fileOffset: 0, fileSize: 4096, flags: "r--" },
		];
		expect(segmentForAddress(0x400000, segments)).toEqual({ segment: segments[0]!, offset: 0 });
		expect(segmentForAddress(0x400fff, segments)).toEqual({ segment: segments[0]!, offset: 0xfff });
		expect(segmentForAddress(0x401000, segments)).toBeNull(); // juste après la fin
		expect(segmentForOffset(0x10, segments)).toEqual({ segment: segments[0]!, address: 0x400010 });
		// Segment qui ne couvre pas les en-têtes : l'offset n'a pas d'adresse.
		const late = [{ address: "0x400100", memorySize: 256, fileOffset: 0x100, fileSize: 256, flags: "r-x" }];
		expect(segmentForOffset(0x10, late)).toBeNull();
		expect(segmentForOffset(0x100, late)).toEqual({ segment: late[0]!, address: 0x400100 });
	});

	test("extractBlockRanges : blocs contigus, fonction non contiguë, références ignorées", () => {
		const html = [
			// deux instructions du bloc 0x404670 de la fonction 0x406c00
			'<span data-action-context-location="/instruction/0x406c00:Code_x86_64/0x404670:Code_x86_64/0x404670:Code_x86_64">',
			'<span data-action-context-location="/instruction/0x406c00:Code_x86_64/0x404670:Code_x86_64/0x404674:Code_x86_64">',
			// une instruction de son bloc 0x406c00
			'<span data-action-context-location="/instruction/0x406c00:Code_x86_64/0x406c00:Code_x86_64/0x406c00:Code_x86_64">',
			// une référence vers une autre fonction : à ignorer
			'<span data-location-references="/instruction/0x404000:Code_x86_64/0x404000:Code_x86_64/0x404000:Code_x86_64">',
		].join("\n");
		expect(extractBlockRanges(html, "0x406c00:Code_x86_64")).toEqual([
			[0x404670, 0x404674],
			[0x406c00, 0x406c00],
		]);
		// L'étendue mini/maxi couvrirait 9 620 octets à tort : les blocs évitent ça.
		expect(extractInstructionAddresses(html, "0x406c00:Code_x86_64")).toEqual([
			0x404670, 0x404674, 0x406c00,
		]);
	});

	test("extractInstructionAddresses relève les adresses du désassemblage", () => {
		const html = [
			'<span data-action-context-location="/instruction/0x404d10:Code_x86_64/0x404d10:Code_x86_64/0x404d10:Code_x86_64">',
			'<span data-action-context-location="/instruction/0x404d10:Code_x86_64/0x404d10:Code_x86_64/0x404d14:Code_x86_64">',
			'<span data-action-context-location="/instruction/0x404d10:Code_x86_64/0x404d10:Code_x86_64/0x404d10:Code_x86_64">',
			'<span data-action-context-location="/function/0x404d10:Code_x86_64">',
		].join("\n");
		expect(extractInstructionAddresses(html)).toEqual([0x404d10, 0x404d14]);
	});
});
