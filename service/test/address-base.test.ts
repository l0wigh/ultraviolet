/**
 * Base de chargement **par format** (bloc `rizin-6`), en un seul endroit :
 * `loadBase`. Trois familles, chacune prouvée sur des octets réels ou fabriqués
 * à la main :
 *  - ELF PIE (`ls`, vrai binaire du dépôt) ;
 *  - ELF PIE **sans en-têtes de sections** (comme `sample-stripped` : `e_shoff = 0`) ;
 *  - ELF non-PIE `ET_EXEC` (fabriqué : `vaddr` absolues) ;
 *  - PE32+ et PE32 (`ImageBase` de l'en-tête optionnel).
 *
 * Le défaut d'origine : `parseLoadSegments` lisait la signature « MZ » en
 * **big-endian** (`0x4d5a` au lieu de `0x5a4d`), donc aucun PE n'était reconnu,
 * `loadBase` retombait sur 0 et Rizin chargeait `sample-pe.exe` à 0 — fonctions
 * à `0x1630` au lieu de `0x140001630`.
 */
import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { buildAddressMap, loadBase, parseLoadSegments, peImageBase } from "../src/engines/address-map";
import { readWholeFile } from "../src/binary";

const LS = "/bin/ls";

/** ELF64 minimal : `e_type`, un PT_LOAD, et éventuellement des en-têtes de sections. */
function elf64(options: {
	type: number;
	loadAddress: number;
	loadSize?: number;
	sectionHeaders: boolean;
}): Uint8Array {
	const size = 0x400;
	const bytes = new Uint8Array(size);
	const view = new DataView(bytes.buffer);
	bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0); // ELF64, little-endian
	view.setUint16(16, options.type, true); // e_type
	view.setBigUint64(0x20, 0x40n, true); // e_phoff
	view.setUint16(0x36, 56, true); // e_phentsize
	view.setUint16(0x38, 1, true); // e_phnum
	// En-têtes de sections : présents chez `ls`, absents chez `sample-stripped`.
	view.setBigUint64(0x28, options.sectionHeaders ? 0x200n : 0n, true); // e_shoff
	view.setUint16(0x3a, options.sectionHeaders ? 64 : 0, true); // e_shentsize
	view.setUint16(0x3c, options.sectionHeaders ? 1 : 0, true); // e_shnum
	// PT_LOAD
	view.setUint32(0x40, 1, true);
	view.setBigUint64(0x40 + 0x08, 0n, true); // p_offset
	view.setBigUint64(0x40 + 0x10, BigInt(options.loadAddress), true); // p_vaddr
	view.setBigUint64(0x40 + 0x20, BigInt(options.loadSize ?? size), true); // p_filesz
	view.setBigUint64(0x40 + 0x28, BigInt(options.loadSize ?? size), true); // p_memsz
	return bytes;
}

/** PE minimal : DOS + PE + COFF + en-tête optionnel + table des sections. */
function pe(options: { magic: 0x20b | 0x10b; imageBase: number; sections: Array<{ rva: number; size: number }> }): Uint8Array {
	const optionalSize = options.magic === 0x20b ? 240 : 224;
	const peOffset = 0x80;
	const tableOffset = peOffset + 24 + optionalSize;
	const size = tableOffset + options.sections.length * 40 + 0x200;
	const bytes = new Uint8Array(size);
	const view = new DataView(bytes.buffer);
	bytes.set([0x4d, 0x5a], 0); // « MZ » : 0x4d puis 0x5a
	view.setUint32(0x3c, peOffset, true); // e_lfanew
	view.setUint32(peOffset, 0x00004550, true); // « PE\0\0 »
	view.setUint16(peOffset + 4, 0x8664, true); // machine x86-64
	view.setUint16(peOffset + 6, options.sections.length, true); // NumberOfSections
	view.setUint16(peOffset + 20, optionalSize, true); // SizeOfOptionalHeader
	view.setUint16(peOffset + 24, options.magic, true); // Magic
	if (options.magic === 0x20b) view.setBigUint64(peOffset + 24 + 24, BigInt(options.imageBase), true);
	else view.setUint32(peOffset + 24 + 28, options.imageBase, true);
	options.sections.forEach((section, index) => {
		const base = tableOffset + index * 40;
		view.setUint32(base + 8, section.size, true); // VirtualSize
		view.setUint32(base + 12, section.rva, true); // VirtualAddress (RVA)
		view.setUint32(base + 16, section.size, true); // SizeOfRawData
		view.setUint32(base + 20, 0x400 + index * 0x200, true); // PointerToRawData
	});
	return bytes;
}

describe("loadBase : ELF", () => {
	test("PIE réelle (`ls`) : chargée à 0x400000, delta 0x400000", () => {
		if (!existsSync(LS)) throw new Error(`binaire de test absent : ${LS}`);
		const base = loadBase(readWholeFile(LS));
		expect(base.format).toBe("elf");
		expect(base.elfType).toBe(3); // ET_DYN
		expect(base.imageBase).toBeNull();
		expect(base.base).toBe(0x400000);
		expect(base.delta).toBe(0x400000);
	});

	test("PIE sans en-têtes de sections (comme `sample-stripped`) : même base", () => {
		// `sample-stripped` a e_shoff = 0 et e_shnum = 0 : la base ne doit dépendre que
		// des en-têtes de **programme**.
		const bytes = elf64({ type: 3, loadAddress: 0, sectionHeaders: false });
		const view = new DataView(bytes.buffer);
		expect(view.getBigUint64(0x28, true)).toBe(0n);
		const base = loadBase(bytes);
		expect(base.base).toBe(0x400000);
		expect(base.delta).toBe(0x400000);
		expect(parseLoadSegments(bytes)).toHaveLength(1);
	});

	test("non-PIE (`ET_EXEC`) : adresses absolues, delta 0", () => {
		const base = loadBase(elf64({ type: 2, loadAddress: 0x8048000, sectionHeaders: true }));
		expect(base.format).toBe("elf");
		expect(base.elfType).toBe(2);
		expect(base.base).toBe(0x8048000);
		expect(base.delta).toBe(0);
		const map = buildAddressMap(elf64({ type: 2, loadAddress: 0x8048000, sectionHeaders: true }));
		expect(map.toCanonical(0x8048000)).toBe(0x8048000);
	});
});

describe("loadBase : PE", () => {
	test("PE32+ : ImageBase de l'en-tête optionnel, sections à ImageBase + RVA", () => {
		const bytes = pe({
			magic: 0x20b,
			imageBase: 0x140000000,
			sections: [
				{ rva: 0x1000, size: 0x1000 },
				{ rva: 0x1af000, size: 0x2000 },
			],
		});
		expect(peImageBase(bytes)).toBe(0x140000000);
		const base = loadBase(bytes);
		expect(base.format).toBe("pe");
		expect(base.base).toBe(0x140000000);
		expect(base.delta).toBe(0);
		const segments = parseLoadSegments(bytes);
		expect(segments.map((segment) => segment.virtualAddress)).toEqual([0x140001000, 0x1401af000]);
		// La signature « MZ » se lit en petit-boutiste : c'est le bug d'origine.
		expect(new DataView(bytes.buffer).getUint16(0, true)).toBe(0x5a4d);
		expect(new DataView(bytes.buffer).getUint16(0)).toBe(0x4d5a);
	});

	test("PE32 (magic 0x10b) : ImageBase sur 32 bits", () => {
		const bytes = pe({ magic: 0x10b, imageBase: 0x400000, sections: [{ rva: 0x1000, size: 0x1000 }] });
		expect(peImageBase(bytes)).toBe(0x400000);
		expect(loadBase(bytes).base).toBe(0x400000);
		expect(parseLoadSegments(bytes)[0]!.virtualAddress).toBe(0x401000);
	});

	test("les conversions d'un PE restent cohérentes", () => {
		const bytes = pe({ magic: 0x20b, imageBase: 0x140000000, sections: [{ rva: 0x1000, size: 0x1000 }] });
		const map = buildAddressMap(bytes);
		// Une adresse PE est déjà la nôtre : aucune conversion, aucun décalage.
		expect(map.toCanonical(0x140001630)).toBe(0x140001630);
		expect(map.toEngine(0x140001630)).toBe(0x140001630);
		// L'offset fichier passe par la section (PointerToRawData = 0x400).
		expect(map.toFileOffset(0x140001630)).toBe(0x400 + 0x630);
		expect(map.toCanonicalFromOffset(0x400 + 0x630)).toBe(0x140001630);
	});

	test("ni ELF ni PE : base 0, format inconnu", () => {
		const bytes = new Uint8Array(128);
		expect(loadBase(bytes).format).toBe("unknown");
		expect(loadBase(bytes).base).toBe(0);
	});
});

describe("non-régression ELF", () => {
	test("`ls` : la carte d'adresses ne bouge pas", () => {
		if (!existsSync(LS)) throw new Error(`binaire de test absent : ${LS}`);
		const map = buildAddressMap(readWholeFile(LS));
		expect(map.format).toBe("elf");
		expect(map.base).toBe(0x400000);
		expect(map.delta).toBe(0x400000);
		expect(map.toCanonical(0x4d10)).toBe(0x404d10);
		expect(map.toEngine(0x404d10)).toBe(0x4d10);
		expect(map.toFileOffset(0x404d10)).toBe(0x4d10);
		expect(map.toCanonicalFromOffset(0x4d10)).toBe(0x404d10);
	});
});
