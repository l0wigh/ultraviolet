/**
 * Hex viewer : lecture directe du binaire, sections, correspondance
 * adresse ↔ offset (docs/CONTRACT-hex.md).
 *
 * Les octets sont lus dans le fichier du projet, **hors** de la file du moteur :
 * aucune de ces fonctions ne touche au daemon l'ancien moteur.
 *
 * Sections : parseur écrit à la main pour ELF (32 et 64 bits) et PE (PE32 et
 * PE32+). Une bibliothèque comme `elfy` ou `pe-library` aurait ajouté une
 * dépendance pour deux formats dont on ne lit que la table des sections (une
 * centaine de lignes de lecture d'entiers ici, sans allocation du fichier).
 * Mach-O n'est pas parsé : `sections: []` et le format est annoncé comme tel.
 */
import { closeSync, fstatSync, openSync, readSync, statSync } from "node:fs";

export interface BinarySection {
	name: string;
	fileOffset: number;
	fileSize: number;
	address: string | null;
	flags: string;
}

export interface BinarySegment {
	address: string;
	memorySize: number;
	fileOffset: number;
	fileSize: number;
	flags: string;
}

export interface BinaryInfo {
	name: string;
	size: number;
	sha256: string;
	format: string;
	sections: BinarySection[];
	segments: BinarySegment[];
}

export interface BinaryLocation {
	offset: number | null;
	address: string | null;
	section: string | null;
	function: { id: string; name: string } | null;
	string: { address: string; value: string } | null;
}

/** Plafond d'une requête `binary/bytes` (contrat). */
export const MAX_BYTES_RANGE = 65_536;

const hex = (value: number): string => `0x${value.toString(16)}`;

/** Petit lecteur d'entiers, sans copie du fichier. */
class Reader {
	readonly bytes: Uint8Array;

	constructor(bytes: Uint8Array) {
		this.bytes = bytes;
	}

	get length(): number {
		return this.bytes.length;
	}

	u8(offset: number): number {
		return offset >= 0 && offset < this.bytes.length ? this.bytes[offset]! : 0;
	}

	u16(offset: number, bigEndian = false): number {
		if (offset < 0 || offset + 2 > this.bytes.length) return 0;
		const view = new DataView(this.bytes.buffer, this.bytes.byteOffset, this.bytes.byteLength);
		return view.getUint16(offset, !bigEndian);
	}

	u32(offset: number, bigEndian = false): number {
		if (offset < 0 || offset + 4 > this.bytes.length) return 0;
		const view = new DataView(this.bytes.buffer, this.bytes.byteOffset, this.bytes.byteLength);
		return view.getUint32(offset, !bigEndian);
	}

	u64(offset: number, bigEndian = false): number {
		if (offset < 0 || offset + 8 > this.bytes.length) return 0;
		const view = new DataView(this.bytes.buffer, this.bytes.byteOffset, this.bytes.byteLength);
		return Number(view.getBigUint64(offset, !bigEndian));
	}

	cstring(offset: number, limit = 128): string {
		let out = "";
		for (let index = 0; index < limit; index += 1) {
			const byte = this.u8(offset + index);
			if (byte === 0) break;
			out += String.fromCharCode(byte);
		}
		return out;
	}
}

/** Lit tout le fichier : réservé aux en-têtes (`info`), jamais aux plages. */
export function readWholeFile(path: string): Uint8Array {
	const fd = openSync(path, "r");
	try {
		const size = fstatSync(fd).size;
		const buffer = Buffer.alloc(size);
		readSync(fd, buffer, 0, size, 0);
		return new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
	} finally {
		closeSync(fd);
	}
}

/**
 * Lit `length` octets à `offset`, tronqué à la fin du fichier.
 * Aucune lecture au-delà de ce qui est demandé.
 */
export function readRange(path: string, offset: number, length: number): Uint8Array {
	const size = statSync(path).size;
	const start = Math.min(Math.max(offset, 0), size);
	const wanted = Math.max(0, Math.min(length, size - start));
	if (wanted === 0) return new Uint8Array(0);
	const fd = openSync(path, "r");
	try {
		const buffer = Buffer.alloc(wanted);
		const read = readSync(fd, buffer, 0, wanted, start);
		return new Uint8Array(buffer.buffer, buffer.byteOffset, read);
	} finally {
		closeSync(fd);
	}
}

/** Format tel que le service le détermine, sans outil externe. */
export function detectFormat(bytes: Uint8Array): string {
	const reader = new Reader(bytes);
	if (reader.u8(0) === 0x7f && reader.u8(1) === 0x45 && reader.u8(2) === 0x4c && reader.u8(3) === 0x46) {
		const bits = reader.u8(4) === 1 ? 32 : 64;
		const data = reader.u8(5) === 2 ? "be" : "le";
		return data === "be" ? `ELF${bits} (big-endian)` : `ELF${bits}`;
	}
	if (reader.u8(0) === 0x4d && reader.u8(1) === 0x5a) {
		const peOffset = reader.u32(0x3c);
		if (reader.u32(peOffset) === 0x00004550) {
			const magic = reader.u16(peOffset + 24);
			if (magic === 0x20b) return "PE32+";
			if (magic === 0x10b) return "PE32";
			return "PE";
		}
		return "MZ (DOS)";
	}
	const magic = reader.u32(0);
	if (magic === 0xfeedface || magic === 0xcefaedfe) return "Mach-O";
	if (magic === 0xfeedfacf || magic === 0xcffaedfe) return "Mach-O 64";
	if (magic === 0xcafebabe || magic === 0xbebafeca) return "Mach-O fat";
	return "unknown";
}

/** Sections ELF (32 et 64 bits). `.bss` (SHT_NOBITS) a `fileSize: 0`. */
export function parseElfSections(bytes: Uint8Array): BinarySection[] {
	const reader = new Reader(bytes);
	const is64 = reader.u8(4) === 2;
	const bigEndian = reader.u8(5) === 2;
	const tableOffset = is64 ? reader.u64(0x28, bigEndian) : reader.u32(0x20, bigEndian);
	const entrySize = is64 ? reader.u16(0x3a, bigEndian) : reader.u16(0x2e, bigEndian);
	const count = is64 ? reader.u16(0x3c, bigEndian) : reader.u16(0x30, bigEndian);
	const namesIndex = is64 ? reader.u16(0x3e, bigEndian) : reader.u16(0x32, bigEndian);
	if (tableOffset === 0 || entrySize === 0 || count === 0) return [];

	const header = (index: number): number => tableOffset + index * entrySize;
	const namesOffset = is64 ? reader.u64(header(namesIndex) + 0x18, bigEndian) : reader.u32(header(namesIndex) + 0x10, bigEndian);

	const sections: BinarySection[] = [];
	for (let index = 0; index < count; index += 1) {
		const base = header(index);
		if (base + entrySize > reader.length) break;
		const nameOffset = reader.u32(base, bigEndian);
		const type = reader.u32(base + 4, bigEndian);
		const flags = is64 ? reader.u64(base + 8, bigEndian) : reader.u32(base + 8, bigEndian);
		const address = is64 ? reader.u64(base + 0x10, bigEndian) : reader.u32(base + 0xc, bigEndian);
		const offset = is64 ? reader.u64(base + 0x18, bigEndian) : reader.u32(base + 0x10, bigEndian);
		const size = is64 ? reader.u64(base + 0x20, bigEndian) : reader.u32(base + 0x14, bigEndian);
		if (type === 0) continue; // SHT_NULL
		const name = reader.cstring(namesOffset + nameOffset);
		// SHT_NOBITS (.bss) : taille en mémoire, aucun octet dans le fichier.
		const fileSize = type === 8 ? 0 : size;
		sections.push({
			name,
			fileOffset: offset,
			fileSize,
			address: flags & 0x2 ? hex(address) : null,
			flags: sectionFlags(Boolean(flags & 0x2), Boolean(flags & 0x1), Boolean(flags & 0x4)),
		});
	}
	return sections.sort((left, right) => left.fileOffset - right.fileOffset);
}

/** Sections PE (PE32 et PE32+), adresses absolues (ImageBase comprise). */
export function parsePeSections(bytes: Uint8Array): BinarySection[] {
	const reader = new Reader(bytes);
	const peOffset = reader.u32(0x3c);
	if (reader.u32(peOffset) !== 0x00004550) return [];
	const count = reader.u16(peOffset + 6);
	const optionalSize = reader.u16(peOffset + 20);
	const optionalOffset = peOffset + 24;
	const magic = reader.u16(optionalOffset);
	const imageBase = magic === 0x20b ? reader.u64(optionalOffset + 24) : reader.u32(optionalOffset + 28);
	const tableOffset = optionalOffset + optionalSize;

	const sections: BinarySection[] = [];
	for (let index = 0; index < count; index += 1) {
		const base = tableOffset + index * 40;
		if (base + 40 > reader.length) break;
		const name = reader.cstring(base, 8);
		const virtualSize = reader.u32(base + 8);
		const virtualAddress = reader.u32(base + 12);
		const rawSize = reader.u32(base + 16);
		const rawOffset = reader.u32(base + 20);
		const characteristics = reader.u32(base + 36);
		sections.push({
			name,
			fileOffset: rawOffset,
			fileSize: rawSize,
			address: hex(imageBase + virtualAddress),
			flags: sectionFlags(
				Boolean(characteristics & 0x40000000),
				Boolean(characteristics & 0x80000000),
				Boolean(characteristics & 0x20000000),
			),
		});
	}
	return sections.sort((left, right) => left.fileOffset - right.fileOffset);
}

/** "r-x", "rw-", "---"… */
function sectionFlags(read: boolean, write: boolean, execute: boolean): string {
	return `${read ? "r" : "-"}${write ? "w" : "-"}${execute ? "x" : "-"}`;
}

/**
 * Exports d'un PE, lus dans le répertoire d'export (`IMAGE_EXPORT_DIRECTORY`).
 * Source prouvée : les en-têtes du fichier. Vide si le PE n'exporte rien ou si
 * le format n'est pas PE (les exports ELF `.dynsym` ne sont pas traités).
 */
export function parsePeExports(bytes: Uint8Array): Array<{ name: string; address: number; target?: string }> {
	const reader = new Reader(bytes);
	if (reader.u16(0) !== 0x5a4d) return [];
	const peOffset = reader.u32(0x3c);
	if (reader.u32(peOffset) !== 0x00004550) return [];
	const optionalOffset = peOffset + 24;
	const magic = reader.u16(optionalOffset);
	const imageBase = magic === 0x20b ? reader.u64(optionalOffset + 24) : reader.u32(optionalOffset + 28);
	const directoriesOffset = optionalOffset + (magic === 0x20b ? 112 : 96);
	const count = reader.u32(directoriesOffset);
	const exportRva = count > 0 ? reader.u32(directoriesOffset + 8) : 0;
	if (exportRva === 0) return [];

	const sections = parsePeSections(bytes);
	const offsetOf = (rva: number): number | null => {
		for (const section of sections) {
			const start = Number.parseInt(section.address ?? "0x0", 16) - imageBase;
			if (rva >= start && rva < start + Math.max(section.fileSize, 1)) {
				return section.fileOffset + (rva - start);
			}
		}
		return null;
	};
	const base = offsetOf(exportRva);
	if (base === null) return [];
	const numberOfNames = reader.u32(base + 0x18);
	const functionsRva = reader.u32(base + 0x1c);
	const namesRva = reader.u32(base + 0x20);
	const ordinalsRva = reader.u32(base + 0x24);
	const functionsOffset = offsetOf(functionsRva);
	const namesOffset = offsetOf(namesRva);
	const ordinalsOffset = offsetOf(ordinalsRva);
	if (functionsOffset === null || namesOffset === null || ordinalsOffset === null) return [];

	const exports: Array<{ name: string; address: number; target?: string }> = [];
	for (let index = 0; index < numberOfNames; index += 1) {
		const nameRva = reader.u32(namesOffset + index * 4);
		const nameOffset = offsetOf(nameRva);
		if (nameOffset === null) continue;
		const name = reader.cstring(nameOffset);
		const ordinal = reader.u16(ordinalsOffset + index * 2);
		const functionRva = reader.u32(functionsOffset + ordinal * 4);
		exports.push({ name, address: imageBase + functionRva });
	}
	return exports;
}

/** Sections d'après le format détecté ; vide si le format n'est pas géré. */
export function parseSections(bytes: Uint8Array): BinarySection[] {
	const format = detectFormat(bytes);
	if (format.startsWith("ELF")) return parseElfSections(bytes);
	if (format === "PE32" || format === "PE32+") return parsePeSections(bytes);
	return [];
}

/**
 * Réexprime les adresses de sections dans l'espace de l'ancien moteur.
 *
 * Les en-têtes d'une PIE donnent des adresses non rebasées (`.text` → `0x4ce0`)
 * alors que on la charge à `0x400000`. Le décalage est mesuré sur une
 * section adossée à un segment, puis appliqué à **toutes** les sections
 * chargées, `.bss` compris (elle n'a pas d'octets dans le fichier mais elle a
 * bien une adresse en mémoire).
 */
export function rebaseSections(sections: BinarySection[], segments: BinarySegment[]): BinarySection[] {
	let delta: number | null = null;
	for (const section of sections) {
		if (section.address === null || section.fileSize === 0) continue;
		const mapped = segmentForOffset(section.fileOffset, segments);
		if (!mapped) continue;
		delta = mapped.address - Number.parseInt(section.address, 16);
		break;
	}
	if (delta === null || delta === 0) return sections;
	return sections.map((section) =>
		section.address === null
			? section
			: { ...section, address: hex(Number.parseInt(section.address, 16) + delta!) },
	);
}

/** Décalage entre l'espace ELF (non rebasé) et l'espace canonique. */
export function rebaseDelta(sections: BinarySection[], segments: BinarySegment[]): number {
	for (const section of sections) {
		if (section.address === null || section.fileSize === 0) continue;
		const mapped = segmentForOffset(section.fileOffset, segments);
		if (!mapped) continue;
		return mapped.address - Number.parseInt(section.address, 16);
	}
	return 0;
}

/** Segment du modèle qui contient l'adresse et l'adossant à des octets du fichier. */
export function segmentForAddress(
	address: number,
	segments: BinarySegment[],
): { segment: BinarySegment; offset: number } | null {
	for (const segment of segments) {
		const start = Number.parseInt(segment.address, 16);
		const backed = Math.min(segment.fileSize, segment.memorySize || segment.fileSize);
		if (address >= start && address < start + backed) {
			return { segment, offset: segment.fileOffset + (address - start) };
		}
	}
	return null;
}

/** Segment qui couvre un offset de fichier (adresse virtuelle, si chargé). */
export function segmentForOffset(
	offset: number,
	segments: BinarySegment[],
): { segment: BinarySegment; address: number } | null {
	for (const segment of segments) {
		const backed = Math.min(segment.fileSize, segment.memorySize || segment.fileSize);
		if (offset >= segment.fileOffset && offset < segment.fileOffset + backed) {
			return { segment, address: Number.parseInt(segment.address, 16) + (offset - segment.fileOffset) };
		}
	}
	return null;
}

/** Section qui contient un offset de fichier. */
export function sectionForOffset(
	offset: number,
	sections: BinarySection[],
): { name: string; address: number | null } | null {
	for (const section of sections) {
		if (section.fileSize === 0) continue;
		if (offset >= section.fileOffset && offset < section.fileOffset + section.fileSize) {
			let address: number | null = null;
			if (section.address !== null) address = Number.parseInt(section.address, 16) + (offset - section.fileOffset);
			return { name: section.name, address };
		}
	}
	return null;
}
