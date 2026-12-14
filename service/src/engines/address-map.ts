/**
 * Adaptateur d'adresses entre un moteur et **notre** espace (celui de l'ancien moteur).
 *
 * Rizin travaille avec les adresses du fichier (`0x4d10` pour une PIE) ; l'ancien moteur
 * charge les PIE à `0x400000` (`0x404d10`). Toute conversion du projet Rizin
 * passe par ici : c'est le risque n°1 de l'étude (docs/RIZIN-STUDY.md §5).
 *
 * Règles, mesurées sur le binaire et non supposées :
 *  - **PIE** (`e_type = ET_DYN`) : on la charge à `0x400000`, donc
 *    `delta = 0x400000 - (plus basse vaddr des PT_LOAD)` ;
 *  - **non-PIE** (`ET_EXEC`) : les vaddr sont déjà absolues, `delta = 0` ;
 *  - **PE** : les adresses de section incluent déjà l'ImageBase, `delta = 0`.
 */

const CANONICAL_PIE_BASE = 0x400000;

export interface AddressMap {
	/** `canonique = rizin + delta`. */
	readonly delta: number;
	/**
	 * Base de chargement à donner à Rizin (`-B`) pour que **toutes** ses sorties
	 * soient déjà dans notre espace : `toCanonical(plus basse vaddr PT_LOAD)`.
	 * Mesurée, jamais supposée (0x400000 sur `ls`, 0x10000 sur un EXEC chargé là).
	 */
	readonly base: number;
	/** Format détecté (`elf`, `pe`, `unknown`) : utile aux tests et aux logs. */
	readonly format: BinaryFormat;
	/** Adresse moteur (fichier) → adresse canonique. */
	toCanonical(address: number): number;
	/** Adresse canonique → adresse moteur. */
	toEngine(address: number): number;
	/** Adresse canonique → offset fichier, via les segments chargés (`null` si non adossée). */
	toFileOffset(address: number): number | null;
	/** Offset fichier → adresse canonique (`null` hors segment). */
	toCanonicalFromOffset(offset: number): number | null;
}

interface LoadSegment {
	virtualAddress: number;
	fileOffset: number;
	fileSize: number;
	memorySize: number;
}

/** Segments chargés d'un ELF (PT_LOAD), ou d'un PE (sections), en adresses fichier. */
export function parseLoadSegments(bytes: Uint8Array): LoadSegment[] {
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	if (bytes.length < 64) return [];
	if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
		const is64 = view.getUint8(4) === 2;
		const tableOffset = is64 ? Number(view.getBigUint64(0x20, true)) : view.getUint32(0x1c, true);
		const entrySize = is64 ? view.getUint16(0x36, true) : view.getUint16(0x2a, true);
		const count = is64 ? view.getUint16(0x38, true) : view.getUint16(0x2c, true);
		if (entrySize === 0) return [];
		const segments: LoadSegment[] = [];
		for (let index = 0; index < count; index += 1) {
			const base = tableOffset + index * entrySize;
			if (base + entrySize > bytes.length) break;
			const type = view.getUint32(base, true);
			if (type !== 1) continue; // PT_LOAD
			segments.push(
				is64
					? {
							fileOffset: Number(view.getBigUint64(base + 0x08, true)),
							virtualAddress: Number(view.getBigUint64(base + 0x10, true)),
							fileSize: Number(view.getBigUint64(base + 0x20, true)),
							memorySize: Number(view.getBigUint64(base + 0x28, true)),
						}
					: {
							fileOffset: view.getUint32(base + 0x04, true),
							virtualAddress: view.getUint32(base + 0x08, true),
							fileSize: view.getUint32(base + 0x10, true),
							memorySize: view.getUint32(base + 0x14, true),
						},
			);
		}
		return segments.sort((left, right) => left.virtualAddress - right.virtualAddress);
	}
	// PE : sections, adresses absolues (ImageBase comprise).
	// « MZ » se lit en **petit-boutiste** : `0x4d` puis `0x5a` (sans `true`,
	// `getUint16` rend 0x4d5a et la branche PE ne s'exécutait jamais).
	if (view.getUint16(0, true) === 0x5a4d) {
		const peOffset = view.getUint32(0x3c, true);
		if (peOffset + 24 > bytes.length || view.getUint32(peOffset, true) !== 0x00004550) return [];
		const count = view.getUint16(peOffset + 6, true);
		const optionalSize = view.getUint16(peOffset + 20, true);
		const optionalOffset = peOffset + 24;
		const magic = view.getUint16(optionalOffset, true);
		const imageBase = magic === 0x20b ? Number(view.getBigUint64(optionalOffset + 24, true)) : view.getUint32(optionalOffset + 28, true);
		const tableOffset = optionalOffset + optionalSize;
		const segments: LoadSegment[] = [];
		for (let index = 0; index < count; index += 1) {
			const base = tableOffset + index * 40;
			if (base + 40 > bytes.length) break;
			segments.push({
				virtualAddress: imageBase + view.getUint32(base + 12, true),
				fileOffset: view.getUint32(base + 20, true),
				fileSize: view.getUint32(base + 16, true),
				memorySize: view.getUint32(base + 8, true),
			});
		}
		return segments.sort((left, right) => left.virtualAddress - right.virtualAddress);
	}
	return [];
}

/** Format reconnu par `loadBase`. */
export type BinaryFormat = "elf" | "pe" | "unknown";

export interface LoadBase {
	format: BinaryFormat;
	/** Ce que l'on passe à `rizin -B`. */
	base: number;
	/** `canonique = rizin + delta`. */
	delta: number;
	/** PE uniquement : `ImageBase` de l'en-tête optionnel. */
	imageBase: number | null;
	/** ELF uniquement : `e_type` (`2` = EXEC, `3` = DYN). */
	elfType: number | null;
}

/** `ImageBase` d'un PE (`null` si ce n'en est pas un). */
export function peImageBase(bytes: Uint8Array): number | null {
	if (bytes.length < 64) return null;
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	if (view.getUint16(0, true) !== 0x5a4d) return null;
	const peOffset = view.getUint32(0x3c, true);
	if (peOffset === 0 || peOffset + 24 > bytes.length) return null;
	if (view.getUint32(peOffset, true) !== 0x00004550) return null;
	const optionalOffset = peOffset + 24;
	if (optionalOffset + 32 > bytes.length) return null;
	const magic = view.getUint16(optionalOffset, true);
	if (magic === 0x20b) return Number(view.getBigUint64(optionalOffset + 24, true)); // PE32+
	if (magic === 0x10b) return view.getUint32(optionalOffset + 28, true); // PE32
	return null;
}

/**
 * Base de chargement **par format**, en un seul endroit (avenant du bloc
 * `rizin-6`). C'est la seule fonction qui décide ce que reçoit `-B` :
 *
 *  - **ELF PIE** (`ET_DYN`) : on le charge à `0x400000`, donc
 *    `base = 0x400000` (adresses ramenées dans notre espace) ;
 *  - **ELF non-PIE** (`ET_EXEC`) : les `vaddr` sont déjà absolues,
 *    `base = plus basse vaddr PT_LOAD`, `delta = 0` — et cela **sans** les
 *    en-têtes de sections, qui peuvent manquer (`sample-stripped`) ;
 *  - **PE32/PE32+** : `base = ImageBase` de l'en-tête optionnel, `delta = 0`.
 *    Une section PE est déjà à `ImageBase + RVA` : prendre la plus basse
 *    section, ou pire 0, sortait les fonctions à `0x1630` au lieu de
 *    un RVA proche de l'en-tête (mesuré sur un PE d'exemple).
 */
export function loadBase(bytes: Uint8Array): LoadBase {
	const imageBase = peImageBase(bytes);
	if (imageBase !== null) {
		return { format: "pe", base: imageBase, delta: 0, imageBase, elfType: null };
	}
	const isElf = bytes.length >= 20 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46;
	if (!isElf) return { format: "unknown", base: 0, delta: 0, imageBase: null, elfType: null };
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const elfType = view.getUint16(16, true);
	const segments = parseLoadSegments(bytes);
	const lowest = segments.length > 0 ? Math.min(...segments.map((segment) => segment.virtualAddress)) : 0;
	if (elfType === 3) {
		return { format: "elf", base: CANONICAL_PIE_BASE, delta: CANONICAL_PIE_BASE - lowest, imageBase: null, elfType };
	}
	return { format: "elf", base: lowest, delta: 0, imageBase: null, elfType };
}

/** Vrai si l'ELF est une PIE (`e_type = ET_DYN`). */
export function isPieElf(bytes: Uint8Array): boolean {
	if (bytes.length < 18) return false;
	if (!(bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46)) return false;
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const type = view.getUint16(16, true);
	return type === 3; // ET_DYN
}

/** Construit l'adaptateur pour un binaire. */
export function buildAddressMap(bytes: Uint8Array): AddressMap {
	const segments = parseLoadSegments(bytes);
	// Une seule source pour la base : `loadBase` (ELF PIE, ELF non-PIE, PE).
	const { base, delta, format } = loadBase(bytes);

	const toCanonical = (address: number): number => address + delta;
	const toEngine = (address: number): number => address - delta;
	const toFileOffset = (address: number): number | null => {
		const engineAddress = toEngine(address);
		for (const segment of segments) {
			const span = Math.max(segment.fileSize, segment.memorySize);
			if (engineAddress >= segment.virtualAddress && engineAddress < segment.virtualAddress + span) {
				const offset = segment.fileOffset + (engineAddress - segment.virtualAddress);
				return segment.fileSize > 0 && engineAddress - segment.virtualAddress >= segment.fileSize ? null : offset;
			}
		}
		return null;
	};
	const toCanonicalFromOffset = (offset: number): number | null => {
		for (const segment of segments) {
			if (segment.fileSize === 0) continue;
			if (offset >= segment.fileOffset && offset < segment.fileOffset + segment.fileSize) {
				return toCanonical(segment.virtualAddress + (offset - segment.fileOffset));
			}
		}
		return null;
	};
	return { delta, base, format, toCanonical, toEngine, toFileOffset, toCanonicalFromOffset };
}

/** Ce que la carte d'un projet Ghidra lit du modèle : sa base et le format que Ghidra a retenu. */
export interface GhidraFraming {
	/** `ELF`, `Portable Executable (PE)`, `Raw Binary`… (`program.getExecutableFormat()`). */
	format?: string;
	/** Début du premier bloc mémoire, hex (`08000000`), mesuré par l'export. */
	imageBase: string;
}

/** Le modèle vient-il d'un import **brut** (`BinaryLoader`) : aucun en-tête, le fichier *est* la mémoire ? */
export function isRawFormat(format: string | undefined): boolean {
	return typeof format === "string" && /^raw\b/i.test(format.trim());
}

/**
 * Carte d'un import **brut** : adresse du service = adresse Ghidra (`base = imageBase`, `delta = 0`),
 * l'offset fichier est `adresse − base`. Aucune lecture d'en-tête ELF/PE : un fichier brut n'en a pas
 * (et un ELF importé en brut ne doit pas être relu comme tel).
 */
export function buildRawAddressMap(size: number, base: number): AddressMap {
	return {
		delta: 0,
		base,
		format: "unknown",
		toCanonical: (address) => address,
		toEngine: (address) => address,
		toFileOffset: (address) => (address >= base && address - base < size ? address - base : null),
		toCanonicalFromOffset: (offset) => (offset >= 0 && offset < size ? base + offset : null),
	};
}

/**
 * Carte d'adresses d'un **projet Ghidra** : identité pour un import brut, `buildAddressMap` (ELF PT_LOAD,
 * PE) sinon. Toute lecture d'adresses du chemin Ghidra passe par ici, jamais par `buildAddressMap` seul.
 */
export function buildGhidraAddressMap(bytes: Uint8Array, framing: GhidraFraming | null | undefined): AddressMap {
	if (framing && isRawFormat(framing.format)) {
		const base = Number.parseInt(framing.imageBase.replace(/^0x/i, ""), 16);
		if (Number.isFinite(base)) return buildRawAddressMap(bytes.length, base);
	}
	return buildAddressMap(bytes);
}
