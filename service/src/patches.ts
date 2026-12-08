/**
 * Couche de patchs commune aux 3 moteurs (docs/CONTRACT-patch.md).
 * Fonctions pures : aucune E/S ici, sauf le stockage `patches.json` en fin de
 * fichier (lecture/écriture atomique du fichier de patchs d'un projet).
 */
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";

export type PatchKind = "bytes" | "asm" | "nop" | "invert" | "merged" | "manual";
export interface Patch {
	id: string;
	address: string;
	offset: number;
	original: string;
	patched: string;
	kind: PatchKind;
	source: string;
	at: string;
}
export interface PatchFile {
	format: 1;
	patches: Patch[];
}
export const MAX_PATCH_BYTES = 4096;

const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const fromHex = (hex: string): Uint8Array => Uint8Array.from(Buffer.from(hex, "hex"));

/**
 * Empreinte du contenu patché (offset + octets écrits, triés) : deux listes qui
 * donnent le même binaire ont la même empreinte. Sert à dire à l'interface
 * qu'une session d'émulation exécute un binaire périmé.
 */
export function patchSignature(patches: readonly Patch[]): string {
	const lines = [...patches]
		.sort((left, right) => left.offset - right.offset)
		.map((patch) => `${patch.offset}:${patch.patched.toLowerCase()}`);
	return createHash("sha1").update(lines.join("\n")).digest("hex");
}

export function parseHexBytes(text: string): Uint8Array | null {
	const compact = text.replace(/\s+/g, "");
	if (compact.length === 0 || compact.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(compact)) return null;
	if (compact.length / 2 > MAX_PATCH_BYTES) return null;
	return fromHex(compact.toLowerCase());
}

/** Applique les patchs sur `chunk`, qui commence à l'offset de fichier `start`. */
export function applyOverlay(chunk: Uint8Array, start: number, patches: readonly Patch[]): Uint8Array {
	const out = Uint8Array.from(chunk);
	const end = start + out.length;
	for (const patch of patches) {
		const bytes = fromHex(patch.patched);
		for (let index = 0; index < bytes.length; index++) {
			const at = patch.offset + index;
			if (at >= start && at < end) out[at - start] = bytes[index]!;
		}
	}
	return out;
}

/**
 * Ajoute un patch : il absorbe les patchs qui chevauchent, et `original` est
 * relu dans `file` (jamais dans un patch antérieur). Renvoie la nouvelle liste
 * et le patch obtenu — `patch: null` si le résultat est identique au fichier
 * (no-op, rien n'est stocké).
 */
export function mergePatch(
	file: Uint8Array,
	existing: readonly Patch[],
	next: { offset: number; bytes: Uint8Array; address: number; kind: PatchKind; source: string },
): { patches: Patch[]; patch: Patch | null } {
	const nextEnd = next.offset + next.bytes.length;
	const overlapping = existing.filter(
		(patch) => patch.offset < nextEnd && patch.offset + patch.patched.length / 2 > next.offset,
	);
	const kept = existing.filter((patch) => !overlapping.includes(patch));
	const start = Math.min(next.offset, ...overlapping.map((patch) => patch.offset));
	const end = Math.max(nextEnd, ...overlapping.map((patch) => patch.offset + patch.patched.length / 2));
	const original = file.slice(start, end);
	const patched = applyOverlay(original, start, overlapping);
	patched.set(next.bytes, next.offset - start);
	const sorted = (list: Patch[]) => list.sort((left, right) => left.offset - right.offset);
	if (toHex(patched) === toHex(original)) return { patches: sorted(kept), patch: null };
	const patch: Patch = {
		id: `p_${randomBytes(6).toString("hex")}`,
		address: `0x${(next.address - (next.offset - start)).toString(16)}`,
		offset: start,
		original: toHex(original),
		patched: toHex(patched),
		kind: overlapping.length > 0 ? "merged" : next.kind,
		source: next.source,
		at: new Date().toISOString(),
	};
	return { patches: sorted([...kept, patch]), patch };
}

/**
 * Jcc x86 : `70–7F` (court) et `0F 80–8F` (proche). Inverser = basculer le bit 0
 * du dernier octet d'opcode — vérifié en P0.4 sur les deux formes.
 */
export function invertJcc(bytes: Uint8Array): Uint8Array | null {
	const out = Uint8Array.from(bytes);
	if (out[0]! >= 0x70 && out[0]! <= 0x7f) {
		out[0] = out[0]! ^ 1;
		return out;
	}
	if (out[0] === 0x0f && out[1]! >= 0x80 && out[1]! <= 0x8f) {
		out[1] = out[1]! ^ 1;
		return out;
	}
	return null;
}

/**
 * Format `.dif` d'IDA : en-tête, nom du binaire, puis **un octet par ligne**
 * qui diffère (`offset: ancien nouveau`, offsets de fichier, majuscules).
 */
export function toDif(name: string, patches: readonly Patch[]): string {
	const lines = ["This difference file has been created by Ultraviolet", name];
	for (const patch of [...patches].sort((left, right) => left.offset - right.offset)) {
		const original = fromHex(patch.original);
		const patched = fromHex(patch.patched);
		for (let index = 0; index < Math.max(original.length, patched.length); index++) {
			const before = original[index] ?? 0;
			const after = patched[index] ?? 0;
			if (before === after) continue;
			lines.push(
				`${(patch.offset + index).toString(16).toUpperCase().padStart(8, "0")}: ${before
					.toString(16)
					.toUpperCase()
					.padStart(2, "0")} ${after.toString(16).toUpperCase().padStart(2, "0")}`,
			);
		}
	}
	return `${lines.join("\n")}\n`;
}

// ------------------------------------------------------------------ stockage

/** Lit `patches.json` ; fichier absent ou illisible → liste vide (jamais d'erreur). */
export function readPatchFile(path: string): PatchFile {
	if (!existsSync(path)) return { format: 1, patches: [] };
	try {
		const parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<PatchFile>;
		const patches = Array.isArray(parsed?.patches) ? (parsed.patches as Patch[]) : [];
		return { format: 1, patches };
	} catch {
		return { format: 1, patches: [] };
	}
}

/** Écrit `patches.json` de façon **atomique** (`.tmp` puis `rename`). */
export function writePatchFile(path: string, file: PatchFile): void {
	const temporary = `${path}.tmp`;
	writeFileSync(temporary, `${JSON.stringify(file, null, 2)}\n`);
	renameSync(temporary, path);
}
