/**
 * Listing **linéaire**, assembleur et octets d'un projet **Ghidra**, par la session persistante
 * (docs/CONTRACT-disasm.md § « moteur ghidra »). Aucun processus rizin : ni `rizin -q0`, ni `rz-asm`.
 *
 * Même interface que `RizinLinear` (`LinearDisassembler`), donc mêmes appelants dans le service.
 * La session parle en adresses **Ghidra** (`imageBase`) ; ce module convertit dans les deux sens
 * (`service = ghidra − imageBase + base`), comme `ghidra-model.ts` et `ghidra-edits.ts`.
 */
import { readWholeFile } from "../binary";
import { buildGhidraAddressMap, type AddressMap } from "./address-map";
import {
	asmDialect,
	lowerAsmInstruction,
	parseHex,
	rebaseOperandAddresses,
	upperAsmInstruction,
	type GhidraModel,
} from "./ghidra-model";
import type { LinearDisassembler, LinearRawLine } from "./linear-disasm";

/** Ce que `GhidraLinear` attend du moteur Ghidra (`GhidraEngine`, ou un faux dans les tests). */
export interface GhidraLinearHost {
	/** Requête brute à la session du projet ; `null` = pas de session utilisable. */
	sessionOp(
		projectId: string,
		binaryPath: string,
		op: string,
		payload: Record<string, unknown>,
	): Promise<Record<string, unknown> | null>;
	/** Modèle exporté du projet (porte `imageBase` et les segments). */
	model(projectId: string, binaryPath: string): Promise<GhidraModel | null>;
}

interface SessionLine {
	address?: string;
	section?: string;
	length?: number;
	bytes?: string;
	unit?: string;
	mnemonic?: string;
	operands?: string;
}

/** Octets par ligne de `px` (rizin) : le format que l'interface affiche déjà. */
const HEXDUMP_ROW = 16;

/**
 * Hexdump au format `px` de rizin 0.9 : en-tête, puis `0x%08x`, 8 groupes de 2 octets, colonne ASCII.
 * Écrit ici, pas demandé à rizin : le service n'a plus de processus pour un projet Ghidra.
 */
export function formatHexdump(address: number, bytes: Uint8Array): string {
	const header = "- offset -   0 1  2 3  4 5  6 7  8 9  A B  C D  E F  0123456789ABCDEF";
	const rows: string[] = [header];
	for (let offset = 0; offset < bytes.length; offset += HEXDUMP_ROW) {
		const chunk = bytes.subarray(offset, offset + HEXDUMP_ROW);
		const groups: string[] = [];
		for (let index = 0; index < chunk.length; index += 2) {
			let group = chunk[index]!.toString(16).padStart(2, "0");
			if (index + 1 < chunk.length) group += chunk[index + 1]!.toString(16).padStart(2, "0");
			groups.push(group);
		}
		const hex = groups.join(" ").padEnd(HEXDUMP_ROW * 2 + 7, " ");
		let ascii = "";
		for (const byte of chunk) ascii += byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ".";
		rows.push(`0x${(address + offset).toString(16).padStart(8, "0")}  ${hex}  ${ascii}`);
	}
	return rows.join("\n");
}

export class GhidraLinear implements LinearDisassembler {
	readonly #host: GhidraLinearHost;
	readonly #log: (message: string) => void;
	/** Carte d'adresses par projet : `buildAddressMap` relit le binaire entier, une fois suffit. */
	readonly #maps = new Map<string, { path: string; map: AddressMap }>();

	constructor(options: { host: GhidraLinearHost; log?: (message: string) => void }) {
		this.#host = options.host;
		this.#log = options.log ?? ((message) => console.error(`[linear] ${message}`));
	}

	/** Modèle + carte d'adresses : tout ce qu'il faut pour convertir. */
	async #frame(projectId: string, binaryPath: string): Promise<{ model: GhidraModel; map: AddressMap; imageBase: number }> {
		const model = await this.#host.model(projectId, binaryPath);
		if (!model) throw new Error("The ghidra model is not available for this project.");
		const imageBase = parseHex(model.imageBase);
		if (imageBase === null) throw new Error("The ghidra model has no imageBase.");
		let cached = this.#maps.get(projectId);
		if (!cached || cached.path !== binaryPath) {
			cached = { path: binaryPath, map: buildGhidraAddressMap(readWholeFile(binaryPath), model) };
			this.#maps.set(projectId, cached);
		}
		return { model, map: cached.map, imageBase };
	}

	async #op(projectId: string, binaryPath: string, op: string, payload: Record<string, unknown>): Promise<Record<string, unknown>> {
		const body = await this.#host.sessionOp(projectId, binaryPath, op, payload);
		if (body === null) {
			throw new Error("The ghidra session is not available (disabled or not running); there is no rizin fallback for a ghidra project.");
		}
		return body;
	}

	/** Adresse du service → adresse que la session lit (`0x…`). */
	static #toGhidra(address: number, imageBase: number, map: AddressMap): string {
		return `0x${(address + imageBase - map.base).toString(16)}`;
	}

	async mapped(projectId: string, binaryPath: string, address: number): Promise<boolean> {
		const { imageBase, map } = await this.#frame(projectId, binaryPath);
		const body = await this.#op(projectId, binaryPath, "mapped", { address: GhidraLinear.#toGhidra(address, imageBase, map) });
		return body.mapped === true;
	}

	/** Unités du listing, converties : la ligne du service et sa taille en octets. */
	async #fetch(
		projectId: string,
		binaryPath: string,
		address: number,
		before: number,
		after: number,
	): Promise<Array<{ line: LinearRawLine; start: number; length: number }>> {
		const { model, map, imageBase } = await this.#frame(projectId, binaryPath);
		const body = await this.#op(projectId, binaryPath, "listing", {
			address: GhidraLinear.#toGhidra(address, imageBase, map),
			before,
			after,
		});
		const out: Array<{ line: LinearRawLine; start: number; length: number }> = [];
		for (const entry of Array.isArray(body.lines) ? (body.lines as SessionLine[]) : []) {
			const ghidra = parseHex(entry.address);
			if (ghidra === null) continue;
			const start = ghidra - imageBase + map.base;
			const unit = entry.unit === "code" ? "code" : entry.unit === "data" ? "data" : "undefined";
			const operands = rebaseOperandAddresses(model, map, entry.operands ?? "");
			// Minuscules comme la vue ASM (PR #88) : seulement pour du **code** ; une donnée garde sa casse.
			const text =
				unit === "code"
					? lowerAsmInstruction(entry.mnemonic ?? "", operands, asmDialect(model).registers)
					: { mnemonic: entry.mnemonic ?? "", operands };
			out.push({
				start,
				length: typeof entry.length === "number" ? entry.length : 0,
				line: {
					address: `0x${start.toString(16)}`,
					section: entry.section ?? "",
					bytes: entry.bytes ?? "",
					disasm: `${text.mnemonic} ${text.operands}`.trim(),
					code: unit === "code",
					kind: unit,
				},
			});
		}
		return out;
	}

	async lines(projectId: string, binaryPath: string, address: number, before: number, after: number): Promise<LinearRawLine[]> {
		return (await this.#fetch(projectId, binaryPath, address, before, after)).map((entry) => entry.line);
	}

	async assemble(
		projectId: string,
		binaryPath: string,
		address: number,
		asm: string,
	): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; message: string }> {
		const { model, imageBase, map } = await this.#frame(projectId, binaryPath);
		const dialect = asmDialect(model);
		const instructions = asm
			.split(";")
			.map((part) => part.trim())
			.filter((part) => part !== "");
		if (instructions.length === 0) return { ok: false, message: "Empty assembler input." };
		const out: number[] = [];
		for (const instruction of instructions) {
			// Ghidra n'assemble que sa propre écriture, celle du langage (x86 `XOR EAX,EAX`, ARM `mov r0,r1`) :
			// on essaie celle-là d'abord, puis le texte tel quel.
			const candidates = [...new Set([upperAsmInstruction(instruction, dialect), instruction])];
			let hex = "";
			let failure = "";
			for (const text of candidates) {
				const body = await this.#op(projectId, binaryPath, "assemble", {
					address: GhidraLinear.#toGhidra(address + out.length, imageBase, map),
					text,
				});
				const produced = typeof body.bytes === "string" ? body.bytes : "";
				if (body.assembled === true && /^[0-9a-fA-F]+$/.test(produced) && produced.length % 2 === 0) {
					hex = produced;
					break;
				}
				failure ||= typeof body.message === "string" ? body.message : "";
			}
			if (hex === "") {
				return { ok: false, message: `Cannot assemble '${instruction}'${failure === "" ? "" : `: ${failure}`}` };
			}
			for (const byte of Buffer.from(hex, "hex")) out.push(byte);
		}
		return { ok: true, bytes: Uint8Array.from(out) };
	}

	async #readBytes(projectId: string, binaryPath: string, address: number, length: number): Promise<Uint8Array> {
		const { imageBase, map } = await this.#frame(projectId, binaryPath);
		const body = await this.#op(projectId, binaryPath, "read-bytes", {
			address: GhidraLinear.#toGhidra(address, imageBase, map),
			length,
		});
		return Buffer.from(typeof body.bytes === "string" ? body.bytes : "", "hex");
	}

	async hexdump(projectId: string, binaryPath: string, address: number, length: number): Promise<string> {
		return formatHexdump(address, await this.#readBytes(projectId, binaryPath, address, length));
	}

	async instructionsAt(
		projectId: string,
		binaryPath: string,
		address: number,
		minBytes: number,
	): Promise<Array<{ address: number; size: number; text: string }>> {
		// 12 unités comme `pdj 12` ; la première peut commencer **avant** `address` (patch au milieu
		// d'une instruction) : on ne compte que les octets à partir de `address`.
		const out: Array<{ address: number; size: number; text: string }> = [];
		let covered = 0;
		for (const entry of await this.#fetch(projectId, binaryPath, address, 0, 12)) {
			if (entry.line.kind !== "code" || entry.length <= 0) continue;
			const from = Math.max(entry.start, address);
			const size = entry.start + entry.length - from;
			if (size <= 0) continue;
			out.push({ address: from, size, text: entry.line.disasm });
			covered += size;
			if (covered >= minBytes) break;
		}
		return out;
	}

	async applyBytes(projectId: string, binaryPath: string, address: number, hex: string): Promise<void> {
		if (!/^[0-9a-f]+$/.test(hex) || hex.length === 0 || hex.length % 2 !== 0) throw new Error("applyBytes: hex invalide");
		if (!Number.isInteger(address)) throw new Error("applyBytes: adresse invalide");
		const { imageBase, map } = await this.#frame(projectId, binaryPath);
		// Idempotent côté session : des octets déjà présents (patch déjà écrit par l'édition `patch-bytes`)
		// ne coûtent ni transaction ni sauvegarde.
		const body = await this.#op(projectId, binaryPath, "write-bytes", {
			address: GhidraLinear.#toGhidra(address, imageBase, map),
			hex,
		});
		if (body.changed === true) this.#log(`octets écrits dans la session ghidra de ${projectId} à 0x${address.toString(16)}`);
	}

	async stop(projectId: string): Promise<void> {
		this.#maps.delete(projectId);
	}

	async stopAll(): Promise<void> {
		this.#maps.clear();
	}
}
