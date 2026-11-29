/**
 * Lecture de `model.json` produit par `service/ghidra-scripts/ExportModel.java`
 * (miroir de `rizin-model.ts`). Le fichier est écrit **en une fois** par le
 * script (renommage atomique), donc sa présence implique un contenu complet.
 *
 * Adresses : Ghidra charge le binaire à sa propre base (`imageBase` du modèle).
 * On les ramène dans **notre** espace avec la même `AddressMap` que les autres
 * moteurs : `service = ghidra - imageBase + map.base`. Sur `/bin/ls` (PIE),
 * `imageBase = 0x100000` et `map.base = 0x400000`, donc `+0x300000` : `main`
 * sort bien en `0x404d10` comme le reste du service.
 */
import type { AddressMap } from "./address-map";
import type { EngineFunction } from "./engine";

export interface GhidraToken {
	text: string;
	line: number;
	col: number;
	address?: string;
}

export interface GhidraFunction {
	entry: string;
	name: string;
	size: number;
	signature: string;
	c: string;
	tokens: GhidraToken[];
	params: { name: string; type: string }[];
	locals: { name: string; type: string; size: number }[];
}

export interface GhidraModel {
	program: string;
	imageBase: string;
	functions: GhidraFunction[];
	imports: { name: string }[];
	exports: { name: string; address: string }[];
	segments: { name: string; start: string; end: string; size: number; r: boolean; w: boolean; x: boolean }[];
	strings: { address: string; value: string }[];
	xrefs: { from: string; to: string; type: string }[];
	disasm: { entry: string; lines: { address: string; text: string }[] }[];
	stats?: { functionsWithTokenAddresses?: number };
}

/** Nombre hexadécimal (`0x…` ou `…`) → entier, `null` si illisible. */
export function parseHex(value: string | undefined): number | null {
	if (!value) return null;
	const cleaned = value.trim().replace(/^0x/i, "");
	if (!/^[0-9a-f]+$/i.test(cleaned)) return null;
	const parsed = Number.parseInt(cleaned, 16);
	return Number.isFinite(parsed) ? parsed : null;
}

/** JSON brut → modèle, ou `null` si le fichier n'a pas la forme attendue. */
export function parseGhidraModel(text: string): GhidraModel | null {
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return null;
	}
	if (!parsed || typeof parsed !== "object") return null;
	const model = parsed as Partial<GhidraModel>;
	if (!Array.isArray(model.functions) || typeof model.imageBase !== "string") return null;
	return {
		program: typeof model.program === "string" ? model.program : "",
		imageBase: model.imageBase,
		functions: model.functions.map((f) => ({
			entry: String(f.entry),
			name: String(f.name),
			size: Number(f.size) || 0,
			signature: String(f.signature ?? ""),
			c: String(f.c ?? ""),
			tokens: Array.isArray(f.tokens) ? f.tokens : [],
			params: Array.isArray(f.params) ? f.params : [],
			locals: Array.isArray(f.locals) ? f.locals : [],
		})),
		imports: Array.isArray(model.imports) ? model.imports : [],
		exports: Array.isArray(model.exports) ? model.exports : [],
		segments: Array.isArray(model.segments) ? model.segments : [],
		strings: Array.isArray(model.strings) ? model.strings : [],
		xrefs: Array.isArray(model.xrefs) ? model.xrefs : [],
		disasm: Array.isArray(model.disasm) ? model.disasm : [],
		stats: model.stats,
	};
}

/**
 * Adresse Ghidra → adresse du service. `imageBase` vient du modèle (mesuré,
 * jamais supposé) et `base` de l'`AddressMap` (la même que Rizin).
 */
export function toServiceAddress(model: GhidraModel, map: AddressMap, address: number): number {
	const imageBase = parseHex(model.imageBase) ?? 0;
	return address - imageBase + map.base;
}

/** Fonctions du modèle, adresses **déjà dans notre espace**, triées. */
export function ghidraFunctions(model: GhidraModel, map: AddressMap): EngineFunction[] {
	const functions: EngineFunction[] = [];
	for (const fn of model.functions) {
		const raw = parseHex(fn.entry);
		if (raw === null) continue;
		const address = toServiceAddress(model, map, raw);
		functions.push({
			id: `/function/0x${address.toString(16)}:Code_x86_64`,
			address: `0x${address.toString(16)}`,
			name: fn.name,
			size: fn.size,
		});
	}
	functions.sort((a, b) => Number.parseInt(a.address, 16) - Number.parseInt(b.address, 16));
	return functions;
}
