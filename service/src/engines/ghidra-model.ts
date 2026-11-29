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
	format?: string;
	language?: string;
	imports: { name: string; library?: string }[];
	exports: { name: string; address: string }[];
	segments: GhidraSegment[];
	strings: GhidraString[];
	names: GhidraName[];
	literals: GhidraLiteral[];
	calls: GhidraCall[];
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
		format: typeof model.format === "string" ? model.format : undefined,
		language: typeof model.language === "string" ? model.language : undefined,
		imports: Array.isArray(model.imports) ? model.imports : [],
		exports: Array.isArray(model.exports) ? model.exports : [],
		segments: Array.isArray(model.segments) ? model.segments : [],
		strings: Array.isArray(model.strings) ? model.strings : [],
		names: Array.isArray(model.names) ? model.names : [],
		literals: Array.isArray(model.literals) ? model.literals : [],
		calls: Array.isArray(model.calls) ? model.calls : [],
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

// ---------------------------------------------------------------------------
// Bloc B — lecteurs des routes simples (`index/imports|exports|segments|names|
// strings`). Toutes les adresses passent par `toServiceAddress` : le service ne
// manipule qu'un seul espace, comme pour rev.ng et Rizin.
// ---------------------------------------------------------------------------

/** Segment `MemoryMap` de Ghidra (permissions réelles, bloc initialisé ou non). */
export interface GhidraSegment {
	name: string;
	start: string;
	end: string;
	size: number;
	r: boolean;
	w: boolean;
	x: boolean;
	initialized: boolean;
	perms: string;
}

/** Nom Ghidra (symbole non externe) avec son type (`Label`, `Function`…). */
export interface GhidraName {
	address: string;
	name: string;
	type: string;
}

/** Appel : site et cible, par fonction appelante (bloc C). */
export interface GhidraCall {
	entry: string;
	callees: { site: string; to: string; name: string }[];
}

/** Instruction désassemblée (bloc A) : mnémonique, opérandes, octets réels. */
export interface GhidraInstruction {
	address: string;
	text: string;
	mnemonic: string;
	operands: string;
	bytes: string;
	length: number;
	isCall: boolean;
}

export interface GhidraString {
	address: string;
	value: string;
	length: number;
	type: string;
	block: string;
	blockOffset: number;
}

export interface GhidraLiteral {
	address: string;
	value: string;
	type: string;
	size: number;
}

/** Import : nom + bibliothèque d'origine (`<EXTERNAL>` chez Ghidra). */
export function ghidraImports(model: GhidraModel): { id: string; name: string; library?: string }[] {
	return model.imports
		.map((entry) => ({
			id: `/dynamic-function/${entry.name}`,
			name: entry.name,
			...(entry.library ? { library: entry.library } : {}),
		}))
		.sort((a, b) => a.name.localeCompare(b.name));
}

/** Exports : adresse rebasée, `target` seulement si une fonction y commence. */
export function ghidraExports(
	model: GhidraModel,
	map: AddressMap,
): { name: string; address: string; target?: string }[] {
	const starts = new Set<number>();
	for (const fn of model.functions) {
		const raw = parseHex(fn.entry);
		if (raw !== null) starts.add(toServiceAddress(model, map, raw));
	}
	const out: { name: string; address: string; target?: string }[] = [];
	for (const entry of model.exports) {
		const raw = parseHex(entry.address);
		if (raw === null) continue;
		const address = toServiceAddress(model, map, raw);
		out.push({
			name: entry.name,
			address: `0x${address.toString(16)}`,
			...(starts.has(address) ? { target: `/function/0x${address.toString(16)}:Code_x86_64` } : {}),
		});
	}
	return out.sort((a, b) => Number.parseInt(a.address, 16) - Number.parseInt(b.address, 16));
}

/**
 * Segments : `fileOffset`/`fileSize` calculés **côté service** via l'`AddressMap`
 * (l'API Ghidra n'expose pas l'offset fichier d'une adresse), `virtualSize` =
 * taille du bloc mémoire, `functions` = fonctions dont l'entrée tombe dedans.
 */
export function ghidraSegments(
	model: GhidraModel,
	map: AddressMap,
): {
	name: string;
	start: string;
	end: string;
	fileOffset?: number;
	fileSize: number;
	virtualSize: number;
	perms: string;
	functions: number;
}[] {
	const fnStarts: number[] = [];
	for (const fn of model.functions) {
		const raw = parseHex(fn.entry);
		if (raw !== null) fnStarts.push(toServiceAddress(model, map, raw));
	}
	const out = [];
	for (const segment of model.segments) {
		const startRaw = parseHex(segment.start);
		const endRaw = parseHex(segment.end);
		if (startRaw === null || endRaw === null) continue;
		const start = toServiceAddress(model, map, startRaw);
		const end = toServiceAddress(model, map, endRaw);
		const fileOffset = map.toFileOffset(start);
		// Blocs adossés à un fichier : la taille du bloc ; blocs mémoire purs
		// (`.bss`) : 0, faute d'octets dans le fichier.
		const fileSize = fileOffset === null ? 0 : segment.size;
		out.push({
			name: segment.name,
			start: `0x${start.toString(16)}`,
			end: `0x${end.toString(16)}`,
			...(fileOffset === null ? {} : { fileOffset }),
			fileSize,
			virtualSize: segment.size,
			perms: segment.perms,
			functions: fnStarts.filter((address) => address >= start && address <= end).length,
		});
	}
	return out.sort((a, b) => Number.parseInt(a.start, 16) - Number.parseInt(b.start, 16));
}

/**
 * Noms : fonctions (avec `target` canonique), imports, chaînes, puis les
 * symboles Ghidra restants (`Label` → `label`, autres → `global`). `renamed` est
 * `false` : le socle Ghidra ne connaît pas encore les renommages du service.
 * `relayOf` n'est pas exporté par Ghidra (pas de table PLT modélisée) : absent.
 */
export function ghidraNames(
	model: GhidraModel,
	map: AddressMap,
): { name: string; address: string; kind: string; target: string; renamed: boolean; relayOf?: string }[] {
	const out: { name: string; address: string; kind: string; target: string; renamed: boolean; relayOf?: string }[] = [];
	const seen = new Set<string>();
	const push = (entry: { name: string; address: string; kind: string; target: string }) => {
		const key = `${entry.kind}|${entry.address}|${entry.name}`;
		if (seen.has(key)) return;
		seen.add(key);
		out.push({ ...entry, renamed: false });
	};
	for (const fn of model.functions) {
		const raw = parseHex(fn.entry);
		if (raw === null) continue;
		const address = toServiceAddress(model, map, raw);
		push({
			name: fn.name,
			address: `0x${address.toString(16)}`,
			kind: "function",
			target: `/function/0x${address.toString(16)}:Code_x86_64`,
		});
	}
	for (const entry of model.imports) {
		push({ name: entry.name, address: "", kind: "import", target: `/dynamic-function/${entry.name}` });
	}
	for (const entry of model.strings) {
		const raw = parseHex(entry.address);
		if (raw === null) continue;
		const address = toServiceAddress(model, map, raw);
		push({ name: entry.value, address: `0x${address.toString(16)}`, kind: "string", target: `0x${address.toString(16)}` });
	}
	for (const entry of model.names) {
		const raw = parseHex(entry.address);
		if (raw === null) continue;
		const address = toServiceAddress(model, map, raw);
		push({
			name: entry.name,
			address: `0x${address.toString(16)}`,
			kind: entry.type === "Label" ? "label" : "global",
			target: `0x${address.toString(16)}`,
		});
	}
	return out;
}

/**
 * Chaînes : `fileOffset` via l'`AddressMap`, `section` = bloc mémoire Ghidra,
 * `encoding` déduite du type (`unicode` → `utf-16le`, sinon `ascii`).
 */
export function ghidraStrings(
	model: GhidraModel,
	map: AddressMap,
): { address: string; fileOffset: number; section?: string; encoding: "ascii" | "utf-16le"; value: string; length: number }[] {
	const out = [];
	for (const entry of model.strings) {
		const raw = parseHex(entry.address);
		if (raw === null) continue;
		const address = toServiceAddress(model, map, raw);
		out.push({
			address: `0x${address.toString(16)}`,
			fileOffset: map.toFileOffset(address) ?? 0,
			...(entry.block ? { section: entry.block } : {}),
			encoding: (entry.type.toLowerCase().includes("unicode") ? "utf-16le" : "ascii") as "ascii" | "utf-16le",
			value: entry.value,
			length: entry.length,
		});
	}
	return out.sort((a, b) => Number.parseInt(a.address, 16) - Number.parseInt(b.address, 16));
}
