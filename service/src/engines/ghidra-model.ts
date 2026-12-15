/**
 * Lecture de `model.json` produit par `service/ghidra-scripts/ExportModel.java`. Le fichier est écrit **en une fois** par le
 * script (renommage atomique), donc sa présence implique un contenu complet.
 *
 * Adresses : Ghidra charge le binaire à sa propre base (`imageBase` du modèle).
 * On les ramène dans **notre** espace avec l'`AddressMap` :
 * `service = ghidra - imageBase + map.base`. Sur `/bin/ls` (PIE),
 * `imageBase = 0x100000` et `map.base = 0x400000`, donc `+0x300000` : `main`
 * sort bien en `0x404d10` comme le reste du service.
 */
import type { AddressMap } from "./address-map";
import type { AddressRef } from "../read-index";
import type { TypeEntry } from "../model-types";
import type { Edit } from "../edits";
import { decodeRefText, looksAddressLike, refOfOperands, stringRefResolver, type InlineRef, type RefResolver } from "./inline-refs";
import { memoryOperandIndexes, tokenizeInstruction, type AsmNameContext, type AsmToken } from "./instruction-tokens";
import type { CalleeEntry, CallNode, DataRefEntry } from "../nav";
import type { SearchHit, XrefEntry } from "../read-index";
import type { EngineFunction } from "./engine";

export interface GhidraToken {
	text: string;
	line: number;
	col: number;
	address?: string;
	/** Nature Ghidra (`getSyntaxType`), voir `tokenSyntaxClass`. */
	syntax?: string;
	/** Jeton du **type de retour** de la signature (cible `/function/0x…/return`). */
	returnType?: boolean;
	/** Adresse Ghidra de la **donnée** globale référencée (cible `/global/0x…`). */
	global?: string;
}

export interface GhidraFunction {
	entry: string;
	name: string;
	size: number;
	signature: string;
	c: string;
	tokens: GhidraToken[];
	warnings?: string[];
	decompiled?: boolean;
	/**
	 * Décompilation déjà **tentée** à la demande (réussie ou non) : ne vient pas du
	 * `model.json`, posé par le moteur quand il fusionne un résultat. Évite de
	 * redemander indéfiniment une fonction que le décompilateur ne sait pas rendre.
	 */
	attempted?: boolean;
	params: { name: string; type: string; size?: number; stackOffset?: number }[];
	locals: { name: string; type: string; size: number; stackOffset?: number }[];
	/**
	 * Variables du **décompilateur** (registres, temporaires) : elles n'existent
	 * pas dans la base de la fonction, d'où une liste à part. `param` reprend les
	 * paramètres, déjà ciblés par leur index.
	 */
	highvars: { name: string; type: string; size: number; param?: boolean }[];
	/** Type de retour (`void`, `int`, `undefined8`…), cible `/function/0x…/return`. */
	returnType?: string;
	/** Commentaire « plate » de la fonction (chaîne vide si absent). */
	comment?: string;
}

/**
 * Version du format de `model.json`, en miroir de `MODEL_VERSION` dans
 * `ExportModel.java`. Un modèle d'une autre version est **refusé** par le
 * service : il déclenche une ré-export par réouverture du `.gpr`
 * (`-process -noanalysis`), jamais une ré-analyse.
 *
 * v2 : options du décompilateur alignées sur la GUI (`grabFromProgram`), d'où un
 * C différent pour certaines fonctions.
 * v3 : chaque jeton porte sa **nature Ghidra** (`syntax`), et tous les jetons
 * sont exportés — y compris ceux sans adresse (signature, déclarations).
 * v12 : les opérandes **mémoire** du `disasm` portent `operandRefs` (variable de pile ou donnée visée) et
 * les paramètres et locales leur `stackOffset` : cibles de type de l'asm (clic droit, « Change type… »).
 * v11 (G5, multi-architecture) : `addressSpace` (espace d'adresses de code, suffixe des
 * identifiants de fonction), `registers` (registres du langage), `compiler`, et `flow` par
 * instruction du `disasm` (`call`/`jump`/`cjump`/`ret`/`other`).
 * v10 : `signature` est la forme **lue dans le C** (`void f(void)`), pas la
 * forme Ghidra brute (`undefined f()`).
 * v9 : les jetons qui référencent une **donnée globale** portent `global: true`
 * (cible `/global/0x…`, rename et retype déjà livrés).
 * v8 : les jetons du **type de retour** de la signature portent
 * `returnType: true`, donc une cible d'édition `/function/0x…/return`.
 * v7 : les **globales typées** (`globals` : adresse, nom, type, taille) sont
 * exportées, cibles `/global/0x…` (rename + retype).
 * v6 : le **commentaire de fonction** est exporté (`comment`), pour qu'un
 * commentaire puisse être annulé (il faut connaître la valeur d'avant).
 * v5 : le **type de retour** de chaque fonction est exporté (`returnType`), cible
 * d'édition `/function/0x…/return`.
 * v13 : chaque import porte `address` (position externe), `thunks` (PLT, `jmp [IAT]`) et `slots` (cases
 * IAT/GOT) : sans eux, aucun appel ne se rattache à un import (`ghidraImportRefs`).
 * v4 : les **variables du décompilateur** (`highvars` : `cVar1`, `pcVar6`…) sont
 * exportées, donc éditables comme des locales.
 */
export const MODEL_FORMAT_VERSION = 13;

/** Import (v13) : `address`, `thunks` et `slots` relient les appels du binaire à son nom. */
export interface GhidraImport {
	name: string;
	library?: string;
	/** Position externe (`EXTERNAL:0000000a`). */
	address?: string;
	/** Fonctions-relais qui y mènent (`printf@plt`, `jmp [IAT]`). */
	thunks?: string[];
	/** Cases IAT/GOT : donnée qui porte la référence vers l'externe. */
	slots?: string[];
}

/** Registre du langage : nom imprimé par Ghidra (`RAX`, `r0`, `x29`) et largeur en bits. */
export interface GhidraRegister {
	name: string;
	bits: number;
}

export interface GhidraModel {
	/** Version de format écrite par le script (absente = v1). */
	modelVersion?: number;
	program: string;
	imageBase: string;
	functions: GhidraFunction[];
	/**
	 * Export **allégé** (`ExportModel` avec `skipDecompile`) : le C, les jetons et les
	 * variables du décompilateur ne sont pas dans le modèle, le moteur les demande à la
	 * session fonction par fonction (docs/CONTRACT-decompile.md). Absent = export complet.
	 */
	decompileOnDemand?: boolean;
	format?: string;
	/** Langage Ghidra du programme (`x86:LE:64:default`, `ARM:LE:32:v8`). */
	language?: string;
	/** Compilateur (`gcc`, `default`, `windows`…), identifiant de la spécification. */
	compiler?: string;
	/** Espace d'adresses de code (`ram`) : suffixe des identifiants `/function/0x…:<espace>`. */
	addressSpace?: string;
	/** Registres du langage tels que Ghidra les imprime (sans contexte ni cachés), pour la tokenisation. */
	registers?: GhidraRegister[];
	imports: GhidraImport[];
	exports: { name: string; address: string }[];
	segments: GhidraSegment[];
	strings: GhidraString[];
	names: GhidraName[];
	/** Données définies portant un symbole primaire (cibles `/global/0x…`). */
	globals: { address: string; name: string; type: string; size: number }[];
	literals: GhidraLiteral[];
	calls: GhidraCall[];
	xrefs: { from: string; to: string; type: string; isCall?: boolean; targetFunction?: string | null; source?: "auto" | "manual"; operandIndex?: number }[];
	disasm: { entry: string; lines: GhidraInstruction[] }[];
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

/** Registres bien formés seulement (`name` non vide) : le reste du modèle ne dépend pas d'un champ douteux. */
function parseRegisters(raw: unknown[]): GhidraRegister[] {
	const out: GhidraRegister[] = [];
	for (const entry of raw) {
		if (!entry || typeof entry !== "object") continue;
		const { name, bits } = entry as { name?: unknown; bits?: unknown };
		if (typeof name === "string" && name !== "") out.push({ name, bits: typeof bits === "number" ? bits : 0 });
	}
	return out;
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
	const loaded: GhidraModel = {
		modelVersion: typeof model.modelVersion === "number" ? model.modelVersion : 1,
		program: typeof model.program === "string" ? model.program : "",
		imageBase: model.imageBase,
		decompileOnDemand: model.decompileOnDemand === true,
		functions: model.functions.map((f) => ({
			entry: String(f.entry),
			name: String(f.name),
			size: Number(f.size) || 0,
			signature: String(f.signature ?? ""),
			c: String(f.c ?? ""),
			tokens: Array.isArray(f.tokens) ? f.tokens : [],
			warnings: Array.isArray(f.warnings) ? f.warnings : [],
			decompiled: f.decompiled !== false,
			params: Array.isArray(f.params) ? f.params : [],
			locals: Array.isArray(f.locals) ? f.locals : [],
			highvars: Array.isArray(f.highvars) ? f.highvars : [],
			returnType: typeof f.returnType === "string" ? f.returnType : undefined,
			comment: typeof f.comment === "string" ? f.comment : "",
		})),
		format: typeof model.format === "string" ? model.format : undefined,
		language: typeof model.language === "string" ? model.language : undefined,
		compiler: typeof model.compiler === "string" ? model.compiler : undefined,
		addressSpace: typeof model.addressSpace === "string" && model.addressSpace !== "" ? model.addressSpace : undefined,
		registers: Array.isArray(model.registers) ? parseRegisters(model.registers) : undefined,
		imports: Array.isArray(model.imports) ? model.imports : [],
		exports: Array.isArray(model.exports) ? model.exports : [],
		segments: Array.isArray(model.segments) ? model.segments : [],
		strings: Array.isArray(model.strings) ? model.strings : [],
		names: Array.isArray(model.names) ? model.names : [],
		globals: Array.isArray(model.globals) ? model.globals : [],
		literals: Array.isArray(model.literals) ? model.literals : [],
		calls: Array.isArray(model.calls) ? model.calls : [],
		xrefs: Array.isArray(model.xrefs) ? model.xrefs : [],
		disasm: Array.isArray(model.disasm) ? model.disasm : [],
		stats: model.stats,
	};
	reconcileFunctionNameCopies(loaded);
	return loaded;
}

/**
 * Adresse Ghidra → adresse du service. `imageBase` vient du modèle (mesuré,
 * jamais supposé) et `base` de l'`AddressMap` (celle du service).
 */
export function toServiceAddress(model: GhidraModel, map: AddressMap, address: number): number {
	const imageBase = parseHex(model.imageBase) ?? 0;
	return address - imageBase + map.base;
}

/** Fin de l'espace mémoire du programme tel que Ghidra le voit. */
function imageEnd(model: GhidraModel, imageBase: number): number {
	let end = imageBase;
	for (const segment of model.segments) {
		const stop = parseHex(segment.end);
		if (stop !== null && stop > end) end = stop;
	}
	// Repli quand le modèle n'a pas de segments : étendue des fonctions connues.
	if (end === imageBase) {
		for (const fn of model.functions) {
			const entry = parseHex(fn.entry);
			if (entry !== null && typeof fn.size === "number") end = Math.max(end, entry + fn.size);
		}
	}
	return end;
}

/**
 * Réécrit en adresses **service** les adresses d'opérandes d'une instruction.
 *
 * Les adresses d'instruction sont déjà rebasées, mais le texte des opérandes
 * garde celles de Ghidra (`LEA RSI,[0x11d838]` alors que la chaîne est en
 * `0x41d838` côté service). On ne touche **qu'aux** valeurs qui tombent dans
 * l'espace image du programme : un immédiat comme `0x28` ou un masque comme
 * `0xffffffff` reste intact, faute de quoi on corromprait le désassemblage.
 */
export function rebaseOperandAddresses(model: GhidraModel, map: AddressMap, text: string): string {
	if (!text) return text;
	const base = parseHex(model.imageBase);
	if (base === null) return text;
	const end = imageEnd(model, base);
	return text.replace(/0x([0-9a-fA-F]+)/g, (whole, hex: string) => {
		const value = Number.parseInt(hex, 16);
		if (!Number.isFinite(value) || value < base || value > end) return whole;
		return `0x${toServiceAddress(model, map, value).toString(16)}`;
	});
}

/** Fonctions du modèle, adresses **déjà dans notre espace**, triées. */
export function ghidraFunctions(model: GhidraModel, map: AddressMap): EngineFunction[] {
	const functions: EngineFunction[] = [];
	for (const fn of model.functions) {
		const raw = parseHex(fn.entry);
		if (raw === null) continue;
		const address = toServiceAddress(model, map, raw);
		functions.push({
			id: serviceFunctionId(model, address),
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
// manipule qu'un seul espace, comme avant.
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
	/** Flux de l'instruction d'après `getFlowType()` (modèle v11) : remplace la déduction par mnémonique. */
	flow?: GhidraFlow;
	/**
	 * Variable de pile (`stack` : décalage dans le cadre) ou donnée (`data` : adresse) que désigne chaque
	 * opérande mémoire (`op`). Absent d'un modèle antérieur : l'asm n'offre alors aucun type.
	 */
	operandRefs?: { op: number; stack?: number; data?: string }[];
}

/** Nature du flux d'une instruction, telle que le script Java la calcule (`getFlowType`). */
export type GhidraFlow = "call" | "jump" | "cjump" | "ret" | "other";

const FLOWS: ReadonlySet<string> = new Set(["call", "jump", "cjump", "ret", "other"]);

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
			...(starts.has(address) ? { target: serviceFunctionId(model, address) } : {}),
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
			target: serviceFunctionId(model, address),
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

// ---------------------------------------------------------------------------
// Bloc C — navigation (`xrefs`, `xrefs/from`, `callgraph`, `search`).
// Mêmes formes de sortie que l'ancien moteur (`service/src/nav.ts`,
// `service/src/read-index.ts`), mêmes identifiants `/function/0x…:<espace>` (`serviceFunctionId`),
// et toutes les adresses passent par `toServiceAddress`.
// ---------------------------------------------------------------------------

/**
 * Identifiant de fonction du service pour une adresse **rebasée** : `/function/0x401136:ram`.
 *
 * C'est **le seul** endroit qui écrit ce suffixe pour un projet Ghidra : l'espace d'adresses de code
 * vient du modèle (`addressSpace`, `getDefaultSpace().getName()`), jamais d'un nom d'architecture.
 */
export function serviceFunctionId(model: Pick<GhidraModel, "addressSpace">, address: number): string {
	return `/function/0x${address.toString(16)}:${addressSpaceOf(model)}`;
}

/** Espace d'adresses de code du modèle (`ram` si le modèle n'en dit rien : c'est celui de x86, ARM et AArch64). */
export function addressSpaceOf(model: Pick<GhidraModel, "addressSpace">): string {
	return typeof model.addressSpace === "string" && model.addressSpace.length > 0 ? model.addressSpace : DEFAULT_ADDRESS_SPACE;
}

const DEFAULT_ADDRESS_SPACE = "ram";

/** Extrait une adresse d'un identifiant (`/function/0x…`, `0x…`, `…`). */
export function functionAddress(value: string): number | null {
	const cleaned = value.trim().replace(/^\/function\//, "").replace(/:.*$/, "");
	return parseHex(cleaned);
}

interface FunctionRange {
	id: string;
	name: string;
	start: number;
	end: number;
	/** Entrée telle que Ghidra l'écrit : clé de `model.calls`. */
	entry: string;
}

/** Intervalles des fonctions, adresses **rebasées**, triés. */
function functionRanges(model: GhidraModel, map: AddressMap): FunctionRange[] {
	const ranges: FunctionRange[] = [];
	for (const fn of model.functions) {
		const raw = parseHex(fn.entry);
		if (raw === null) continue;
		const start = toServiceAddress(model, map, raw);
		ranges.push({
			id: serviceFunctionId(model, start),
			name: fn.name,
			start,
			end: start + Math.max(fn.size, 1) - 1,
			entry: fn.entry,
		});
	}
	return ranges.sort((a, b) => a.start - b.start);
}

/** Fonction qui contient cette adresse rebasée, ou `null`. */
function rangeAt(ranges: FunctionRange[], address: number): FunctionRange | null {
	for (const range of ranges) {
		if (address >= range.start && address <= range.end) return range;
	}
	return null;
}

/** Fonction dont l'entrée est exactement cette adresse rebasée. */
function rangeStartingAt(ranges: FunctionRange[], address: number): FunctionRange | null {
	return ranges.find((range) => range.start === address) ?? null;
}

/** Appel sortant déclaré par Ghidra (`model.calls`), adresses rebasées. */
interface ResolvedCall {
	caller: FunctionRange;
	site: number;
	to: number;
	name: string;
	indirect: boolean;
}

function resolvedCalls(model: GhidraModel, map: AddressMap, ranges: FunctionRange[]): ResolvedCall[] {
	const out: ResolvedCall[] = [];
	for (const call of model.calls) {
		const caller = ranges.find((range) => range.entry === call.entry);
		if (!caller) continue;
		for (const callee of call.callees ?? []) {
			const site = parseHex(callee.site);
			const to = parseHex(callee.to);
			if (site === null || to === null) continue;
			out.push({
				caller,
				site: toServiceAddress(model, map, site),
				to: toServiceAddress(model, map, to),
				name: callee.name ?? "",
				indirect: (callee as { indirect?: boolean }).indirect === true,
			});
		}
	}
	return out;
}

/**
 * Appelants d'une adresse (`GET /xrefs?target=/function/<addr>`) : fonctions
 * dont un appel vise cette entrée, avec le nombre d'appels.
 */
export function ghidraCallers(model: GhidraModel, map: AddressMap, address: number): XrefEntry[] {
	const ranges = functionRanges(model, map);
	const byFunction = new Map<string, XrefEntry>();
	for (const call of resolvedCalls(model, map, ranges)) {
		if (call.to !== address) continue;
		const existing = byFunction.get(call.caller.id);
		if (existing) {
			existing.count += 1;
			continue;
		}
		byFunction.set(call.caller.id, { function: call.caller.id, name: call.caller.name, count: 1 });
	}
	return [...byFunction.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

/**
 * Fonctions qui utilisent une chaîne (`GET /xrefs?target=/string/<addr>`) :
 * références de `model.xrefs` dont la source tombe dans la fonction.
 */
export function ghidraStringUses(model: GhidraModel, map: AddressMap, address: number): XrefEntry[] {
	const ranges = functionRanges(model, map);
	const byFunction = new Map<string, XrefEntry>();
	for (const xref of model.xrefs) {
		const from = parseHex(xref.from);
		const to = parseHex(xref.to);
		if (from === null || to === null) continue;
		if (toServiceAddress(model, map, to) !== address) continue;
		const owner = rangeAt(ranges, toServiceAddress(model, map, from));
		if (!owner) continue;
		const existing = byFunction.get(owner.id);
		if (existing) {
			existing.count += 1;
			continue;
		}
		byFunction.set(owner.id, { function: owner.id, name: owner.name, count: 1 });
	}
	return [...byFunction.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

/** Nombre de xrefs par adresse de service, en une passe (compte des chaînes). */
export function ghidraRefCounts(model: GhidraModel, map: AddressMap): Map<number, number> {
	const counts = new Map<number, number>();
	for (const xref of model.xrefs) {
		const to = parseHex(xref.to);
		if (to === null || parseHex(xref.from) === null) continue;
		const target = toServiceAddress(model, map, to);
		counts.set(target, (counts.get(target) ?? 0) + 1);
	}
	return counts;
}

/**
 * Références **vers** une adresse (`GET /xrefs/address`), au format `AddressRef`
 * de référence : une entrée par site référent, avec le texte réel de l'instruction
 * pris dans `model.disasm` (vide s'il est introuvable — jamais inventé).
 *
 * `kind` suit le type de référence de Ghidra : `isCall` → `call`, un type de
 * saut (`UNCONDITIONAL_JUMP`, `CONDITIONAL_JUMP`, `COMPUTED_JUMP`, `FLOW`…) →
 * `jump`, tout le reste (données, paramètres, lectures/écritures) → `data`.
 */
/** Texte réel de chaque instruction, par adresse de service (vide s'il est introuvable : jamais inventé). */
function instructionTexts(model: GhidraModel, map: AddressMap): Map<number, string> {
	const text = new Map<number, string>();
	for (const fn of model.disasm) {
		for (const line of fn.lines) {
			const raw = parseHex(line.address);
			if (raw !== null) {
				text.set(toServiceAddress(model, map, raw), lowerAsmLine(line, rebaseOperandAddresses(model, map, line.text ?? ""), asmDialect(model).registers));
			}
		}
	}
	return text;
}

/** `isCall` est écrit par le script ; le nom du type sert de repli (`UNCONDITIONAL_CALL` sans `isCall` reste un appel). */
function addressRefKind(xref: { isCall?: boolean; type?: string }): "call" | "jump" | "data" {
	if (xref.isCall === true || /CALL/i.test(xref.type ?? "")) return "call";
	return /JUMP|FLOW/i.test(xref.type ?? "") ? "jump" : "data";
}

/** `AddressRef` + origine de la référence (G9) : `source`, `operandIndex` ; `comment` (repeatable) est ajouté par le service. */
export type GhidraAddressRef = AddressRef & { source: "auto" | "manual"; operandIndex?: number; comment?: string };

export function ghidraAddressRefs(model: GhidraModel, map: AddressMap, address: number): GhidraAddressRef[] {
	const ranges = functionRanges(model, map);
	const text = instructionTexts(model, map);
	const refs: GhidraAddressRef[] = [];
	for (const xref of model.xrefs) {
		const from = parseHex(xref.from);
		const to = parseHex(xref.to);
		if (from === null || to === null) continue;
		if (toServiceAddress(model, map, to) !== address) continue;
		const site = toServiceAddress(model, map, from);
		const owner = rangeAt(ranges, site);
		refs.push({
			// `isCall` est écrit par le script ; le nom du type sert de repli
			// (`UNCONDITIONAL_CALL` sans champ `isCall` reste un appel).
			kind: addressRefKind(xref),
			target: `0x${address.toString(16)}`,
			function: owner?.id ?? "",
			address: `0x${site.toString(16)}`,
			text: text.get(site) ?? "",
			// Modèle d'avant G9 : pas de `source` → `auto` (aucune référence manuelle n'existait).
			source: xref.source === "manual" ? "manual" : "auto",
			...(typeof xref.operandIndex === "number" ? { operandIndex: xref.operandIndex } : {}),
		});
	}
	return refs.sort((a, b) => a.address.localeCompare(b.address));
}

/** Clé de comparaison d'une adresse du modèle (`0x401040`, `00011040`, `EXTERNAL:0000000a`). */
function linkKey(value: string): string {
	return value.toLowerCase().replace(/^0x/, "").padStart(8, "0");
}

export interface ImportRefs {
	/** L'import existe dans le modèle (faux : nom inconnu). */
	found: boolean;
	library?: string;
	/** Un site par instruction qui appelle ou référence l'import, via l'externe, un thunk ou une case IAT/GOT. */
	refs: GhidraAddressRef[];
	/** Les mêmes sites, regroupés par fonction appelante. */
	callers: XrefEntry[];
}

/**
 * Sites d'un **import** (`/dynamic-function/<nom>`). Un import n'a pas d'adresse dans le binaire : les
 * appels visent son relais (`printf@plt`, `jmp [IAT]`), sa case IAT/GOT (`call [rip+…]`) ou la position
 * externe. Ces trois points sont exportés avec l'import (v13) ; ici on réunit les références qui les
 * visent. Un site qui porte à la fois une lecture de la case et un appel ressort une fois, en `call`.
 * Les instructions des relais eux-mêmes (le `jmp [GOT]`) sont de la plomberie : elles ne comptent pas.
 */
export function ghidraImportRefs(model: GhidraModel, map: AddressMap, name: string): ImportRefs {
	const entry = model.imports.find((candidate) => candidate.name === name);
	if (!entry) return { found: false, refs: [], callers: [] };
	const targets = new Set<string>();
	for (const value of [entry.address, ...(entry.thunks ?? []), ...(entry.slots ?? [])]) {
		if (typeof value === "string" && value !== "") targets.add(linkKey(value));
	}
	const thunkKeys = new Set((entry.thunks ?? []).map(linkKey));
	const ranges = functionRanges(model, map);
	const relays = new Set(ranges.filter((range) => thunkKeys.has(linkKey(range.entry))).map((range) => range.id));
	const text = instructionTexts(model, map);
	// `size` ne couvre que le bloc d'entrée : un appel dans un bloc détaché d'une fonction (`main` de hello.exe,
	// après un saut) tombe hors de toute plage. Les instructions exportées par fonction disent à qui il appartient.
	const ownerBySite = new Map<number, FunctionRange>();
	for (const fn of model.disasm) {
		const entryRaw = parseHex(fn.entry);
		const entryRange = entryRaw === null ? null : rangeStartingAt(ranges, toServiceAddress(model, map, entryRaw));
		if (!entryRange) continue;
		for (const line of fn.lines) {
			const raw = parseHex(line.address);
			if (raw !== null) ownerBySite.set(toServiceAddress(model, map, raw), entryRange);
		}
	}
	const bySite = new Map<number, GhidraAddressRef>();
	for (const xref of model.xrefs) {
		if (!targets.has(linkKey(xref.to))) continue;
		const from = parseHex(xref.from);
		if (from === null) continue;
		const site = toServiceAddress(model, map, from);
		const owner = rangeAt(ranges, site) ?? ownerBySite.get(site) ?? null;
		if (owner && relays.has(owner.id)) continue;
		const kind = addressRefKind(xref);
		const existing = bySite.get(site);
		if (existing && (existing.kind === "call" || kind !== "call")) continue;
		bySite.set(site, {
			kind,
			target: `/dynamic-function/${name}`,
			function: owner?.id ?? "",
			address: `0x${site.toString(16)}`,
			text: text.get(site) ?? "",
			source: xref.source === "manual" ? "manual" : "auto",
			...(typeof xref.operandIndex === "number" ? { operandIndex: xref.operandIndex } : {}),
		});
	}
	const refs = [...bySite.values()].sort((a, b) => a.address.localeCompare(b.address, "en", { numeric: true }));
	const byFunction = new Map<string, XrefEntry>();
	for (const ref of refs) {
		const owner = ranges.find((range) => range.id === ref.function);
		if (!owner) continue;
		const existing = byFunction.get(owner.id);
		if (existing) existing.count += 1;
		else byFunction.set(owner.id, { function: owner.id, name: owner.name, count: 1 });
	}
	const callers = [...byFunction.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
	return { found: true, ...(entry.library ? { library: entry.library } : {}), refs, callers };
}

/**
 * Appels sortants d'une fonction (`GET /xrefs/from?function=`) : `callees`
 * (fonctions et imports) et `data` (chaînes et données référencées).
 */
export function ghidraCallees(
	model: GhidraModel,
	map: AddressMap,
	functionParam: string,
): { callees: CalleeEntry[]; data: DataRefEntry[] } {
	const ranges = functionRanges(model, map);
	const wanted = functionAddress(functionParam);
	const target = wanted === null ? null : rangeStartingAt(ranges, wanted);
	if (!target) return { callees: [], data: [] };

	const callees = new Map<string, CalleeEntry>();
	for (const call of resolvedCalls(model, map, ranges)) {
		if (call.caller.id !== target.id) continue;
		const callee = rangeStartingAt(ranges, call.to);
		const key = callee ? callee.id : `/dynamic-function/${call.name}`;
		const existing = callees.get(key);
		if (existing) {
			existing.count += 1;
			existing.sites.push(`0x${call.site.toString(16)}`);
			if (call.indirect) existing.indirect = true;
			continue;
		}
		callees.set(key, {
			target: key,
			name: callee ? callee.name : call.name,
			kind: callee ? "function" : "import",
			count: 1,
			sites: [`0x${call.site.toString(16)}`],
			...(call.indirect ? { indirect: true } : {}),
		});
	}

	const strings = new Map<number, string>();
	for (const entry of model.strings) {
		const raw = parseHex(entry.address);
		// `ExportModel` échappe déjà : on décode, `escapeRefText` ré-échappe une fois.
		if (raw !== null) strings.set(toServiceAddress(model, map, raw), decodeRefText(entry.value));
	}

	const data = new Map<string, DataRefEntry>();
	for (const xref of model.xrefs) {
		const from = parseHex(xref.from);
		const to = parseHex(xref.to);
		if (from === null || to === null) continue;
		const site = toServiceAddress(model, map, from);
		if (rangeAt(ranges, site)?.id !== target.id) continue;
		const address = toServiceAddress(model, map, to);
		if (rangeStartingAt(ranges, address)) continue;
		const key = `0x${address.toString(16)}`;
		const value = strings.get(address);
		const existing = data.get(key);
		if (existing) {
			existing.sites.push(`0x${site.toString(16)}`);
			continue;
		}
		data.set(key, {
			address: key,
			...(value === undefined ? {} : { name: value }),
			kind: value === undefined ? "data" : "string",
			sites: [`0x${site.toString(16)}`],
		});
	}

	return {
		callees: [...callees.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)),
		data: [...data.values()].sort(
			(a, b) => Number.parseInt(a.address, 16) - Number.parseInt(b.address, 16),
		),
	};
}

/**
 * Arbre d'appels (`GET /callgraph`) : `callers` ou `callees`, profondeur
 * plafonnée. Un nœud déjà présent sur le chemin est marqué `cycle` et n'est pas
 * développé — un cycle ne fait jamais boucler la construction.
 */
export function ghidraCallNode(
	model: GhidraModel,
	map: AddressMap,
	functionParam: string,
	direction: "callers" | "callees",
	depth: number,
): CallNode {
	const ranges = functionRanges(model, map);
	// Un import n'est pas une fonction du binaire : sa racine est le nom, ses appelants sont les fonctions
	// qui l'appellent (directement, par son relais ou par sa case IAT/GOT).
	if (functionParam.startsWith("/dynamic-function/")) {
		const name = functionParam.slice("/dynamic-function/".length);
		const root: CallNode = { target: functionParam, name, kind: "import" };
		if (direction === "callers" && depth > 0) {
			const children: CallNode[] = [];
			for (const caller of ghidraImportRefs(model, map, name).callers) {
				const range = ranges.find((candidate) => candidate.id === caller.function);
				const child: CallNode = { target: caller.function, name: caller.name, kind: "function" };
				if (range && depth > 1) {
					const expanded = ghidraCallNode(model, map, range.id, "callers", depth - 1);
					if (expanded.children) child.children = expanded.children;
				}
				children.push(child);
			}
			if (children.length > 0) root.children = children;
		}
		return root;
	}
	const wanted = functionAddress(functionParam);
	const root = wanted === null ? null : rangeStartingAt(ranges, wanted);
	if (!root) {
		return { target: serviceFunctionId(model, wanted ?? 0), name: "", kind: "function" };
	}

	const node = (target: string, name: string, kind: "function" | "import"): CallNode => ({ target, name, kind });

	const expand = (current: FunctionRange, remaining: number, path: Set<string>): CallNode => {
		const out = node(current.id, current.name, "function");
		if (remaining <= 0) return out;
		const children: CallNode[] = [];
		if (direction === "callees") {
			for (const callee of ghidraCallees(model, map, current.id).callees) {
				const child = node(callee.target, callee.name, callee.kind);
				if (callee.kind === "function") {
					const address = functionAddress(callee.target);
					const range = address === null ? null : rangeStartingAt(ranges, address);
					if (range) {
						if (path.has(range.id)) {
							child.cycle = true;
						} else {
							path.add(range.id);
							child.children = undefined;
							const expanded = expand(range, remaining - 1, path);
							path.delete(range.id);
							child.children = expanded.children;
						}
					}
				}
				children.push(child);
			}
		} else {
			const address = Number.parseInt(current.start.toString(16), 16);
			for (const caller of ghidraCallers(model, map, address)) {
				const callerAddress = functionAddress(caller.function);
				const range = callerAddress === null ? null : rangeStartingAt(ranges, callerAddress);
				const child = node(caller.function, caller.name, "function");
				if (range) {
					if (path.has(range.id)) {
						child.cycle = true;
					} else {
						path.add(range.id);
						const expanded = expand(range, remaining - 1, path);
						path.delete(range.id);
						child.children = expanded.children;
					}
				}
				children.push(child);
			}
		}
		if (children.length > 0) out.children = children;
		return out;
	};

	return expand(root, depth, new Set([root.id]));
}

/** Recherche littérale insensible à la casse dans le C (`GET /search`). */
export function searchGhidraModel(
	model: GhidraModel,
	map: AddressMap,
	query: string,
	limit: number,
): SearchHit[] {
	const needle = query.trim().toLowerCase();
	if (needle.length === 0) return [];
	const hits: SearchHit[] = [];
	const ranges = functionRanges(model, map);
	for (const fn of model.functions) {
		if (!fn.c) continue;
		const raw = parseHex(fn.entry);
		if (raw === null) continue;
		const address = toServiceAddress(model, map, raw);
		const range = ranges.find((candidate) => candidate.start === address);
		const id = range?.id ?? serviceFunctionId(model, address);
		const lines = fn.c.split("\n");
		for (let index = 0; index < lines.length; index += 1) {
			const line = lines[index] ?? "";
			if (!line.toLowerCase().includes(needle)) continue;
			if (hits.length >= limit) return hits;
			hits.push({
				function: id,
				name: fn.name,
				line: index + 1,
				text: line.trim().slice(0, SEARCH_LINE_LENGTH),
			});
		}
	}
	return hits;
}

/** Longueur maximale d'un extrait renvoyé par `search` (comme avant). */
const SEARCH_LINE_LENGTH = 200;

// ---------------------------------------------------------------------------
// Bloc D — routes binaires (`binary/info`, `binary/bytes`, `binary/locate`,
// `resolve`). Les offsets viennent de l'`AddressMap` (le modèle Ghidra n'a pas
// d'offset fichier), les adresses sont rebasées comme partout.
// ---------------------------------------------------------------------------

/** Résolution nom ↔ adresse (`GET /resolve`), même forme que l'ancien moteur. */
export function ghidraResolve(
	model: GhidraModel,
	map: AddressMap,
	query: string,
): {
	q: string;
	kind: "function" | "instruction" | "data" | "none";
	function?: string;
	address?: string;
	name?: string;
	segment?: string;
	segmentName?: string;
} {
	const ranges = functionRanges(model, map);
	const wanted = query.trim();
	if (/^(0x)?[0-9a-fA-F]+$/.test(wanted)) {
		const numeric = Number.parseInt(wanted.replace(/^0x/i, ""), 16);
		if (Number.isFinite(numeric)) {
			const owner = rangeAt(ranges, numeric);
			if (owner) {
				const kind = owner.start === numeric ? "function" : "instruction";
				return {
					q: wanted,
					kind,
					function: owner.id,
					address: `0x${numeric.toString(16)}`,
					...(kind === "function" ? { name: owner.name } : {}),
				};
			}
			const segment = model.segments.find((entry) => {
				const start = parseHex(entry.start);
				const end = parseHex(entry.end);
				if (start === null || end === null) return false;
				return numeric >= toServiceAddress(model, map, start) && numeric < toServiceAddress(model, map, end);
			});
			if (segment) {
				return {
					q: wanted,
					kind: "data",
					address: `0x${numeric.toString(16)}`,
					// `segment` reste l'adresse du bloc (contrat existant) ;
					// `segmentName` porte le **nom** courant, donc un renommage de
					// segment est visible dans `/resolve`.
					segment: `0x${toServiceAddress(model, map, parseHex(segment.start)!).toString(16)}`,
					segmentName: segment.name,
				};
			}
			return { q: wanted, kind: "none" };
		}
	}
	const lowered = wanted.toLowerCase();
	const named = ranges.find((range) => range.name.toLowerCase() === lowered);
	if (named) {
		return { q: wanted, kind: "function", function: named.id, address: `0x${named.start.toString(16)}`, name: named.name };
	}
	const imported = model.imports.find((entry) => entry.name.toLowerCase() === lowered);
	if (imported) return { q: wanted, kind: "data", name: imported.name };
	return { q: wanted, kind: "none" };
}

/**
 * Bloc mémoire qui contient cette adresse rebasée (`binary/locate`) : nom,
 * intervalle, permissions — Ghidra les fournit déjà (`MemoryMap`).
 */
export function ghidraSegmentAt(
	model: GhidraModel,
	map: AddressMap,
	address: number,
): { name: string; start: number; end: number; fileOffset?: number; perms: string } | null {
	for (const segment of model.segments) {
		const start = parseHex(segment.start);
		const end = parseHex(segment.end);
		if (start === null || end === null) continue;
		const serviceStart = toServiceAddress(model, map, start);
		const serviceEnd = toServiceAddress(model, map, end);
		if (address < serviceStart || address > serviceEnd) continue;
		const fileOffset = map.toFileOffset(serviceStart);
		return {
			name: segment.name,
			start: serviceStart,
			end: serviceEnd,
			...(fileOffset === null ? {} : { fileOffset }),
			perms: segment.perms,
		};
	}
	return null;
}

/** Fonction dont l'intervalle contient cette adresse rebasée, ou `null`. */
export function ghidraFunctionAt(
	model: GhidraModel,
	map: AddressMap,
	address: number,
): { id: string; name: string; entry: number } | null {
	const owner = rangeAt(functionRanges(model, map), address);
	return owner ? { id: owner.id, name: owner.name, entry: owner.start } : null;
}

/** Chaîne qui recouvre cette adresse rebasée, ou `null`. */
export function ghidraStringAt(
	model: GhidraModel,
	map: AddressMap,
	address: number,
): { address: string; value: string } | null {
	for (const entry of model.strings) {
		const raw = parseHex(entry.address);
		if (raw === null) continue;
		const start = toServiceAddress(model, map, raw);
		if (address >= start && address < start + Math.max(entry.length, 1)) {
			return { address: `0x${start.toString(16)}`, value: entry.value };
		}
	}
	return null;
}

// ---------------------------------------------------------------------------
// Bloc E — C décompilé + désassemblage + liaison C↔asm.
//
// Association **fiable** : `(line, address)`. La colonne (`col`) est recalculée
// par le script et reste indicative ; les séparateurs (`(`, `)`, `;`) n'ont pas
// d'adresse et n'en inventent pas.
// ---------------------------------------------------------------------------

/** Type de jeton C, mêmes valeurs que le contrat. */
/**
 * Instantané d'une fonction écrit par `ApplyEdit` juste après une édition. Il
 * remplace **tous** les champs par fonction exportés par `ExportModel` : sans
 * les `tokens`, la fonction ré-exportée perd sa coloration et ses cibles
 * d'édition (régression de la PR #7).
 */
export interface GhidraFunctionSnapshot {
	name: string;
	signature?: string;
	params: { name: string; type: string; size?: number; stackOffset?: number }[];
	locals: { name: string; type: string; size: number; stackOffset?: number }[];
	highvars: { name: string; type: string; size: number; param?: boolean }[];
	returnType?: string;
	comment?: string;
	tokens: GhidraCTokenRaw[];
	warnings?: string[];
	c: string;
}

/**
 * `names[]` (entrée `Function` par fonction) et `calls[].callees[].name` portent chacun une copie du
 * nom de la fonction : les lecteurs du listing (`#linearNames`, `stringRefResolver`) les préfèrent à
 * `functions[].name`. Un renommage doit donc les suivre, sinon les appelants gardent l'ancien nom
 * dans l'ASM (UV-001). `entryHex` : forme du modèle (`0010b3f0`). Renvoie le nombre de copies changées.
 */
export function syncFunctionNameCopies(
	model: { names?: Array<{ address?: unknown; name?: unknown; type?: unknown }>; calls?: Array<{ callees?: Array<{ to?: unknown; name?: unknown }> }> },
	entryHex: string,
	name: string,
): number {
	const wanted = entryHex.toLowerCase().padStart(8, "0");
	const same = (value: unknown): boolean => typeof value === "string" && value.toLowerCase().padStart(8, "0") === wanted;
	let changed = 0;
	for (const entry of model.names ?? []) {
		if (entry.type === "Function" && same(entry.address) && entry.name !== name) {
			entry.name = name;
			changed += 1;
		}
	}
	for (const call of model.calls ?? []) {
		for (const callee of call.callees ?? []) {
			if (same(callee.to) && callee.name !== name) {
				callee.name = name;
				changed += 1;
			}
		}
	}
	return changed;
}

/** Cible d'une **fonction entière** (`/function/0x…` ou `/function/0x…:ram`), sans `/param/`, `/local/`, `/return`. */
export const FUNCTION_TARGET = /^\/function\/0x[0-9a-fA-F]+(?::[^/]*)?$/;

/** Sous-ensemble du modèle dont la recherche des appelants a besoin (le modèle typé et le JSON brut le satisfont). */
export interface CallerIndexModel {
	functions?: Array<{ entry?: unknown; size?: unknown }>;
	xrefs?: Array<{ from?: unknown; to?: unknown; targetFunction?: unknown }>;
	calls?: Array<{ entry?: unknown; callees?: Array<{ to?: unknown }> }>;
}

/** Forme d'une entrée dans le modèle : minuscules, 8 chiffres (`0010b3f0`). */
function entryKey(value: unknown): string {
	return typeof value === "string" ? value.toLowerCase().replace(/^0x/, "").padStart(8, "0") : "";
}

/**
 * Entrées des fonctions dont le **C** nomme `entryHex` : celles qui contiennent une référence vers
 * elle (appel direct, appel dans `calls[]`, pointeur de fonction), elle-même exclue. Le C d'un
 * appelant porte le nom dans ses jetons : un renommage le rend périmé, et la cible du lien
 * (`c.function`) est résolue **par ce nom**, donc perdue. O((xrefs + calls) · log fonctions).
 */
export function functionCallerEntries(model: CallerIndexModel, entryHex: string): string[] {
	const wanted = entryKey(entryHex);
	const ranges: Array<{ start: number; end: number; entry: string }> = [];
	for (const fn of model.functions ?? []) {
		const start = Number.parseInt(entryKey(fn.entry), 16);
		if (!Number.isFinite(start)) continue;
		const size = typeof fn.size === "number" ? fn.size : 1;
		ranges.push({ start, end: start + Math.max(size, 1), entry: entryKey(fn.entry) });
	}
	ranges.sort((a, b) => a.start - b.start);
	const enclosing = (address: number): string | null => {
		let low = 0;
		let high = ranges.length - 1;
		while (low <= high) {
			const mid = (low + high) >> 1;
			const range = ranges[mid]!;
			if (address < range.start) high = mid - 1;
			else if (address >= range.end) low = mid + 1;
			else return range.entry;
		}
		return null;
	};
	const callers = new Set<string>();
	for (const xref of model.xrefs ?? []) {
		if (entryKey(xref.to) !== wanted && entryKey(xref.targetFunction) !== wanted) continue;
		const from = Number.parseInt(entryKey(xref.from), 16);
		const owner = Number.isFinite(from) ? enclosing(from) : null;
		if (owner) callers.add(owner);
	}
	for (const call of model.calls ?? []) {
		if (!(call.callees ?? []).some((callee) => entryKey(callee.to) === wanted)) continue;
		const owner = entryKey(call.entry);
		if (owner) callers.add(owner);
	}
	callers.delete(wanted);
	return [...callers].sort();
}

/**
 * Marque ces fonctions « à redécompiler » dans un modèle **allégé** (`decompileOnDemand`) : C et jetons
 * vidés, `decompiled:false`, `attempted` retiré. Sans cela, un appelant déjà fusionné dans `model.json`
 * (édité plus tôt) resservirait l'ancien nom. Renvoie le nombre de fonctions marquées.
 */
export function markFunctionsStale(model: { decompileOnDemand?: boolean; functions?: Array<Record<string, unknown>> }, entries: string[]): number {
	if (model.decompileOnDemand !== true) return 0;
	const wanted = new Set(entries.map(entryKey));
	let marked = 0;
	for (const fn of model.functions ?? []) {
		if (!wanted.has(entryKey(fn.entry))) continue;
		fn.c = "";
		fn.tokens = [];
		fn.decompiled = false;
		delete fn.attempted;
		marked += 1;
	}
	return marked;
}

/**
 * Réconciliation au chargement : un modèle écrit avant le correctif peut avoir des copies périmées.
 * Une passe, en O(names + callees), sans effet sur un modèle déjà cohérent.
 */
function reconcileFunctionNameCopies(model: GhidraModel): void {
	const byEntry = new Map<string, string>();
	for (const fn of model.functions) byEntry.set(fn.entry.toLowerCase().padStart(8, "0"), fn.name);
	for (const entry of model.names) {
		if (entry.type !== "Function") continue;
		const name = byEntry.get(String(entry.address).toLowerCase().padStart(8, "0"));
		if (name !== undefined && entry.name !== name) entry.name = name;
	}
	for (const call of model.calls) {
		for (const callee of call.callees ?? []) {
			const name = byEntry.get(String(callee.to).toLowerCase().padStart(8, "0"));
			if (name !== undefined && callee.name !== name) callee.name = name;
		}
	}
}

/**
 * Remplace, dans le modèle brut, la fonction `entryHex` par l'instantané.
 * Renvoie `false` si la fonction n'est pas dans le modèle.
 */
export function mergeFunctionSnapshot(
	functions: Array<Record<string, unknown>>,
	entryHex: string,
	snapshot: GhidraFunctionSnapshot,
): boolean {
	const entry = entryHex.toLowerCase().padStart(8, "0");
	const fn = functions.find((candidate) => String(candidate.entry).toLowerCase() === entry);
	if (!fn) return false;
	fn.name = snapshot.name;
	fn.c = snapshot.c;
	// Une édition ré-exporte le C de la fonction : elle est décompilée, même dans un modèle allégé.
	fn.decompiled = true;
	fn.params = snapshot.params;
	fn.locals = snapshot.locals;
	fn.highvars = snapshot.highvars;
	fn.tokens = snapshot.tokens;
	if (snapshot.returnType) fn.returnType = snapshot.returnType;
	if (typeof snapshot.comment === "string") fn.comment = snapshot.comment;
	if (snapshot.warnings) fn.warnings = snapshot.warnings;
	if (snapshot.signature) fn.signature = snapshot.signature;
	return true;
}

/**
 * Valeur **réellement appliquée** par Ghidra pour une cible de membre, lue dans
 * l'instantané : un `retype` peut être transformé sur le chemin (`const char *`
 * devient `char *`, Ghidra n'ayant pas de type `const`). Journaliser la valeur
 * demandée ferait refuser l'`undo` suivant (`409 history-conflict`).
 */
export function appliedMemberValue(
	snapshot: GhidraFunctionSnapshot,
	target: string,
	action: "rename" | "retype",
): string | null {
	const param = /\/param\/(\d+)/.exec(target);
	if (param) {
		const entry = snapshot.params[Number.parseInt(param[1]!, 10)];
		if (!entry) return null;
		return action === "rename" ? entry.name : entry.type;
	}
	if (/\/return$/.test(target)) {
		if (!snapshot.returnType) return null;
		return snapshot.returnType;
	}
	const local = /\/local\/(.+)$/.exec(target);
	if (!local) return null;
	const name = local[1]!;
	const known =
		snapshot.locals.find((entry) => entry.name === name) ??
		snapshot.highvars.find((entry) => entry.name === name);
	return known ? (action === "rename" ? known.name : known.type) : null;
}

/**
 * État d'édition (`GET /api/uv/edits`) pour un projet ghidra, tiré du journal
 * `edits.json` — même forme que la réponse l'ancien moteur : `undo` ordonné du plus
 * ancien au plus récent, `redo` du plus récent au plus ancien.
 */
export function ghidraEditState(history: { undo: Edit[]; redo: Edit[] }): Record<string, unknown> {
	return {
		epoch: 0,
		engine: "ghidra",
		undo: history.undo,
		redo: [...history.redo].reverse(),
		canUndo: history.undo.length > 0,
		canRedo: history.redo.length > 0,
	};
}

/**
 * Nom déjà pris pour une cible `rename`, ou `null`.
 *
 * Ghidra **accepte silencieusement** un renommage vers un nom existant puis
 * n'applique rien : le service répondait 200, journalisait une entrée
 * `before === after` et `canUndo` passait à `true` sans aucune modification.
 * Le contrat attend `409 name-conflict` (comportement l'ancien moteur), donc on le
 * détecte **avant** d'appeler le moteur.
 *
 * Périmètre du conflit : les membres de la même fonction (paramètres, locales,
 * variables du décompilateur) pour une cible de membre ; les fonctions connues
 * du modèle pour le nom d'une fonction. La cible elle-même est exclue.
 */
export function ghidraNameConflict(
	model: GhidraModel,
	imageBase: number,
	base: number,
	target: string,
	value: string,
): string | null {
	const address = /0x([0-9a-fA-F]+)/.exec(target);
	if (!address) return null;
	const wanted = Number.parseInt(address[1]!, 16);
	const fn = model.functions.find((candidate) => {
		const raw = parseHex(candidate.entry);
		return raw !== null && raw - imageBase + base === wanted;
	});
	if (!fn) return null;
	const param = /\/param\/(\d+)/.exec(target);
	const local = /\/local\/(.+)$/.exec(target);
	if (param || local) {
		const ownName = param
			? fn.params[Number.parseInt(param[1]!, 10)]?.name
			: local![1]!;
		for (const [label, entries] of [
			["the parameter", fn.params],
			["the local variable", fn.locals],
			["the decompiler variable", fn.highvars],
		] as const) {
			for (const entry of entries as Array<{ name?: string }>) {
				if (entry.name === value && entry.name !== ownName) return `${label} "${value}"`;
			}
		}
		return null;
	}
	// Nom de fonction : conflit avec une autre fonction du programme.
	for (const candidate of model.functions) {
		if (candidate.name === value && candidate.entry !== fn.entry) return `the function "${value}"`;
	}
	return null;
}

/**
 * Message d'erreur quand le moteur n'a **rien changé** alors que la demande
 * différait, ou `null`. Deuxième ligne de défense après la détection de conflit :
 * Ghidra peut ignorer un renommage pour d'autres raisons (une entrée de journal
 * `before === after` rendrait `canUndo` menteur).
 */
export function noOpRenameError(before: string, requested: string, applied: string): string | null {
	if (applied === before && requested !== before) {
		return `Ghidra did not rename "${before}": the applied value is identical to the previous one.`;
	}
	return null;
}

/**
 * Nom pris **au niveau programme** par un autre symbole que celui de `address`
 * (cible `/global/0x…`), ou `null`. Ghidra refuse un doublon, mais le service
 * doit répondre `409 name-conflict` avant d'écrire.
 */
export function ghidraGlobalNameConflict(
	model: GhidraModel,
	imageBase: number,
	base: number,
	address: number,
	value: string,
): string | null {
	for (const entry of model.names) {
		const raw = parseHex(entry.address);
		if (raw === null) continue;
		if (entry.name !== value) continue;
		if (raw - imageBase + base === address) continue; // c'est la cible elle-même
		return `the symbol "${value}"`;
	}
	return null;
}

/** Nom du segment (section) qui contient une adresse **service**, ou `""`. */
export function ghidraSectionAt(model: GhidraModel, map: AddressMap, address: number): string {
	for (const segment of model.segments) {
		const start = parseHex(segment.start);
		const end = parseHex(segment.end);
		if (start === null || end === null) continue;
		if (address >= toServiceAddress(model, map, start) && address <= toServiceAddress(model, map, end)) {
			return segment.name;
		}
	}
	return "";
}

/** Primitifs C que le modèle nomme tels quels (liste fermée, pas de devinette). */
const GHIDRA_PRIMITIVES = new Set([
	"void", "bool", "char", "short", "int", "long", "long long", "uint", "ulong", "ushort", "unsigned int",
	"byte", "word", "dword", "qword", "undefined", "undefined1", "undefined2", "undefined4", "undefined8",
	"float", "double", "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
	"int8_t", "int16_t", "int32_t", "int64_t",
]);

/**
 * Types du modèle Ghidra au format `TypeEntry` du contrat (`/api/uv/types`).
 *
 * Le modèle ne donne que des **noms affichés** (`char`, `size_t`, `_IO_FILE *`,
 * `char[1536]`, `struct foo *`) : on déclare `primitive` ce qui est un primitif
 * C connu, et `typedef` le reste — même repli que l'ancien moteur, jamais un `struct`/`enum`
 * inventé. Aucune taille n'est annoncée faute de source fiable.
 */
export function ghidraTypeEntries(names: Iterable<string>): TypeEntry[] {
	const entries: TypeEntry[] = [];
	const seen = new Set<string>();
	for (const name of names) {
		const text = name.trim();
		if (!text || seen.has(text)) continue;
		seen.add(text);
		entries.push({ name: text, kind: GHIDRA_PRIMITIVES.has(text) ? "primitive" : "typedef" });
	}
	return entries.sort((left, right) => left.name.localeCompare(right.name));
}

/** Jeton du C tel que le script l'exporte : adresse et nature facultatives. */
export interface GhidraCTokenRaw {
	text: string;
	line: number;
	col?: number;
	address?: string;
	/** Nature selon Ghidra (`getSyntaxType`) : keyword, type, constant… */
	syntax?: string;
}

export type GhidraCToken =
	| "c.keyword"
	| "c.type"
	| "c.function"
	| "c.function_parameter"
	| "c.variable"
	| "c.constant"
	| "c.comment"
	| "c.string_literal"
	| "c.operator"
	| "c.punctuation"
	| "c.field"
	| "c.goto_label";

/** Forme `CodeDecompile` : `code`, `lines[].addresses`, `spans[]`. */
export interface GhidraDecompile {
	function: string;
	name: string;
	code: string;
	lines: Array<{ addresses: string[] }>;
	/** `id` : `t<index>` du jeton dans `tokens` de l'instantané (G8, `docs/CONTRACT-decompiler-advanced.md` §0). */
	spans: Array<{ id: string; line: number; start: number; end: number; token: GhidraCToken; target?: string }>;
	warnings: string[];
}

/** Forme `CodeDisasm` : instructions avec mnémonique, opérandes, octets. */
export interface GhidraDisasm {
	function: string;
	name: string;
	instructions: Array<{
		address: string;
		bytes: string;
		mnemonic: string;
		operands: string;
		/** Jetons colorés (`asm.mnemonic`, `asm.register`, `asm.label`…). */
		tokens?: AsmToken[];
		kind?: "call" | "jump" | "cjump" | "ret" | "other";
		target?: string;
		targetFunction?: string;
		/** Référence en ligne (V5) : chaîne, symbole ou fonction. */
		ref?: InlineRef;
	}>;
}

/** Adresses des fonctions, dans notre espace (cibles canoniques). */
function functionStarts(model: GhidraModel, map: AddressMap): Set<number> {
	const starts = new Set<number>();
	for (const fn of model.functions) {
		const raw = parseHex(fn.entry);
		if (raw !== null) starts.add(toServiceAddress(model, map, raw));
	}
	return starts;
}

/**
 * Registres x86_64 : **repli** quand le modèle n'a pas de `registers` (modèle d'avant G5, faux de
 * test). Un modèle v11 publie la liste de son langage (`GhidraModel.registers`) et c'est elle qu'on lit.
 */
const X86_64_REGISTERS: ReadonlySet<string> = new Set(
	[
		"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","rip",
		"r8","r9","r10","r11","r12","r13","r14","r15",
		"eax","ebx","ecx","edx","esi","edi","ebp","esp","eip",
		"r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d",
		"ax","bx","cx","dx","si","di","bp","sp",
		"r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w",
		"al","bl","cl","dl","ah","bh","ch","dh","sil","dil","bpl","spl",
		"r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b",
		"xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7",
		"xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15",
		"cs","ds","es","fs","gs","ss",
		"eflags","rflags","mxcsr",
		...Array.from({ length: 32 }, (_, index) => `ymm${index}`),
		...Array.from({ length: 32 }, (_, index) => `zmm${index}`),
		...Array.from({ length: 16 }, (_, index) => `xmm${index + 16}`),
		...Array.from({ length: 8 }, (_, index) => `st${index}`),
		...Array.from({ length: 8 }, (_, index) => `mm${index}`),
		...Array.from({ length: 8 }, (_, index) => `k${index}`),
		...Array.from({ length: 9 }, (_, index) => `cr${index}`),
		...Array.from({ length: 8 }, (_, index) => `dr${index}`),
	].map((name) => name.toLowerCase()),
);

/** Qualificatifs de taille de Ghidra (`qword ptr`, `short`…) : du vocabulaire d'instruction, pas des noms. */
const SIZE_KEYWORDS: ReadonlySet<string> = new Set([
	"byte", "word", "dword", "qword", "tbyte", "oword", "xmmword", "ymmword", "zmmword", "ptr", "near", "far", "short",
]);
/** Préfixes qui, s'ils sont seuls dans le mnémonique, sont suivis du vrai mnémonique dans les opérandes. */
const MNEMONIC_PREFIX_WORDS: ReadonlySet<string> = new Set(["rep", "repe", "repne", "repnz", "repz", "lock", "bnd", "notrack"]);

/**
 * Casse d'affichage d'une instruction Ghidra : Ghidra écrit tout en majuscules
 * (`MOV RSI,0x4030e0`), l'interface veut `mov rsi,0x4030e0`.
 *
 * Seule l'**instruction** passe en minuscules : le mnémonique, les registres
 * et les qualificatifs de taille. Tout le reste garde sa casse exacte — noms de
 * symboles, labels et fonctions (`FUN_00401000`, `[->__libc_start_main]`, noms
 * donnés par l'utilisateur), littéraux entre guillemets. Les registres dans un
 * opérande mémoire (`[RAX + 0x8]`) sont donc traités mot à mot, pas en bloc.
 */
export function lowerAsmOperands(operands: string, afterPrefix = false, registers: ReadonlySet<string> = X86_64_REGISTERS): string {
	let first = afterPrefix;
	// Un littéral entre guillemets passe tel quel ; `(?<![\w.])` écarte les chiffres hexadécimaux (`0xAB`).
	return operands.replace(/"[^"]*"|'[^']*'|(?<![\w.])[A-Za-z_][\w.]*/g, (word) => {
		const lower = word.toLowerCase();
		const isWord = /^[A-Za-z_]/.test(word);
		const promote = first && isWord;
		if (isWord) first = false;
		return promote || (isWord && (registers.has(lower) || SIZE_KEYWORDS.has(lower))) ? lower : word;
	});
}

/** Mnémonique + opérandes d'une instruction Ghidra, en minuscules (voir `lowerAsmOperands`). */
export function lowerAsmInstruction(
	mnemonic: string,
	operands: string,
	registers: ReadonlySet<string> = X86_64_REGISTERS,
): { mnemonic: string; operands: string } {
	const lowerMnemonic = mnemonic.toLowerCase();
	return { mnemonic: lowerMnemonic, operands: lowerAsmOperands(operands, MNEMONIC_PREFIX_WORDS.has(lowerMnemonic), registers) };
}

/**
 * Ce que le modèle dit de l'assembleur de son langage : les **registres** (tokenisation, passage en
 * minuscules) et la **casse** que Ghidra imprime et accepte (`upper` : x86 écrit `MOV RAX,RBX`,
 * ARM et AArch64 écrivent `mov r0,r1`).
 */
export interface AsmDialect {
	/** Noms de registres en minuscules. */
	readonly registers: ReadonlySet<string>;
	/** `true` : mnémonique et registres en majuscules chez Ghidra. */
	readonly upper: boolean;
}

/** Dialecte quand le modèle ne dit rien : x86_64, majuscules (le comportement d'avant G5). */
export const X86_64_DIALECT: AsmDialect = { registers: X86_64_REGISTERS, upper: true };

const dialects = new WeakMap<object, AsmDialect>();

/**
 * Dialecte d'un modèle. Les registres viennent de `model.registers` (repli : x86_64). La casse se
 * déduit des **noms de registres** du modèle (majoritairement en majuscules : `RAX` ; en minuscules :
 * `r0`, `x29`), sinon des **mnémoniques** du désassemblage, sinon des majuscules.
 */
export function asmDialect(model: Pick<GhidraModel, "registers" | "disasm">): AsmDialect {
	const cached = dialects.get(model);
	if (cached) return cached;
	const names = (model.registers ?? []).map((entry) => entry.name);
	let dialect: AsmDialect;
	if (names.length === 0) {
		const mnemonics: string[] = [];
		for (const block of model.disasm ?? []) {
			for (const line of block.lines) if (/[A-Za-z]/.test(line.mnemonic ?? "")) mnemonics.push(line.mnemonic);
			if (mnemonics.length >= 64) break;
		}
		dialect = { registers: X86_64_REGISTERS, upper: mnemonics.length === 0 || isMostlyUpper(mnemonics) };
	} else {
		dialect = { registers: new Set(names.map((name) => name.toLowerCase())), upper: isMostlyUpper(names) };
	}
	dialects.set(model, dialect);
	return dialect;
}

/** La majorité des mots (hors ceux sans lettre) est-elle entièrement en majuscules ? */
function isMostlyUpper(words: string[]): boolean {
	let upper = 0;
	let lower = 0;
	for (const word of words) {
		if (!/[A-Za-z]/.test(word)) continue;
		if (word === word.toUpperCase()) upper += 1;
		else if (word === word.toLowerCase()) lower += 1;
	}
	return upper > lower;
}

/**
 * Contraire de `lowerAsmInstruction`, pour l'**assembleur** de Ghidra (`assembleLine`), qui ne connaît
 * que sa propre écriture, **celle du langage** : x86 en majuscules (mnémonique et registres,
 * qualificatifs de taille en minuscules : `MOV RAX,qword ptr [RBP + -0x8]`), ARM et AArch64 en
 * minuscules (`MOV R0, R1` → `mov r0, r1`). `xor eax, eax` → `XOR EAX, EAX`. Les symboles, les
 * littéraux (`0xab`, `"…"`) et tout mot inconnu gardent leur casse exacte. Le texte d'origine reste le
 * repli de l'appelant (`ghidra-linear.ts`).
 */
export function upperAsmInstruction(text: string, dialect: AsmDialect = X86_64_DIALECT): string {
	let first = true;
	return text.replace(/"[^"]*"|'[^']*'|(?<![\w.])[A-Za-z_][\w.]*/g, (word) => {
		if (!/^[A-Za-z_]/.test(word)) return word;
		const lower = word.toLowerCase();
		const wasFirst = first;
		first = wasFirst && MNEMONIC_PREFIX_WORDS.has(lower); // `rep movsb` : le mot suivant est le vrai mnémonique
		if (wasFirst || dialect.registers.has(lower)) return dialect.upper ? word.toUpperCase() : lower;
		return SIZE_KEYWORDS.has(lower) ? lower : word;
	});
}

/** Texte `mnémonique opérandes` d'une ligne du modèle, en minuscules (références croisées). */
function lowerAsmLine(line: { text?: string; mnemonic?: string }, rebasedText: string, registers: ReadonlySet<string>): string {
	const mnemonic = line.mnemonic ?? "";
	if (mnemonic.length > 0 && rebasedText.startsWith(mnemonic)) {
		const lowered = lowerAsmInstruction(mnemonic, rebasedText.slice(mnemonic.length), registers);
		return `${lowered.mnemonic}${lowered.operands}`;
	}
	// Sans mnémonique exporté : le premier mot du texte en tient lieu.
	const split = /^(\S+)([\s\S]*)$/.exec(rebasedText);
	if (!split) return rebasedText;
	const lowered = lowerAsmInstruction(split[1]!, split[2]!, registers);
	return `${lowered.mnemonic}${lowered.operands}`;
}

/**
 * Classe un jeton C. L'ordre compte : un nom d'appel (`c.function`) et une
 * constante priment sur le reste ; une chaîne ou un commentaire priment sur tout
 * (un `"…"` contenant `if` n'est pas un mot-clé).
 *
 * `context.params` porte les **noms** de paramètres de la fonction (position
 * conservée) : un identifiant qui en vient est un `c.function_parameter`.
 */
/**
 * Classe `data-token` d'un jeton d'après la **nature que Ghidra lui donne**
 * (`getSyntaxType` du script, champ `syntax`). C'est la source de vérité : la
 * GUI colore avec ces mêmes constantes. Retourne `null` pour un modèle sans
 * `syntax` (ou une nature `default`), et `classifyToken` prend alors le relais.
 */
export function tokenSyntaxClass(token: { text: string; syntax?: string }): GhidraCToken | null {
	const literal = isLiteralText(token.text);
	switch (token.syntax) {
		case "keyword":
			return "c.keyword";
		case "type":
			return "c.type";
		case "function":
			return "c.function";
		case "constant":
			return token.text.startsWith('"') ? "c.string_literal" : "c.constant";
		case "parameter":
			return "c.function_parameter";
		// Un littéral reste un littéral, quelle que soit la nature annoncée :
		// Ghidra classe certains caractères (`'\\0'`, `0x30U`) en variable.
		case "variable":
			if (literal) return token.text.startsWith('"') ? "c.string_literal" : "c.constant";
			return "c.variable";
		case "global":
			return "c.variable";
		case "field":
			return "c.field";
		case "label":
			return "c.goto_label";
		case "operator":
			return "c.operator";
		case "punctuation":
			return "c.punctuation";
		case "comment":
			return "c.comment";
		default:
			return null;
	}
}

/** Littéral C : chaîne, caractère, ou nombre (suffixes `U`/`L`/`f` compris). */
function isLiteralText(text: string): boolean {
	if (text.startsWith('"') || text.startsWith("'")) return true;
	return /^(0x[0-9a-f]+|\d+)[uUlLfF]*$/.test(text);
}

function classifyToken(
	text: string,
	address: number | null,
	starts: Set<number>,
	context: { params: ReadonlySet<string>; functions?: ReadonlySet<string>; previous?: string } = { params: new Set() },
): GhidraCToken {
	if (/^".*"$/s.test(text)) return "c.string_literal";
	if (/^(\/\*|\/\/)/.test(text)) return "c.comment";
	// Un **paramètre** prime sur « l'adresse est une entrée de fonction » : un
	// jeton de la ligne de signature partage cette adresse sans être la fonction.
	if (context.params.has(text)) return "c.function_parameter";
	if (context.functions?.has(text)) return "c.function";
	if (/^(0x[0-9a-f]+|-?\d+[uUlL]*)$/i.test(text)) return "c.constant";
	if (/^[A-Za-z_]\w*$/.test(text) && (context.previous === "." || context.previous === "->")) return "c.field";
	if (/^(=|\+|-|\*|\/|%|&|\||\^|~|!|<<|>>|==|!=|<=|>=|<|>|&&|\|\||\?|:)$/.test(text)) return "c.operator";
	if (/^[(){}\[\],;]$/.test(text)) return "c.punctuation";
	if (/^(if|else|for|while|do|switch|case|break|continue|return|goto|sizeof|default)$/.test(text)) return "c.keyword";
	if (/^(undefined\d*|u?int\d*_t|u?int|char|short|long|float|double|void|bool|size_t|ssize_t|byte|word|dword|qword)$/.test(text)) {
		return "c.type";
	}
	// En dernier recours seulement : le jeton appartient à une entrée de fonction.
	if (address !== null && starts.has(address)) return "c.function";
	return "c.variable";
}

/** Fonction demandée (`/function/0x…`, `0x…`, `404d10`) → entrée du modèle. */
export function ghidraFunction(
	model: GhidraModel,
	map: AddressMap,
	functionParam: string | null,
): { fn: GhidraFunction; address: number } | null {
	if (!functionParam) return null;
	const match = /(?:^\/function\/)?0x([0-9a-fA-F]+)/.exec(functionParam) ?? /^([0-9a-fA-F]+)$/.exec(functionParam);
	if (!match) return null;
	const wanted = Number.parseInt(match[1]!, 16);
	for (const fn of model.functions) {
		const raw = parseHex(fn.entry);
		if (raw === null) continue;
		const address = toServiceAddress(model, map, raw);
		if (address === wanted) return { fn, address };
	}
	return null;
}

/**
 * C décompilé au format du contrat : chaque ligne porte les adresses de ses
 * jetons, chaque span porte l'adresse de l'instruction à laquelle il correspond.
 * Inversion immédiate côté interface : instruction → ligne via `lines[i].addresses`.
 */
export function ghidraDecompile(model: GhidraModel, map: AddressMap, functionParam: string | null): GhidraDecompile | null {
	const found = ghidraFunction(model, map, functionParam);
	if (!found) return null;
	const { fn, address } = found;
	const starts = functionStarts(model, map);
	// Cible d'appel par adresse d'instruction : un jeton posé sur un `CALL`
	// désigne la fonction appelée, pas l'instruction elle-même.
	const callTarget = new Map<number, number>();
	for (const xref of model.xrefs) {
		const fromRaw = parseHex(xref.from);
		const toRaw = parseHex(xref.to);
		if (fromRaw === null || toRaw === null || !xref.isCall) continue;
		callTarget.set(toServiceAddress(model, map, fromRaw), toServiceAddress(model, map, toRaw));
	}
	const nameByAddress = new Map<number, string>();
	for (const candidate of model.functions) {
		const raw = parseHex(candidate.entry);
		if (raw !== null) nameByAddress.set(toServiceAddress(model, map, raw), candidate.name);
	}
	// Appel direct d'un import (`call [IAT]`, référence vers la position externe) : l'instruction n'a pas de
	// fonction cible dans le binaire, le jeton garde le nom de l'import (`/dynamic-function/<nom>`).
	const importAt = new Map<string, string>();
	for (const entry of model.imports) if (entry.address) importAt.set(linkKey(entry.address), entry.name);
	const importCall = new Map<number, string>();
	for (const xref of model.xrefs) {
		const name = xref.isCall ? importAt.get(linkKey(xref.to)) : undefined;
		const fromRaw = name === undefined ? null : parseHex(xref.from);
		if (name !== undefined && fromRaw !== null) importCall.set(toServiceAddress(model, map, fromRaw), name);
	}
	const code = fn.c;
	const codeLines = code.split("\n");
	const byLine = new Map<number, string[]>();
	const spans: GhidraDecompile["spans"] = [];

	// `col` vient du script mais **dérive** (il est cumulé sur les jetons, sans
	// l'indentation) : on ne s'en sert pas pour découper le texte. Les jetons
	// arrivent dans l'ordre du C, donc on les replace en avançant dans `code` :
	// l'invariant `code.slice(start, end) === token.text` est garanti, ou le
	// jeton est écarté (jamais d'adresse ni de colonne inventées).
	const offsets: number[] = [];
	let cursor = 0;
	for (const line of codeLines) {
		offsets.push(cursor);
		cursor += line.length + 1;
	}
	// Cibles d'édition (partie C) : un **nom** de paramètre ou de locale ouvre
	// rename/retype dans l'interface. Construites une fois, avant la boucle.
	const functionId = `/function/0x${address.toString(16)}`;
	const paramTarget = new Map<string, string>();
	fn.params.forEach((param, index) => {
		if (param.name) paramTarget.set(param.name, `${functionId}/param/${index}`);
	});
	const localTarget = new Map<string, string>();
	// Locales de pile (`local_40`…) : elles existent dans la base de la fonction.
	for (const local of fn.locals) {
		if (local.name) localTarget.set(local.name, `${functionId}/local/${local.name}`);
	}
	// Variables du **décompilateur** (`cVar1`, `puVar2`, `pcVar6`…) : même schéma
	// `/local/<nom>`, que l'interface accepte déjà (rename + retype). Les
	// paramètres de cette liste gardent leur cible par **index**, plus précise.
	// Un paramètre du décompilateur que la base ne connaît pas encore (`param_1` d'une fonction jamais
	// typée : `getParameters()` est vide) reçoit la même cible : retyper ou renommer le **commite** (comme
	// Ghidra, `HighFunctionDBUtil`) ; ensuite la base le connaît et il passe par son index.
	for (const high of fn.highvars) {
		if (!high.name) continue;
		if (high.param && paramTarget.has(high.name)) continue; // plus précis : par index
		if (localTarget.has(high.name)) continue; // la base fait foi
		localTarget.set(high.name, `${functionId}/local/${high.name}`);
	}
	const paramNames = new Set(paramTarget.keys());
	// Une fonction connue du modèle garde son nom dans le C (`puts`, `fn_b`) :
	// elle est `c.function` et porte sa cible, même sans xref d'appel.
	const functionNames = new Set<string>();
	const functionTarget = new Map<string, string>();
	for (const candidate of model.functions) {
		const raw = parseHex(candidate.entry);
		if (raw === null) continue;
		functionNames.add(candidate.name);
		functionTarget.set(candidate.name, serviceFunctionId(model, toServiceAddress(model, map, raw)));
	}
	let previousText: string | undefined;
	let searchFrom = 0;
	// `tokenIndex` est l'index **d'origine** dans `fn.tokens` : un jeton écarté ci-dessous laisse un trou, il ne décale rien.
	for (const [tokenIndex, token] of fn.tokens.entries()) {
		const raw = parseHex(token.address);
		const index = code.indexOf(token.text, searchFrom);
		if (index < 0) continue;
		searchFrom = index + token.text.length;
		const line = token.line - 1;
		if (line < 0 || line >= codeLines.length) continue;
		const lineStart = offsets[line]!;
		if (index < lineStart || index > lineStart + codeLines[line]!.length) continue;
		// Adresse **facultative** : signature et déclarations n'en portent pas.
		// Sans adresse : aucune entrée dans `lines[].addresses`, aucune cible de
		// fonction, mais le jeton est quand même coloré et ciblé param/local.
		let instruction: number | null = null;
		if (raw !== null) {
			instruction = toServiceAddress(model, map, raw);
			const constant = `0x${instruction.toString(16)}`;
			const list = byLine.get(token.line) ?? [];
			if (!list.includes(constant)) list.push(constant);
			byLine.set(token.line, list);
		}
		const callee = instruction === null ? undefined : callTarget.get(instruction);
		// Seul le jeton qui **est** le nom de la fonction appelée devient
		// `c.function` : les autres jetons de la ligne gardent leur nature (sinon
		// `pcVar6` ou `=` héritaient de la cible du `CALL`).
		const isCalleeName = callee !== undefined && nameByAddress.get(callee) === token.text;
		const importName = instruction === null ? undefined : importCall.get(instruction);
		const isImportName = !isCalleeName && importName !== undefined && importName === token.text;
		const type = isCalleeName || isImportName
			? "c.function"
			: (tokenSyntaxClass(token) ??
				classifyToken(token.text, instruction, starts, {
					params: paramNames,
					functions: functionNames,
					previous: previousText,
				}));
		// Priorité : fonction appelée → paramètre → locale → entrée de fonction
		// (et dans ce dernier cas, **seulement** si le jeton EST le nom de la
		// fonction : `int` ou `=` ne doivent jamais hériter d'une cible).
		const isFunctionName =
			instruction !== null && starts.has(instruction) && nameByAddress.get(instruction) === token.text;
		// Le jeton du **type de retour** de la signature porte la cible `/return`
		// (menu « Change return type… »), et rien d'autre ne la lui dispute.
		// Une donnée globale porte la sienne : `/global/0x…`, rebasée comme tout
		// le reste, ce qui ouvre rename et retype sur `stdout`, `DAT_…`, `PTR_…`.
		// Le jeton porte l'adresse de la **donnée** (pas de l'instruction) :
		// `token.address` est le minimum address du jeton, rebasé vers le service.
		const globalRaw = token.global === undefined ? null : parseHex(token.global);
		const globalAddress = globalRaw === null ? null : toServiceAddress(model, map, globalRaw);
		const target = token.returnType
			? `${functionId}/return`
			: globalAddress !== null
				? `/global/0x${globalAddress.toString(16)}`
				: isCalleeName
				? serviceFunctionId(model, callee!)
				: isImportName
				? `/dynamic-function/${importName}`
				: paramTarget.get(token.text) ?? localTarget.get(token.text) ??
					functionTarget.get(token.text) ?? (isFunctionName ? serviceFunctionId(model, address) : undefined);
		previousText = token.text;
		spans.push({
			id: `t${tokenIndex}`,
			// `spans[].line` est **0-based** (contrat `CodeDecompile` : l'UI compare
			// `span.line === index` sur `code.split("\n")`). Le script Ghidra
			// fournit des lignes 1-based ; `line` est déjà l'index 0-based utilisé
			// pour découper le texte, c'est celui qu'il faut publier.
			line,
			start: index - lineStart,
			end: index - lineStart + token.text.length,
			token: type,
			...(target ? { target } : {}),
		});
	}
	const lines = codeLines.map((_, index) => ({ addresses: byLine.get(index + 1) ?? [] }));
	return {
		function: serviceFunctionId(model, address),
		name: fn.name,
		code,
		lines,
		spans,
		warnings: fn.warnings ?? [],
	};
}

/** Désassemblage au format du contrat, cibles de saut/appel résolues. */
export function ghidraDisasm(model: GhidraModel, map: AddressMap, functionParam: string | null): GhidraDisasm | null {
	const found = ghidraFunction(model, map, functionParam);
	if (!found) return null;
	const { fn, address } = found;
	const starts = functionStarts(model, map);
	const entry = `0x${address.toString(16)}`;
	const targetByAddress = new Map<string, { to: number; isCall: boolean }>();
	for (const xref of model.xrefs) {
		const raw = parseHex(xref.from);
		const to = parseHex(xref.to);
		if (raw === null || to === null) continue;
		targetByAddress.set(`0x${toServiceAddress(model, map, raw).toString(16)}`, {
			to: toServiceAddress(model, map, to),
			isCall: xref.isCall ?? false,
		});
	}
	const block = model.disasm.find((item) => parseHex(item.entry) === parseHex(fn.entry));
	const context = asmContext(model, map);
	const dialect = asmDialect(model);
	const refAt = inlineRefResolver(model, map);
	const typeTargets = operandTypeTargets(model, map, fn, address);
	const instructions = (block?.lines ?? []).map((line) => {
		const raw = parseHex(line.address);
		const instruction = raw === null ? null : toServiceAddress(model, map, raw);
		const xref = instruction === null ? undefined : targetByAddress.get(`0x${instruction.toString(16)}`);
		// `flow` (modèle v11) dit la nature du flux pour **tout** langage ; sans lui (modèle d'avant G5),
		// l'ancienne déduction par mnémonique x86 reste le repli.
		const kind = line.flow !== undefined && FLOWS.has(line.flow)
			? line.flow
			: line.isCall || xref?.isCall ? "call" : mnemonicKind(line.mnemonic);
		const to = xref?.to ?? null;
		// Adresses d'opérandes dans **notre** espace, comme avant :
		// sinon l'utilisateur lit des adresses qui n'existent nulle part ailleurs
		// (`G` échoue, xrefs et hex ne correspondent pas).
		const rebased = rebaseOperandAddresses(model, map, line.operands ?? "");
		// Affichage en minuscules (mnémonique, registres, tailles) ; la résolution
		// des références, elle, lit les opérandes d'origine.
		const { mnemonic, operands } = lowerAsmInstruction(line.mnemonic, rebased, dialect.registers);
		// Pas de `ref` sur un saut ou un appel **direct** : `target` le dit déjà.
		// Un appel indirect (`call qword ptr [GOT]`) garde la sienne, c'est
		// justement là que le nom de l'import est utile.
		const controlFlow = kind === "call" || kind === "jump" || kind === "cjump" || kind === "ret";
		const ref =
			(controlFlow && to !== null) || !looksAddressLike(rebased) ? null : refOfOperands(rebased, refAt);
		return {
			address: instruction === null ? line.address : `0x${instruction.toString(16)}`,
			bytes: line.bytes,
			mnemonic,
			operands,
			// L'interface colore sur `tokens` : la tokenisation vient de
			// `instruction-tokens` (référence partagée), pas d'une copie.
			// Jetons recalculés sur les opérandes **rebasés** : l'invariant
			// `tokens.join("") === mnemonic + " " + operands` reste vrai.
			tokens: withTypeTargets(tokenizeInstruction(mnemonic, operands, context), line, typeTargets),
			...(kind ? { kind } : {}),
			...(to === null ? {} : { target: `0x${to.toString(16)}` }),
			...(to === null || !starts.has(to) ? {} : { targetFunction: serviceFunctionId(model, to) }),
			...(ref === null ? {} : { ref }),
		};
	});
	return { function: serviceFunctionId(model, address), name: fn.name, instructions };
}

/**
 * Cibles de **type** des opérandes mémoire : une variable de pile (`[esp + 0x20]` → `n`) ou une donnée
 * (`[0x428418]`). Résolues **à la lecture** sur les paramètres et locales courants de la fonction : un
 * renommage ne laisse donc jamais un nom périmé dans le listing.
 */
function operandTypeTargets(
	model: GhidraModel,
	map: AddressMap,
	fn: GhidraFunction,
	address: number,
): (ref: { stack?: number; data?: string }) => string | undefined {
	const functionId = `/function/0x${address.toString(16)}`;
	const members: { start: number; size: number; target: string }[] = [];
	fn.params.forEach((param, index) => {
		if (typeof param.stackOffset === "number") {
			members.push({ start: param.stackOffset, size: Math.max(1, param.size ?? 1), target: `${functionId}/param/${index}` });
		}
	});
	for (const local of fn.locals) {
		if (typeof local.stackOffset === "number" && local.name) {
			members.push({ start: local.stackOffset, size: Math.max(1, local.size ?? 1), target: `${functionId}/local/${local.name}` });
		}
	}
	return (ref) => {
		if (typeof ref.stack === "number") {
			return members.find((member) => ref.stack! >= member.start && ref.stack! < member.start + member.size)?.target;
		}
		const raw = ref.data === undefined ? null : parseHex(ref.data);
		return raw === null ? undefined : `/global/0x${toServiceAddress(model, map, raw).toString(16)}`;
	};
}

/** Pose la cible de type sur les jetons de l'opérande mémoire que `operandRefs` résout. */
function withTypeTargets(
	tokens: AsmToken[],
	line: GhidraInstruction,
	resolve: (ref: { stack?: number; data?: string }) => string | undefined,
): AsmToken[] {
	if (!line.operandRefs || line.operandRefs.length === 0) return tokens;
	const targets = new Map<number, string>();
	for (const ref of line.operandRefs) {
		const target = resolve(ref);
		if (target !== undefined && !targets.has(ref.op)) targets.set(ref.op, target);
	}
	if (targets.size === 0) return tokens;
	const indexes = memoryOperandIndexes(tokens);
	return tokens.map((token, position) => {
		const operand = indexes[position];
		const target = operand === null || operand === undefined || token.token === "" ? undefined : targets.get(operand);
		return target === undefined ? token : { ...token, target };
	});
}

/**
 * Tables des références en ligne (V5) du modèle Ghidra : chaînes, symboles de
 * données, entrées de fonction. Toutes les adresses sont passées dans **notre**
 * espace (`toServiceAddress`), comme les opérandes.
 */
function inlineRefResolver(model: GhidraModel, map: AddressMap): RefResolver {
	const strings = new Map<number, string>();
	for (const entry of model.strings) {
		const raw = parseHex(entry.address);
		if (raw !== null) strings.set(toServiceAddress(model, map, raw), entry.value);
	}
	const names = new Map<number, string>();
	for (const entry of model.names) {
		const raw = parseHex(entry.address);
		if (raw !== null) names.set(toServiceAddress(model, map, raw), entry.name);
	}
	for (const entry of model.globals) {
		const raw = parseHex(entry.address);
		if (raw !== null && !names.has(toServiceAddress(model, map, raw))) {
			names.set(toServiceAddress(model, map, raw), entry.name);
		}
	}
	const functions = new Map<number, string>();
	for (const candidate of model.functions) {
		const raw = parseHex(candidate.entry);
		if (raw !== null) functions.set(toServiceAddress(model, map, raw), candidate.name);
	}
	return stringRefResolver({ strings, names, functions });
}

/** Contexte de noms pour `tokenizeInstruction`, construit depuis le modèle. */
function asmContext(model: GhidraModel, map: AddressMap): AsmNameContext {
	const names = new Map<number, string>();
	const starts = new Set<number>();
	for (const candidate of model.functions) {
		const raw = parseHex(candidate.entry);
		if (raw === null) continue;
		const address = toServiceAddress(model, map, raw);
		names.set(address, candidate.name);
		starts.add(address);
	}
	return {
		nameAt: (address: number) => names.get(address) ?? null,
		functionAt: (address: number) => (starts.has(address) ? serviceFunctionId(model, address) : null),
		registers: asmDialect(model).registers,
		// Aucune variable n'est éditable par ce chemin : les cibles du C sont
		// posées par `ghidraDecompile` (partie C), pas par la tokenisation asm.
		varTarget: () => null,
	};
}

/** Repli **x86** (modèle sans `flow`) : le flux se lit sur le mnémonique. Un modèle v11 n'y passe jamais. */
function mnemonicKind(mnemonic: string): GhidraFlow {
	const m = mnemonic.toUpperCase();
	if (m.startsWith("CALL")) return "call";
	if (m.startsWith("RET")) return "ret";
	if (/^J/.test(m)) return /^J(N?[EZGLAOBSP]|C)/.test(m) && !m.startsWith("JMP") ? "cjump" : "jump";
	return "other";
}

// ---------------------------------------------------------------------------
// Décompilation à la demande (G2, docs/CONTRACT-decompile.md)
// ---------------------------------------------------------------------------

/** La fonction attend sa décompilation (modèle allégé, pas encore tentée) ? */
export function needsDecompile(model: GhidraModel, fn: GhidraFunction): boolean {
	return model.decompileOnDemand === true && fn.decompiled === false && fn.attempted !== true;
}

/** Avancement de la décompilation : `done === total` pour un export complet. */
export function decompileProgress(model: GhidraModel): { done: number; total: number } {
	const total = model.functions.length;
	if (model.decompileOnDemand !== true) return { done: total, total };
	let pending = 0;
	for (const fn of model.functions) if (needsDecompile(model, fn)) pending += 1;
	return { done: total - pending, total };
}

/** Résultat de l'opération de session `decompile` : l'instantané d'`ApplyEdit` plus `decompiled`. */
export interface GhidraDecompileSnapshot extends GhidraFunctionSnapshot {
	decompiled?: boolean;
}

/** Fusionne un résultat `decompile` dans la fonction du modèle (mémoire). */
export function applyDecompileSnapshot(fn: GhidraFunction, snapshot: GhidraDecompileSnapshot): void {
	fn.name = snapshot.name;
	fn.c = snapshot.c;
	fn.params = snapshot.params;
	fn.locals = snapshot.locals;
	fn.highvars = snapshot.highvars;
	fn.tokens = snapshot.tokens as unknown as GhidraFunction["tokens"];
	fn.warnings = snapshot.warnings ?? [];
	if (snapshot.returnType) fn.returnType = snapshot.returnType;
	if (typeof snapshot.comment === "string") fn.comment = snapshot.comment;
	if (snapshot.signature) fn.signature = snapshot.signature;
	fn.decompiled = snapshot.decompiled !== false;
	fn.attempted = true;
}
