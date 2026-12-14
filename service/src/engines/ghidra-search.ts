/**
 * Recherche multi-modes d'un projet **Ghidra** (bloc G10, `docs/CONTRACT-search.md`) : la **logique pure**, sans
 * Ghidra ni HTTP — validation de la requête et des motifs, parsing des scalaires, recherche dans le C déjà
 * décompilé, conversion des `Hit` Java (adresses Ghidra) en `SearchResult` (adresses du service), pagination par
 * curseur opaque et cache des derniers calculs. La session (`search.*`) est appelée par `service.ts`.
 */
import { ghidraToService } from "./ghidra-types";
import { parseHex, serviceFunctionId, type GhidraModel } from "./ghidra-model";

// ---------------------------------------------------------------- vocabulaire

export const SEARCH_MODES = ["bytes", "instruction", "scalar", "text", "strings"] as const;
export type SearchMode = (typeof SEARCH_MODES)[number];
export const SEARCH_ENCODINGS = ["ascii", "utf8", "utf16"] as const;
export type SearchEncoding = (typeof SEARCH_ENCODINGS)[number];
export const RESULT_KINDS = ["bytes", "instruction", "scalar", "c", "comment", "label", "listing", "string"] as const;
export type ResultKind = (typeof RESULT_KINDS)[number];

export const DEFAULT_LIMIT = 100;
export const MAX_LIMIT = 500;
/** Plafond global de résultats par requête. */
export const GLOBAL_CAP = 5000;
/** Limite demandée à la session : une de plus que le plafond, pour détecter la troncature. */
export const SESSION_LIMIT = GLOBAL_CAP + 1;
export const PREVIEW_LENGTH = 200;
export const CACHE_SIZE = 8;
export const MAX_BYTE_PATTERN = 256;
/** Bornes d'un scalaire : 64 bits, signé ou non signé. */
const SCALAR_MIN = -(1n << 63n);
const SCALAR_MAX = (1n << 64n) - 1n;

/** Statut HTTP des codes d'erreur de la session (`CONTRACT-search.md` §1 et §2). */
export const SEARCH_ERROR_STATUS: Readonly<Record<string, number>> = {
	"invalid-pattern": 400,
	"invalid-regex": 400,
	"invalid-request": 400,
	"invalid-parameter": 400,
	"assembler-unavailable": 422,
};

export type Failure = { ok: false; code: string; message: string; status: number };
const fail = (code: string, message: string, status = 400): Failure => ({ ok: false, code, message, status });

export interface SearchRequest {
	mode: SearchMode;
	query: string;
	regex: boolean;
	base: "hex" | "dec";
	minLength: number;
	encoding: SearchEncoding;
	referencedOnly: boolean;
	limit: number;
	offset: number;
}

export interface SearchResult {
	address: string;
	function: string;
	functionId?: string;
	preview: string;
	kind: ResultKind;
	match?: { start: number; length: number };
	line?: number;
}

// ---------------------------------------------------------------- motifs

/** Même règle et mêmes messages que `validateBytePattern` de `web/src/api/ghidra-search.ts` (motif non vide). */
export function validateBytePattern(query: string): string | null {
	const tokens = query.trim().split(/\s+/).filter(Boolean);
	if (tokens.length === 0) return null;
	for (let index = 0; index < tokens.length; index += 1) {
		const token = tokens[index]!;
		if (token === "??" || /^[0-9a-fA-F]{2}$/.test(token)) continue;
		if (/^[0-9a-fA-F?]+$/.test(token) && token.length % 2 === 1) {
			return `Invalid byte pattern "${query.trim()}": odd number of hex nibbles at token ${index + 1}`;
		}
		return `Invalid byte pattern "${query.trim()}": unexpected token "${token}" at token ${index + 1}`;
	}
	if (tokens.every((token) => token === "??")) return `Invalid byte pattern "${query.trim()}": all wildcards`;
	if (tokens.length > MAX_BYTE_PATTERN) return `Invalid byte pattern "${query.trim()}": longer than ${MAX_BYTE_PATTERN} bytes`;
	return null;
}

/** Une valeur : `0x1f`, `-5`, `-0x10`, ou nombre nu selon `base`. `null` : jeton illisible. */
function parseScalarToken(token: string, base: "hex" | "dec"): bigint | null {
	const match = /^(-?)(0[xX][0-9a-fA-F]+|[0-9a-fA-F]+)$/.exec(token);
	if (!match) return null;
	const digits = match[2]!;
	const negative = match[1] === "-";
	let value: bigint;
	if (/^0[xX]/.test(digits)) value = BigInt(digits);
	else if (base === "hex") value = BigInt(`0x${digits}`);
	else if (/^[0-9]+$/.test(digits)) value = BigInt(digits);
	else return null;
	return negative ? -value : value;
}

export type ScalarParse = { ok: true; lo: string; hi: string } | Failure;

/** `V` ou `A..B` → bornes décimales (BigInteger) pour `search.scalar`. */
export function parseScalarPattern(query: string, base: "hex" | "dec"): ScalarParse {
	const text = query.trim();
	const prefix = `Invalid scalar pattern "${text}"`;
	const split = text.indexOf("..");
	const tokens = split < 0 ? [text] : [text.slice(0, split).trim(), text.slice(split + 2).trim()];
	const values: bigint[] = [];
	for (const token of tokens) {
		const value = token.includes("..") ? null : parseScalarToken(token, base);
		if (value === null) return fail("invalid-pattern", `${prefix}: unexpected token "${token}"`);
		if (value < SCALAR_MIN || value > SCALAR_MAX) return fail("invalid-pattern", `${prefix}: value "${token}" does not fit in 64 bits`);
		values.push(value);
	}
	const lo = values[0]!;
	const hi = values[values.length - 1]!;
	if (lo > hi) return fail("invalid-pattern", `${prefix}: lower bound is greater than upper bound`);
	return { ok: true, lo: lo.toString(), hi: hi.toString() };
}

/** Regex JS d'un motif `text` / `strings` (insensible à la casse, comme la sous-chaîne), ou la raison du refus. */
export function compileRegex(query: string): { ok: true; regex: RegExp } | Failure {
	try {
		return { ok: true, regex: new RegExp(query, "gi") };
	} catch (error) {
		const reason = error instanceof Error ? error.message : String(error);
		return fail("invalid-regex", `Invalid regular expression "${query}": ${reason}`);
	}
}

// ---------------------------------------------------------------- requête

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

/** Curseur opaque : décalage décimal en base64url. */
export const encodeCursor = (offset: number): string => Buffer.from(String(offset), "utf8").toString("base64url");
export function decodeCursor(cursor: string): number | null {
	if (!/^[A-Za-z0-9_-]+$/.test(cursor)) return null;
	const text = Buffer.from(cursor, "base64url").toString("utf8");
	if (!/^(0|[1-9][0-9]*)$/.test(text) || encodeCursor(Number(text)) !== cursor) return null;
	const offset = Number(text);
	return offset <= GLOBAL_CAP ? offset : null;
}

/** Corps JSON → requête validée (`400` sinon). Les motifs `bytes` et `scalar` sont vérifiés ici ; `instruction`, par la session. */
export function parseSearchRequest(body: unknown): { ok: true; request: SearchRequest } | Failure {
	if (!isRecord(body)) return fail("invalid-request", "The body must be a JSON object.");
	const mode = body.mode;
	if (typeof mode !== "string" || !(SEARCH_MODES as readonly string[]).includes(mode)) {
		return fail("invalid-mode", `Invalid mode. Expected one of: ${SEARCH_MODES.join(", ")}.`);
	}
	const searchMode = mode as SearchMode;
	if (typeof body.query !== "string") return fail("invalid-query", "The query must be a string.");
	const query = body.query;
	if (searchMode !== "strings" && query.trim().length === 0) return fail("invalid-query", "The query must not be empty.");

	const flag = (name: "regex" | "referencedOnly"): boolean | Failure => {
		const value = body[name];
		if (value === undefined) return false;
		return typeof value === "boolean" ? value : fail("invalid-parameter", `The ${name} parameter must be a boolean.`);
	};
	const regex = flag("regex");
	if (typeof regex !== "boolean") return regex;
	const referencedOnly = flag("referencedOnly");
	if (typeof referencedOnly !== "boolean") return referencedOnly;

	const base = body.base ?? "hex";
	if (base !== "hex" && base !== "dec") return fail("invalid-parameter", 'The base parameter must be "hex" or "dec".');
	const encoding = body.encoding ?? "ascii";
	if (typeof encoding !== "string" || !(SEARCH_ENCODINGS as readonly string[]).includes(encoding)) {
		return fail("invalid-parameter", `The encoding parameter must be one of: ${SEARCH_ENCODINGS.join(", ")}.`);
	}
	const integer = (name: string, value: unknown, fallback: number, min: number, max: number): number | Failure => {
		if (value === undefined) return fallback;
		if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
			return fail("invalid-parameter", `The ${name} parameter must be an integer between ${min} and ${max}.`);
		}
		return value;
	};
	const minLength = integer("minLength", body.minLength, 4, 1, 4096);
	if (typeof minLength !== "number") return minLength;
	const limit = integer("limit", body.limit, DEFAULT_LIMIT, 1, MAX_LIMIT);
	if (typeof limit !== "number") return limit;

	let offset = 0;
	if (body.cursor !== undefined) {
		const decoded = typeof body.cursor === "string" ? decodeCursor(body.cursor) : null;
		if (decoded === null) return fail("invalid-cursor", "The cursor is not valid.");
		offset = decoded;
	}

	if (searchMode === "bytes") {
		const message = validateBytePattern(query);
		if (message) return fail("invalid-pattern", message);
	}
	if (searchMode === "scalar") {
		const parsed = parseScalarPattern(query, base);
		if (!parsed.ok) return parsed;
	}
	if ((searchMode === "text" || searchMode === "strings") && regex && query.length > 0) {
		const compiled = compileRegex(query);
		if (!compiled.ok) return compiled;
	}
	return { ok: true, request: { mode: searchMode, query, regex, base, minLength, encoding: encoding as SearchEncoding, referencedOnly, limit, offset } };
}

/** Charge utile de l'op de session `search.<mode>` (adresses Ghidra : aucune ici, la recherche n'en prend pas). */
export function sessionPayload(request: SearchRequest): { op: string; payload: Record<string, unknown> } {
	const limit = SESSION_LIMIT;
	switch (request.mode) {
		case "bytes":
			return { op: "search.bytes", payload: { pattern: request.query.trim().split(/\s+/).join(" ").toLowerCase(), limit } };
		case "instruction":
			return { op: "search.instruction", payload: { pattern: request.query.trim(), limit } };
		case "scalar": {
			const bounds = parseScalarPattern(request.query, request.base);
			if (!bounds.ok) throw new Error(bounds.message);
			return { op: "search.scalar", payload: { lo: bounds.lo, hi: bounds.hi, limit } };
		}
		case "strings":
			return {
				op: "search.strings",
				payload: { query: request.query, regex: request.regex, minLength: request.minLength, encoding: request.encoding, referencedOnly: request.referencedOnly, limit },
			};
		case "text":
			return { op: "search.text", payload: { query: request.query, regex: request.regex, scopes: ["comments", "labels", "listing"], limit } };
	}
}

// ---------------------------------------------------------------- résultats

const DEFAULT_KIND: Readonly<Record<SearchMode, ResultKind>> = { bytes: "bytes", instruction: "instruction", scalar: "scalar", strings: "string", text: "listing" };
const KIND_RANK: Readonly<Record<ResultKind, number>> = { c: 0, comment: 1, label: 2, listing: 3, bytes: 0, instruction: 0, scalar: 0, string: 0 };

export interface AddressContext {
	model: GhidraModel;
	/** Base du modèle d'adresses du service. */
	mapBase: number;
	imageBase: number;
}

interface FunctionSpan {
	start: number;
	end: number;
	name: string;
}

/** Fonctions du modèle en adresses du service, triées. */
function functionSpans(context: AddressContext): FunctionSpan[] {
	const spans: FunctionSpan[] = [];
	for (const fn of context.model.functions) {
		const raw = parseHex(fn.entry);
		if (raw === null) continue;
		const start = raw - context.imageBase + context.mapBase;
		spans.push({ start, end: start + Math.max(fn.size, 1) - 1, name: fn.name });
	}
	return spans.sort((a, b) => a.start - b.start);
}

const clip = (text: string): string => (text.length > PREVIEW_LENGTH ? text.slice(0, PREVIEW_LENGTH) : text);

function matchOf(preview: string, start: unknown, length: unknown): { start: number; length: number } | undefined {
	if (typeof start !== "number" || !Number.isInteger(start) || start < 0 || start >= preview.length) return undefined;
	const wanted = typeof length === "number" && Number.isInteger(length) && length > 0 ? length : 0;
	if (wanted === 0) return undefined;
	return { start, length: Math.min(wanted, preview.length - start) };
}

/** `Hit` Java (adresses Ghidra) → `SearchResult` (adresses du service). `null` : hit illisible. */
export function convertHit(hit: unknown, mode: SearchMode, context: AddressContext, spans: FunctionSpan[]): SearchResult | null {
	if (!isRecord(hit) || typeof hit.address !== "string") return null;
	const address = ghidraToService(hit.address, context.imageBase, context.mapBase);
	const value = parseHex(address);
	if (value === null) return null;
	const preview = clip(typeof hit.preview === "string" ? hit.preview : "");
	const kind = typeof hit.kind === "string" && (RESULT_KINDS as readonly string[]).includes(hit.kind) && hit.kind !== "c" ? (hit.kind as ResultKind) : DEFAULT_KIND[mode];
	let name = typeof hit.function === "string" ? hit.function : "";
	let owner: FunctionSpan | undefined;
	if (typeof hit.functionEntry === "string") {
		const entry = parseHex(ghidraToService(hit.functionEntry, context.imageBase, context.mapBase));
		owner = entry === null ? undefined : spans.find((span) => span.start === entry);
	} else {
		owner = spans.find((span) => value >= span.start && value <= span.end);
	}
	if (owner && name === "") name = owner.name;
	const match = matchOf(preview, hit.matchStart, hit.matchLength);
	return {
		address,
		function: name,
		...(owner ? { functionId: serviceFunctionId(context.model, owner.start) } : {}),
		preview,
		kind,
		...(match ? { match } : {}),
	};
}

/** Tous les hits de la session, convertis, triés par adresse (`text` : commentaires, labels, listing, chacun par adresse). */
export function convertHits(hits: unknown, mode: SearchMode, context: AddressContext): SearchResult[] {
	if (!Array.isArray(hits)) return [];
	const spans = functionSpans(context);
	const results: SearchResult[] = [];
	for (const hit of hits) {
		const result = convertHit(hit, mode, context, spans);
		if (result) results.push(result);
	}
	return sortResults(results);
}

const addressValue = (result: SearchResult): number => parseHex(result.address) ?? 0;

/** Tri stable : rang du type (`c` < `comment` < `label` < `listing`), puis adresse, puis ligne. */
export function sortResults(results: SearchResult[]): SearchResult[] {
	return results
		.map((result, index) => ({ result, index }))
		.sort(
			(a, b) =>
				KIND_RANK[a.result.kind] - KIND_RANK[b.result.kind] ||
				addressValue(a.result) - addressValue(b.result) ||
				(a.result.line ?? 0) - (b.result.line ?? 0) ||
				a.index - b.index,
		)
		.map((entry) => entry.result);
}

// ---------------------------------------------------------------- C décompilé

/**
 * Recherche dans le C des fonctions **déjà décompilées** (`model.functions[].c`, comme `searchGhidraModel`) :
 * une ligne = un résultat, `line` 1-based, `match` dans l'extrait. S'arrête à `max` résultats.
 */
export function searchDecompiledC(
	model: GhidraModel,
	mapBase: number,
	request: Pick<SearchRequest, "query" | "regex">,
	max: number,
): SearchResult[] {
	const needle = request.query.toLowerCase();
	let regex: RegExp | null = null;
	if (request.regex) {
		const compiled = compileRegex(request.query);
		if (!compiled.ok) return [];
		regex = compiled.regex;
	}
	const entries: Array<{ address: number; name: string; c: string }> = [];
	for (const fn of model.functions) {
		if (!fn.c) continue;
		const raw = parseHex(fn.entry);
		if (raw === null) continue;
		entries.push({ address: raw - (parseHex(model.imageBase) ?? 0) + mapBase, name: fn.name, c: fn.c });
	}
	entries.sort((a, b) => a.address - b.address);
	const results: SearchResult[] = [];
	for (const entry of entries) {
		const lines = entry.c.split("\n");
		for (let index = 0; index < lines.length; index += 1) {
			const body = (lines[index] ?? "").trimStart();
			const found = regex ? firstRegexMatch(regex, body) : substringMatch(body, needle);
			if (!found) continue;
			if (results.length >= max) return results;
			const preview = clip(body.trimEnd());
			const match = found.start < preview.length ? { start: found.start, length: Math.min(found.length, preview.length - found.start) } : undefined;
			results.push({
				address: `0x${entry.address.toString(16)}`,
				function: entry.name,
				functionId: serviceFunctionId(model, entry.address),
				preview,
				kind: "c",
				...(match ? { match } : {}),
				line: index + 1,
			});
		}
	}
	return results;
}

function substringMatch(line: string, needle: string): { start: number; length: number } | null {
	if (needle.length === 0) return null;
	const start = line.toLowerCase().indexOf(needle);
	return start < 0 ? null : { start, length: needle.length };
}

/** Première correspondance non vide (une regex qui accepte le vide ne « trouve » pas toutes les lignes). */
function firstRegexMatch(regex: RegExp, line: string): { start: number; length: number } | null {
	regex.lastIndex = 0;
	for (let guard = 0; guard <= line.length; guard += 1) {
		const found = regex.exec(line);
		if (!found) return null;
		if (found[0].length > 0) return { start: found.index, length: found[0].length };
		regex.lastIndex = found.index + 1;
	}
	return null;
}

// ---------------------------------------------------------------- calcul complet, cache, page

/** Liste complète d'un calcul (déjà plafonnée à `GLOBAL_CAP`). */
export interface SearchComputation {
	results: SearchResult[];
	/** Plafond global atteint : des résultats ont été écartés. */
	capped: boolean;
}

/** Fusionne ce que la session a rendu (+ le C pour `text`), ordonne, plafonne. */
export function finishComputation(results: SearchResult[], sessionTruncated: boolean): SearchComputation {
	const ordered = sortResults(results);
	return { results: ordered.slice(0, GLOBAL_CAP), capped: sessionTruncated || ordered.length > GLOBAL_CAP };
}

export interface SearchPage {
	results: SearchResult[];
	truncated: boolean;
	nextCursor?: string;
	total: number;
}

/** Tranche `[offset, offset+limit)` de la liste complète. `null` : le curseur dépasse la liste. */
export function pageOf(computation: SearchComputation, offset: number, limit: number): SearchPage | null {
	const total = computation.results.length;
	if (offset > total) return null;
	const end = offset + limit;
	const hasNext = end < total;
	return {
		results: computation.results.slice(offset, end),
		truncated: hasNext || computation.capped,
		...(hasNext ? { nextCursor: encodeCursor(end) } : {}),
		total,
	};
}

/** Clé de cache : projet + epoch (+ avancement de la décompilation pour `text`) + requête sans `limit` ni `cursor`. */
export function cacheKey(projectId: string, epoch: number, request: SearchRequest, decompiledDone: number): string {
	const { mode, query, regex, base, minLength, encoding, referencedOnly } = request;
	return JSON.stringify([projectId, epoch, mode === "text" ? decompiledDone : 0, mode, query, regex, base, minLength, encoding, referencedOnly]);
}

/** Les `CACHE_SIZE` derniers calculs (le plus récemment utilisé survit). */
export class SearchCache {
	readonly #entries = new Map<string, SearchComputation>();

	get(key: string): SearchComputation | undefined {
		const value = this.#entries.get(key);
		if (value === undefined) return undefined;
		this.#entries.delete(key);
		this.#entries.set(key, value);
		return value;
	}

	set(key: string, value: SearchComputation): void {
		this.#entries.delete(key);
		this.#entries.set(key, value);
		while (this.#entries.size > CACHE_SIZE) this.#entries.delete(this.#entries.keys().next().value as string);
	}

	get size(): number {
		return this.#entries.size;
	}
}
