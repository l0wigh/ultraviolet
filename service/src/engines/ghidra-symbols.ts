/**
 * Symboles, commentaires, bookmarks et références d'un projet **Ghidra** (bloc G9,
 * `docs/CONTRACT-symbols.md`) : la **logique pure**, sans Ghidra ni HTTP — validation des requêtes, plan
 * d'appel à la session (`symbols.*`), cibles et libellés de journal, rejeu undo/redo (`symbols.restore`),
 * conversion des adresses Ghidra → service, superposition des commentaires sur les lignes d'ASM.
 *
 * Le service n'interprète jamais `before` / `after` renvoyés par la session : ce sont des textes opaques,
 * stockés tels quels au journal et rendus tels quels à `symbols.restore` (même schéma que G8).
 */
import { validateComment } from "../edits";

// ---------------------------------------------------------------- vocabulaire

export const COMMENT_KINDS = ["eol", "pre", "post", "plate", "repeatable"] as const;
export type CommentKind = (typeof COMMENT_KINDS)[number];

export const BOOKMARK_TYPES = ["Note", "Warning", "Error", "Analysis", "Info"] as const;
export type BookmarkType = (typeof BOOKMARK_TYPES)[number];
/** Types qu'Ultraviolet sait poser (les autres sont créés par Ghidra, en lecture seule). */
export const WRITABLE_BOOKMARK_TYPES = ["Note", "Warning", "Error"] as const;

export const REFERENCE_TYPES = ["data", "call", "jump"] as const;
export type ReferenceType = (typeof REFERENCE_TYPES)[number];

/** Actions de journal propres au bloc G9 (les labels réutilisent `rename-flag` / `rename-global`). */
export type SymbolsAction =
	| "create-name"
	| "delete-name"
	| "bookmark-add"
	| "bookmark-delete"
	| "reference-add"
	| "reference-delete";
export const SYMBOLS_ACTIONS: readonly SymbolsAction[] = [
	"create-name",
	"delete-name",
	"bookmark-add",
	"bookmark-delete",
	"reference-add",
	"reference-delete",
];
export type LabelAction = "create-name" | "rename-flag" | "rename-global" | "delete-name";
export const LABEL_ACTIONS: readonly LabelAction[] = ["create-name", "rename-flag", "rename-global", "delete-name"];

export const isSymbolsAction = (action: unknown): action is SymbolsAction =>
	typeof action === "string" && (SYMBOLS_ACTIONS as readonly string[]).includes(action);
export const isLabelAction = (action: unknown): action is LabelAction =>
	typeof action === "string" && (LABEL_ACTIONS as readonly string[]).includes(action);

/** Une entrée de journal rejouée par `symbols.restore` : labels, commentaires d'**adresse**, bookmarks, références. */
export function isSymbolsEntry(entry: { action: string; target: string }): boolean {
	if (isSymbolsAction(entry.action)) return true;
	if (entry.action === "rename-flag" || entry.action === "rename-global") return /^\/address\//.test(entry.target);
	return entry.action === "comment" && /^\/address\//.test(entry.target);
}

/** Statut HTTP de chaque code d'erreur de la session (`CONTRACT-symbols.md` §2). */
export const SYMBOLS_ERROR_STATUS: Readonly<Record<string, number>> = {
	"invalid-request": 400,
	"invalid-address": 400,
	"invalid-name": 400,
	"invalid-kind": 400,
	"invalid-type": 400,
	"invalid-reference": 400,
	"invalid-comment": 400,
	"label-not-found": 404,
	"bookmark-not-found": 404,
	"reference-not-found": 404,
	"name-conflict": 409,
	"label-exists": 409,
	"reference-exists": 409,
	"address-not-mapped": 422,
	"cannot-delete": 422,
	"bookmark-read-only": 422,
	"not-manual": 422,
};

export type Failure = { ok: false; code: string; message: string; status: number };
const fail = (code: string, message: string, status = SYMBOLS_ERROR_STATUS[code] ?? 400): Failure => ({ ok: false, code, message, status });

// ---------------------------------------------------------------- types de la session

export type TreeKind = "global" | "namespace" | "class" | "function" | "method" | "label";
export interface TreeNode {
	kind: TreeKind;
	name: string;
	address?: string;
	count?: number;
	children?: TreeNode[];
}
export interface CommentEntry {
	address: string;
	eol?: string;
	pre?: string;
	post?: string;
	plate?: string;
	repeatable?: string;
}
export interface Bookmark {
	id: string;
	type: BookmarkType;
	category: string;
	address: string;
	comment: string;
	readOnly: boolean;
}
export interface Reference {
	from: string;
	to: string;
	type: ReferenceType;
	operandIndex: number;
	source: "auto" | "manual";
}

// ---------------------------------------------------------------- adresses

const HEX_ADDRESS = /^0x[0-9a-fA-F]+$/;
export const hexOf = (value: number): string => `0x${value.toString(16)}`;

/** `0x401234` → nombre ; `null` si ce n'est pas une adresse hexadécimale. */
export function parseHexAddress(value: unknown): number | null {
	if (typeof value !== "string" || !HEX_ADDRESS.test(value.trim())) return null;
	const parsed = Number.parseInt(value.trim().slice(2), 16);
	return Number.isFinite(parsed) ? parsed : null;
}

/** Normalise une adresse (`0X401234`, zéros de tête…) en `0x401234`. */
export const normalizeAddress = (value: string): string => {
	const parsed = parseHexAddress(value);
	return parsed === null ? value : hexOf(parsed);
};

// ---------------------------------------------------------------- labels

const LABEL_NAME = /^[A-Za-z_.$][\w.$@?]*$/;

export function validateLabelName(value: unknown): { ok: true } | Failure {
	if (typeof value !== "string" || value.length === 0) return fail("invalid-name", "A label name is required.");
	if (value.length > 256) return fail("invalid-name", "A label name is at most 256 characters long.");
	if (!LABEL_NAME.test(value)) {
		return fail("invalid-name", `"${value}" is not a valid label name (letters, digits, "_", ".", "$", "@" and "?"; no leading digit).`);
	}
	return { ok: true };
}

/** `/address/0x401234` (ou `/global/0x401234` pour une globale) → adresse du service normalisée. */
export function parseLabelTarget(target: string): string | null {
	const match = /^\/(?:address|global)\/(0x[0-9a-fA-F]+)$/.exec(target);
	return match ? normalizeAddress(match[1]!) : null;
}

export interface SessionPlan {
	op: string;
	payload: Record<string, unknown>;
	/** Adresse du service visée (cible du journal, fonction à invalider). */
	address: string;
}

/** Plan d'un label : `create-name`, `rename-flag` / `rename-global`, `delete-name`. */
export function buildLabelPlan(
	action: LabelAction,
	target: string,
	value: string,
	toGhidra: (address: string) => string | null,
): ({ ok: true } & SessionPlan) | Failure {
	const address = parseLabelTarget(target);
	if (address === null) return fail("unsupported-target", `"${target}" is not an /address/0x… target.`, 422);
	const ghidra = toGhidra(address);
	if (ghidra === null) return fail("invalid-address", `"${address}" is not an address.`);
	if (action === "delete-name") return { ok: true, op: "symbols.labelDelete", payload: { address: ghidra }, address };
	const valid = validateLabelName(value);
	if (!valid.ok) return valid;
	return {
		ok: true,
		op: action === "create-name" ? "symbols.labelCreate" : "symbols.labelRename",
		payload: { address: ghidra, name: value },
		address,
	};
}

interface LabelState {
	name: string;
	primary?: boolean;
}
/** Labels d'un état `{"labels":[…]}` de la session (`[]` si le texte n'est pas ce JSON : il reste opaque). */
export function labelsOf(state: string | null): LabelState[] {
	if (!state) return [];
	try {
		const parsed = JSON.parse(state) as { labels?: unknown };
		return Array.isArray(parsed.labels)
			? (parsed.labels as unknown[]).filter((entry): entry is LabelState => typeof entry === "object" && entry !== null && typeof (entry as LabelState).name === "string")
			: [];
	} catch {
		return [];
	}
}
const primaryName = (state: string | null): string | null => {
	const labels = labelsOf(state);
	return (labels.find((label) => label.primary) ?? labels[0])?.name ?? null;
};

/** Libellé de journal d'un label : `Create label foo`, `Rename label a to b`, `Delete label foo`. */
export function labelEditLabel(action: LabelAction, outcome: { before: string; after: string; name: string }): string {
	if (action === "create-name") return `Create label ${outcome.name}`;
	if (action === "delete-name") return `Delete label ${outcome.name}`;
	const previous = primaryName(outcome.before);
	return previous === null ? `Rename label to ${outcome.name}` : `Rename label ${previous} to ${outcome.name}`;
}

// ---------------------------------------------------------------- commentaires

/** `undefined` → `eol` ; valeur inconnue → `null` (`400 invalid-kind`). */
export function parseCommentKind(raw: unknown): CommentKind | null {
	if (raw === undefined || raw === null || raw === "") return "eol";
	return typeof raw === "string" && (COMMENT_KINDS as readonly string[]).includes(raw) ? (raw as CommentKind) : null;
}

/** Cible de journal d'un commentaire : `/address/0x…` pour `eol`, `/address/0x…/comment/<kind>` sinon. */
export const commentTarget = (address: string, kind: CommentKind): string =>
	kind === "eol" ? `/address/${address}` : `/address/${address}/comment/${kind}`;

export function parseCommentTarget(target: string): { address: string; kind: CommentKind } | null {
	const match = /^\/address\/(0x[0-9a-fA-F]+)(?:\/comment\/(eol|pre|post|plate|repeatable))?$/.exec(target);
	return match ? { address: normalizeAddress(match[1]!), kind: (match[2] ?? "eol") as CommentKind } : null;
}

export const commentLabel = (kind: CommentKind, address: string): string => `Comment (${kind}) at ${address}`;

export function buildCommentPlan(
	target: string,
	value: string,
	kind: CommentKind,
	toGhidra: (address: string) => string | null,
): ({ ok: true; kind: CommentKind } & SessionPlan) | Failure {
	const parsed = parseCommentTarget(target);
	if (parsed === null) return fail("unsupported-target", `"${target}" is not an /address/0x… target.`, 422);
	const valid = validateComment(value);
	if (!valid.ok) return fail(valid.code, valid.message, 400);
	const ghidra = toGhidra(parsed.address);
	if (ghidra === null) return fail("invalid-address", `"${parsed.address}" is not an address.`);
	return { ok: true, kind, op: "symbols.comment", payload: { address: ghidra, kind, text: value }, address: parsed.address };
}

// ---------------------------------------------------------------- bookmarks

/** Corps de `POST /api/uv/bookmarks` ; `resolve` : adresse hex ou nom de symbole connu → adresse du service. */
export function parseBookmarkRequest(
	body: Record<string, unknown>,
	resolve: (text: string) => number | null,
): { ok: true; address: string; type: BookmarkType; category: string; comment: string } | Failure {
	const type = body.type;
	if (typeof type !== "string" || !(WRITABLE_BOOKMARK_TYPES as readonly string[]).includes(type)) {
		return fail("invalid-type", `The bookmark type must be one of ${WRITABLE_BOOKMARK_TYPES.join(", ")}.`);
	}
	const category = body.category === undefined || body.category === null ? type : body.category;
	if (typeof category !== "string") return fail("invalid-request", "The category must be a string.");
	const comment = body.comment === undefined || body.comment === null ? "" : body.comment;
	if (typeof comment !== "string") return fail("invalid-request", "The comment must be a string.");
	const valid = validateComment(comment);
	if (!valid.ok) return fail(valid.code, valid.message, 400);
	const raw = body.address;
	const resolved = typeof raw === "string" ? resolve(raw.trim()) : null;
	if (resolved === null) return fail("invalid-address", `Invalid address "${String(raw)}": expected hex address or known symbol.`);
	return { ok: true, address: hexOf(resolved), type: type as BookmarkType, category: category.length > 0 ? category : type, comment };
}

export const bookmarkTarget = (address: string): string => `/bookmark/${address}`;
export const bookmarkAddLabel = (type: string, address: string): string => `Add bookmark ${type} at ${address}`;
export const bookmarkDeleteLabel = (type: string, address: string): string => `Remove bookmark ${type} at ${address}`;

/** `type` et `catégorie` d'un état de signet `{"address","type","category","comment"}` (`""` → `null`). */
export function bookmarkKey(state: string | null): { address?: string; type: string; category: string } | null {
	if (!state) return null;
	try {
		const parsed = JSON.parse(state) as { address?: unknown; type?: unknown; category?: unknown };
		if (typeof parsed.type !== "string") return null;
		return {
			type: parsed.type,
			category: typeof parsed.category === "string" ? parsed.category : parsed.type,
			...(typeof parsed.address === "string" ? { address: parsed.address } : {}),
		};
	} catch {
		return null;
	}
}

export function parseBookmarkQuery(params: URLSearchParams): { ok: true; type?: BookmarkType; category?: string } | Failure {
	const type = params.get("type");
	if (type !== null && type !== "" && !(BOOKMARK_TYPES as readonly string[]).includes(type)) {
		return fail("invalid-type", `The bookmark type must be one of ${BOOKMARK_TYPES.join(", ")}.`);
	}
	const category = params.get("category");
	return {
		ok: true,
		...(type ? { type: type as BookmarkType } : {}),
		...(category ? { category } : {}),
	};
}

/** Bookmarks triés (adresse croissante, puis type) et filtrés ; `counts` porte sur la liste **non filtrée**. */
export function bookmarkListing(
	all: Bookmark[],
	filter: { type?: BookmarkType; category?: string },
): { bookmarks: Bookmark[]; counts: Record<BookmarkType, number> } {
	const counts = Object.fromEntries(BOOKMARK_TYPES.map((type) => [type, 0])) as Record<BookmarkType, number>;
	for (const bookmark of all) if (bookmark.type in counts) counts[bookmark.type] += 1;
	const rank = (type: string) => BOOKMARK_TYPES.indexOf(type as BookmarkType);
	const bookmarks = all
		.filter((bookmark) => (filter.type === undefined || bookmark.type === filter.type) && (filter.category === undefined || bookmark.category === filter.category))
		.sort((a, b) => (parseHexAddress(a.address) ?? 0) - (parseHexAddress(b.address) ?? 0) || rank(a.type) - rank(b.type) || a.id.localeCompare(b.id));
	return { bookmarks, counts };
}

// ---------------------------------------------------------------- références

function operandOf(raw: unknown): number | null {
	if (typeof raw === "string" && /^-?\d+$/.test(raw.trim())) return Number.parseInt(raw.trim(), 10);
	return typeof raw === "number" && Number.isInteger(raw) ? raw : null;
}

/** Corps de `POST /api/uv/references` (ou requête du `DELETE`, sans `type`). */
export function parseReferenceRequest(
	input: { from?: unknown; to?: unknown; type?: unknown; operandIndex?: unknown },
	resolve: (text: string) => number | null,
	withType: boolean,
): { ok: true; from: string; to: string; type: ReferenceType | null; operandIndex: number } | Failure {
	let type: ReferenceType | null = null;
	if (withType) {
		if (typeof input.type !== "string" || !(REFERENCE_TYPES as readonly string[]).includes(input.type)) {
			return fail("invalid-type", `The reference type must be one of ${REFERENCE_TYPES.join(", ")}.`);
		}
		type = input.type as ReferenceType;
	}
	const operandIndex = operandOf(input.operandIndex);
	if (operandIndex === null || operandIndex < -1) return fail("invalid-reference", "operandIndex must be an integer >= -1.");
	const from = typeof input.from === "string" ? resolve(input.from.trim()) : null;
	if (from === null) return fail("invalid-address", `Invalid address "${String(input.from)}": expected hex address or known symbol.`);
	const to = typeof input.to === "string" ? resolve(input.to.trim()) : null;
	if (to === null) return fail("invalid-address", `Invalid address "${String(input.to)}": expected hex address or known symbol.`);
	return { ok: true, from: hexOf(from), to: hexOf(to), type, operandIndex };
}

export const referenceTarget = (from: string, to: string, operandIndex: number): string => `/reference/${from}/${to}/${operandIndex}`;
export const referenceAddLabel = (type: string, from: string, to: string): string => `Add ${type} reference ${from} → ${to}`;
export const referenceDeleteLabel = (type: string, from: string, to: string): string => `Remove ${type} reference ${from} → ${to}`;
export function parseReferenceTarget(target: string): { from: string; to: string; operandIndex: number } | null {
	const match = /^\/reference\/(0x[0-9a-fA-F]+)\/(0x[0-9a-fA-F]+)\/(-?\d+)$/.exec(target);
	return match ? { from: normalizeAddress(match[1]!), to: normalizeAddress(match[2]!), operandIndex: Number.parseInt(match[3]!, 10) } : null;
}

// ---------------------------------------------------------------- réponses de la session

/** `before` / `after` : texte opaque ; un objet est sérialisé (jamais interprété). */
function side(value: unknown): string | null {
	if (typeof value === "string") return value;
	if (value === undefined || value === null) return null;
	return JSON.stringify(value);
}

export function parseOutcome(body: Record<string, unknown>): { before: string; after: string } | null {
	const before = side(body.before);
	const after = side(body.after);
	return before === null || after === null ? null : { before, after };
}

// ---------------------------------------------------------------- rejeu

export interface SymbolsReplay {
	/** Adresse du service à convertir en adresse Ghidra (charge `address`). */
	address: string;
	/** Charge de `symbols.restore` hors `address` (le service y met l'adresse Ghidra). */
	payload: Record<string, unknown>;
	/** Adresse du service dont le C change (commentaire) ; labels et références : tout le projet. */
	scope: "label" | "comment" | "bookmark" | "reference";
	/** Adresse du service à convertir en charge `to` (références). */
	to?: string;
}

/** Plan de `symbols.restore` pour annuler (`before`) ou rétablir (`after`) une entrée. `null` : entrée illisible. */
export function symbolsReplayPlan(
	entry: { action: string; target: string; before: string | null; after: string | null },
	direction: "undo" | "redo",
): SymbolsReplay | null {
	const state = direction === "undo" ? entry.before : entry.after;
	if (typeof state !== "string") return null;
	if (isSymbolsAction(entry.action) && entry.action.startsWith("bookmark-")) {
		const address = /^\/bookmark\/(0x[0-9a-fA-F]+)$/.exec(entry.target)?.[1];
		const key = bookmarkKey(entry.before) ?? bookmarkKey(entry.after);
		if (!address || !key) return null;
		return { address: normalizeAddress(address), scope: "bookmark", payload: { kind: "bookmark", type: key.type, category: key.category, state } };
	}
	if (isSymbolsAction(entry.action) && entry.action.startsWith("reference-")) {
		const parsed = parseReferenceTarget(entry.target);
		if (!parsed) return null;
		return { address: parsed.from, to: parsed.to, scope: "reference", payload: { kind: "reference", operandIndex: parsed.operandIndex, state } };
	}
	if (entry.action === "comment") {
		const parsed = parseCommentTarget(entry.target);
		if (!parsed) return null;
		return { address: parsed.address, scope: "comment", payload: { kind: "comment", commentKind: parsed.kind, state } };
	}
	const address = parseLabelTarget(entry.target);
	if (address === null) return null;
	return { address, scope: "label", payload: { kind: "label", state } };
}

// ---------------------------------------------------------------- conversion des adresses de la session

/** Arbre de la session → adresses du service (les nœuds sans adresse restent tels quels). */
export function convertTree(node: TreeNode, toService: (ghidra: string) => string): TreeNode {
	return {
		...node,
		...(node.address === undefined ? {} : { address: toService(node.address) }),
		...(node.children === undefined ? {} : { children: node.children.map((child) => convertTree(child, toService)) }),
	};
}

export function readTree(body: Record<string, unknown>): { root: TreeNode; truncated: boolean } | null {
	const root = body.root;
	if (typeof root !== "object" || root === null || typeof (root as TreeNode).name !== "string") return null;
	return { root: root as TreeNode, truncated: body.truncated === true };
}

export function readBookmark(value: unknown): Bookmark | null {
	if (typeof value !== "object" || value === null) return null;
	const record = value as Record<string, unknown>;
	if (typeof record.id !== "string" || typeof record.address !== "string" || typeof record.type !== "string") return null;
	return {
		id: record.id,
		type: record.type as BookmarkType,
		category: typeof record.category === "string" ? record.category : record.type,
		address: record.address,
		comment: typeof record.comment === "string" ? record.comment : "",
		readOnly: record.readOnly === true,
	};
}

export function readReference(value: unknown): Reference | null {
	if (typeof value !== "object" || value === null) return null;
	const record = value as Record<string, unknown>;
	if (typeof record.from !== "string" || typeof record.to !== "string") return null;
	return {
		from: record.from,
		to: record.to,
		type: (REFERENCE_TYPES as readonly string[]).includes(String(record.type)) ? (record.type as ReferenceType) : "data",
		operandIndex: typeof record.operandIndex === "number" ? record.operandIndex : -1,
		source: record.source === "auto" ? "auto" : "manual",
	};
}

export function readComments(body: Record<string, unknown> | null): CommentEntry[] | null {
	if (body === null || !Array.isArray(body.comments)) return null;
	return (body.comments as unknown[]).filter(
		(entry): entry is CommentEntry => typeof entry === "object" && entry !== null && typeof (entry as CommentEntry).address === "string",
	);
}

// ---------------------------------------------------------------- superposition des commentaires

export interface LineComments {
	comments?: Partial<Record<CommentKind, string>>;
	repeatedFrom?: Array<{ address: string; text: string }>;
	/** `comments.eol`, pour le champ existant `comment`. */
	comment?: string;
}

/** Adresses `0x…` citées par un texte d'instruction (opérandes, cible). */
export function referencedAddresses(text: string): number[] {
	const found: number[] = [];
	for (const match of text.matchAll(/0x([0-9a-fA-F]+)/g)) {
		const value = Number.parseInt(match[1]!, 16);
		if (Number.isFinite(value) && !found.includes(value)) found.push(value);
	}
	return found;
}

/** Plage `symbols.comments` pour des lignes : de la première adresse à la dernière (cibles citées comprises, si le tout reste raisonnable). */
const MAX_HULL = 0x1000000;
export function commentRange(lines: Array<{ address: number; referenced: number[] }>): { from: number; to: number } | null {
	if (lines.length === 0) return null;
	let from = Number.POSITIVE_INFINITY;
	let to = Number.NEGATIVE_INFINITY;
	for (const line of lines) {
		from = Math.min(from, line.address);
		to = Math.max(to, line.address);
	}
	let hullFrom = from;
	let hullTo = to;
	for (const line of lines) {
		for (const address of line.referenced) {
			hullFrom = Math.min(hullFrom, address);
			hullTo = Math.max(hullTo, address);
		}
	}
	return hullTo - hullFrom <= MAX_HULL ? { from: hullFrom, to: hullTo } : { from, to };
}

/**
 * Champs `comments` / `repeatedFrom` / `comment` de chaque ligne (clé : adresse du service). Les cinq champs restent
 * distincts ; `repeatedFrom` liste les commentaires **repeatable** des adresses que la ligne cite (hors la sienne).
 */
export function overlayComments(
	lines: Array<{ address: number; referenced: number[] }>,
	entries: CommentEntry[],
): Map<number, LineComments> {
	const byAddress = new Map<number, CommentEntry>();
	for (const entry of entries) {
		const address = parseHexAddress(entry.address);
		if (address !== null) byAddress.set(address, entry);
	}
	const out = new Map<number, LineComments>();
	for (const line of lines) {
		const own = byAddress.get(line.address);
		const comments: Partial<Record<CommentKind, string>> = {};
		if (own) for (const kind of COMMENT_KINDS) if (typeof own[kind] === "string" && own[kind]!.length > 0) comments[kind] = own[kind]!;
		const repeatedFrom: Array<{ address: string; text: string }> = [];
		for (const address of line.referenced) {
			if (address === line.address) continue;
			const text = byAddress.get(address)?.repeatable;
			if (typeof text === "string" && text.length > 0) repeatedFrom.push({ address: hexOf(address), text });
		}
		const result: LineComments = {};
		if (Object.keys(comments).length > 0) {
			result.comments = comments;
			if (comments.eol !== undefined) result.comment = comments.eol;
		}
		if (repeatedFrom.length > 0) result.repeatedFrom = repeatedFrom;
		if (result.comments || result.repeatedFrom) out.set(line.address, result);
	}
	return out;
}

/** Entrées de `symbols.comments` converties en adresses du service. */
export function commentsToService(entries: CommentEntry[], toService: (ghidra: string) => string): CommentEntry[] {
	return entries.map((entry) => ({ ...entry, address: toService(entry.address) }));
}
