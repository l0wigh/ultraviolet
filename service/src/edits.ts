/**
 * Édition du modèle référence : traduction d'une intention (« renommer cette
 * cible », « commenter cette cible ») en diff `apply-diff`, et historique
 * annuler/rétablir.
 *
 * Tout ce que fait ce module a été établi par essais réels sur le daemon
 * (voir docs/EDIT-NOTES.md) : les chemins du modèle, la présence obligatoire de
 * la clé `Remove` (chaîne vide = valeur absente) et le segment `Kind::` des
 * définitions de type ne sont pas devinables.
 */
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { buildTypeObject, formatTypeObject, parseTypeExpression, type TypeObject } from "./model-types";
import { dirname, join } from "node:path";
import type { DecompilerAction } from "./engines/ghidra-decompiler";
import type { FunctionAction } from "./engines/ghidra-function";
import type { SymbolsAction } from "./engines/ghidra-symbols";
import type { TypeAction } from "./engines/ghidra-types";

export type EditAction =
	| "rename"
	| "comment"
	| "retype"
	| "signature"
	// Opérations structurelles (contrat `docs/CONTRACT-structure.md`).
	| "create-function"
	| "delete-function"
	| "disassemble"
	| "undefine"
	| "define-data"
	| "define-string"
	// Interne : rétablit un état d'unité pour l'undo/redo.
	| "restore"
	// Data Type Manager ghidra (`docs/CONTRACT-types.md`, bloc G6).
	| TypeAction
	// Attributs de fonction et frame de pile ghidra (`docs/CONTRACT-function-attrs.md`, bloc G7).
	| FunctionAction
	// Décompileur avancé ghidra (`docs/CONTRACT-decompiler-advanced.md`, bloc G8).
	| DecompilerAction
	// Symboles ghidra (`docs/CONTRACT-symbols.md`, bloc G9) : labels (`rename-flag` / `rename-global` ghidra aussi), bookmarks, références.
	| SymbolsAction
	| "rename-flag"
	| "rename-global"
	// Scripts Ghidra (`docs/CONTRACT-scripts.md`, bloc G12) : un run qui a modifié le programme = une entrée.
	| "script-run";

/** Entrée d'historique (docs/CONTRACT-edit.md). */
export interface Edit {
	id: string;
	action: EditAction;
	target: string;
	label: string;
	before: string | null;
	after: string | null;
	at: string;
}

export interface EditState {
	epoch: number;
	undo: Edit[];
	redo: Edit[];
	canUndo: boolean;
	canRedo: boolean;
}

export interface EditHistory {
	undo: Edit[];
	redo: Edit[];
}

// ---------------------------------------------------------------- validation

/** Mots-clés C (C89 → C11) : un nom de fonction ou d'argument ne peut pas en être un. */
const C_KEYWORDS = new Set([
	"auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum",
	"extern", "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict", "return",
	"short", "signed", "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void",
	"volatile", "while", "_Alignas", "_Alignof", "_Atomic", "_Bool", "_Complex", "_Generic",
	"_Imaginary", "_Noreturn", "_Static_assert", "_Thread_local",
]);

export const NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;
export const MAX_NAME_LENGTH = 128;
export const MAX_COMMENT_LENGTH = 2000;

export type ValidationResult = { ok: true } | { ok: false; code: string; message: string };

export function validateRename(value: unknown): ValidationResult {
	if (typeof value !== "string") {
		return { ok: false, code: "invalid-name", message: "The new name must be a string." };
	}
	if (value.length === 0 || value.length > MAX_NAME_LENGTH) {
		return {
			ok: false,
			code: "invalid-name",
			message: `The new name must be 1 to ${MAX_NAME_LENGTH} characters long.`,
		};
	}
	if (!NAME_PATTERN.test(value)) {
		return {
			ok: false,
			code: "invalid-name",
			message: "The new name must be a valid C identifier (letters, digits and underscores, not starting with a digit).",
		};
	}
	if (C_KEYWORDS.has(value)) {
		return { ok: false, code: "invalid-name", message: `"${value}" is a C keyword and cannot be used as a name.` };
	}
	return { ok: true };
}

export function validateComment(value: unknown): ValidationResult {
	if (typeof value !== "string") {
		return { ok: false, code: "invalid-comment", message: "The comment must be a string." };
	}
	// On compte les points de code, pas les octets : une limite en octets
	// rejetterait un commentaire accentué plus tôt que l'interface ne l'annonce.
	if (value.length > MAX_COMMENT_LENGTH) {
		return {
			ok: false,
			code: "invalid-comment",
			message: `The comment must be at most ${MAX_COMMENT_LENGTH} characters long.`,
		};
	}
	if (value.includes("\u0000")) {
		return { ok: false, code: "invalid-comment", message: "The comment must not contain NUL characters." };
	}
	return { ok: true };
}

// ------------------------------------------------------------------- YAML

/**
 * Sous-ensemble YAML suffisant pour le modèle référence : mappings, séquences,
 * scalaires simples et chaînes entre guillemets. Le modèle est produit par le
 * moteur, toujours indenté de 2 espaces, sans ancres ni types exotiques.
 */
type YamlValue = string | YamlValue[] | { [key: string]: YamlValue };

const unquote = (raw: string): string => {
	const text = raw.trim();
	if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) {
		try {
			return JSON.parse(text.replace(/\\\//g, "/")) as string;
		} catch {
			return text.slice(1, -1);
		}
	}
	if (text.length >= 2 && text.startsWith("'") && text.endsWith("'")) {
		return text.slice(1, -1).replace(/''/g, "'");
	}
	return text;
};

const isScalar = (line: string): boolean => !/^\s*(-\s|[\w"]+\s*:)/.test(line);

export function parseYaml(text: string): YamlValue {
	interface Line {
		indent: number;
		text: string;
	}

	const lines: Line[] = [];
	for (const raw of text.split("\n")) {
		const trimmed = raw.trim();
		if (!trimmed || trimmed.startsWith("#") || trimmed === "---" || trimmed === "...") continue;
		lines.push({ indent: raw.length - raw.trimStart().length, text: trimmed });
	}

	/** Une clé YAML ne commence jamais par un guillemet (sinon c'est un scalaire). */
	const isKeyLine = (body: string): boolean => /^[A-Za-z_][A-Za-z0-9_-]*\s*:/.test(body);

	const splitKey = (body: string): { key: string; rest: string } => {
		const colon = body.indexOf(":");
		return { key: body.slice(0, colon).trim(), rest: body.slice(colon + 1).trim() };
	};

	const parseBlock = (index: number, depth: number): { value: YamlValue; next: number } => {
		const first = lines[index];
		if (first && first.indent === depth && first.text.startsWith("- ")) return parseSequence(index, depth);
		return parseMapping(index, depth);
	};

	const parseMapping = (index: number, depth: number): { value: { [key: string]: YamlValue }; next: number } => {
		const map: { [key: string]: YamlValue } = {};
		let cursor = index;
		while (cursor < lines.length) {
			const line = lines[cursor]!;
			if (line.indent !== depth || line.text.startsWith("- ") || !isKeyLine(line.text)) break;
			const { key, rest } = splitKey(line.text);
			cursor += 1;
			if (rest) {
				map[key] = unquote(rest);
				continue;
			}
			if (cursor < lines.length && lines[cursor]!.indent > depth) {
				const child = parseBlock(cursor, lines[cursor]!.indent);
				map[key] = child.value;
				cursor = child.next;
			} else {
				map[key] = "";
			}
		}
		return { value: map, next: cursor };
	};

	const parseSequence = (index: number, depth: number): { value: YamlValue[]; next: number } => {
		const array: YamlValue[] = [];
		let cursor = index;
		while (cursor < lines.length) {
			const line = lines[cursor]!;
			if (line.indent !== depth || !line.text.startsWith("- ")) break;
			const body = line.text.slice(2);
			const itemDepth = depth + 2;
			if (!isKeyLine(body)) {
				array.push(unquote(body));
				cursor += 1;
				continue;
			}
			// Élément de séquence qui est un mapping : la première clé est en
			// ligne, les suivantes sont au même retrait que `itemDepth`.
			const item: { [key: string]: YamlValue } = {};
			const { key, rest } = splitKey(body);
			cursor += 1;
			if (rest) {
				item[key] = unquote(rest);
			} else if (cursor < lines.length && lines[cursor]!.indent > itemDepth) {
				const child = parseBlock(cursor, lines[cursor]!.indent);
				item[key] = child.value;
				cursor = child.next;
			} else {
				item[key] = "";
			}
			if (cursor < lines.length && lines[cursor]!.indent === itemDepth && !lines[cursor]!.text.startsWith("- ")) {
				const rest2 = parseMapping(cursor, itemDepth);
				Object.assign(item, rest2.value);
				cursor = rest2.next;
			}
			array.push(item);
		}
		return { value: array, next: cursor };
	};

	if (lines.length === 0) return {};
	return parseBlock(0, lines[0]!.indent).value;
}

// ------------------------------------------------------------- modèle l'ancien moteur

export interface StatementComment {
	index: number;
	location: string[];
	body: string;
}

export interface ArgumentEntry {
	index: number;
	name: string | null;
	comment: string | null;
}

export interface FunctionEntry {
	name: string | null;
	comment: string | null;
	comments: StatementComment[];
}

export interface TypeDefinitionEntry {
	kind: string;
	name: string | null;
	returnValueComment: string | null;
	arguments: ArgumentEntry[];
}

export interface ModelIndex {
	functions: Map<string, FunctionEntry>;
	typeDefinitions: Map<string, TypeDefinitionEntry>;
	/** Segments du modèle, dans l'ordre : `StartAddress` et nom courant. */
	segments: Array<{ address: string; name: string | null }>;
	/** Nom de type nommé → référence `/TypeDefinitions/<id>-<Kind>`. */
	definitions: Map<string, string>;
	/** Document YAML analysé, pour relire le `Type` courant d'une cible. */
	raw: unknown;
}

/** Contexte fourni par le service pour les cibles qui ne sont pas dans le modèle. */
export interface TranslationContext {
	/** Variables locales de la fonction, extraites du PTML `emit-c`. */
	locals?: Map<string, { name: string; location: string[]; type: TypeObject | null }>;
}

/** Lit un nœud du modèle par chemin (`/A/B/C`, segments `Kind::Champ`). */
export function readNode(model: ModelIndex, path: string): unknown {
	const parts = path.split("/").filter(Boolean);
	let node: unknown = model.raw;
	for (const part of parts) {
		const field = part.includes("::") ? part.slice(part.indexOf("::") + 2) : part;
		if (Array.isArray(node)) {
			const index = Number(field);
			if (Number.isInteger(index)) {
				node = node[index];
				continue;
			}
			// Listes clés du modèle : `ID` pour `TypeDefinitions`,
			// `StartAddress` pour `Segments` (la clé PTML est `25-CABIFunctionDefinition`
			// ou `0x402000:Generic64`).
			const id = field.includes("-") ? field.slice(0, field.indexOf("-")) : field;
			const found = (node as Array<Record<string, unknown>>).find((item) => {
				if (!item || typeof item !== "object") return false;
				if (String(item.ID ?? "") === id) return true;
				if (String(item.Entry ?? "") === field) return true;
				const start = String(item.StartAddress ?? "");
				return start === field || start.split(":")[0] === field;
			});
			if (!found) return null;
			node = found;
			continue;
		}
		if (node === null || typeof node !== "object") return null;
		node = (node as Record<string, unknown>)[field] ?? null;
	}
	return node;
}

const asString = (value: YamlValue | undefined): string | null =>
	typeof value === "string" ? value : null;

/** Indexe le modèle YAML pour retrouver valeurs courantes et conflits de noms. */
export function indexModel(yaml: string): ModelIndex {
	const doc = parseYaml(yaml) as { [key: string]: YamlValue };
	const functions = new Map<string, FunctionEntry>();
	const typeDefinitions = new Map<string, TypeDefinitionEntry>();
	const segments: Array<{ address: string; name: string | null }> = [];
	const definitions = new Map<string, string>();

	const functionList = Array.isArray(doc.Functions) ? (doc.Functions as YamlValue[]) : [];
	for (const raw of functionList) {
		if (typeof raw !== "object" || raw === null || Array.isArray(raw)) continue;
		const entry = raw as { [key: string]: YamlValue };
		const id = asString(entry.Entry);
		if (!id) continue;
		const comments: StatementComment[] = [];
		const list = Array.isArray(entry.Comments) ? (entry.Comments as YamlValue[]) : [];
		for (const item of list) {
			if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
			const comment = item as { [key: string]: YamlValue };
			const location = Array.isArray(comment.Location) ? (comment.Location as YamlValue[]) : [];
			comments.push({
				index: typeof comment.Index === "string" ? Number(comment.Index) : Number.NaN,
				location: location.filter((value): value is string => typeof value === "string"),
				body: asString(comment.Body) ?? "",
			});
		}
		functions.set(id, {
			name: asString(entry.Name),
			comment: asString(entry.Comment),
			comments,
		});
	}

	const typeList = Array.isArray(doc.TypeDefinitions) ? (doc.TypeDefinitions as YamlValue[]) : [];
	for (const raw of typeList) {
		if (typeof raw !== "object" || raw === null || Array.isArray(raw)) continue;
		const entry = raw as { [key: string]: YamlValue };
		const rawId = asString(entry.ID);
		const kind = asString(entry.Kind);
		if (rawId === null || kind === null) continue;
		const args: ArgumentEntry[] = [];
		const list = Array.isArray(entry.Arguments) ? (entry.Arguments as YamlValue[]) : [];
		for (const item of list) {
			if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
			const argument = item as { [key: string]: YamlValue };
			const index = typeof argument.Index === "string" ? Number(argument.Index) : Number.NaN;
			args.push({
				index,
				name: asString(argument.Name),
				comment: asString(argument.Comment),
			});
		}
		typeDefinitions.set(`${rawId}-${kind}`, {
			kind,
			name: asString(entry.Name),
			returnValueComment: asString(entry.ReturnValueComment),
			arguments: args,
		});
	}

	const segmentList = Array.isArray(doc.Segments) ? (doc.Segments as YamlValue[]) : [];
	for (const raw of segmentList) {
		if (typeof raw !== "object" || raw === null) continue;
		const entry = raw as Record<string, unknown>;
		const address = asString(entry.StartAddress as YamlValue | undefined);
		if (!address) continue;
		segments.push({ address: address.split(":")[0]!, name: asString(entry.Name as YamlValue | undefined) });
	}
	for (const [id, entry] of typeDefinitions) {
		if (entry.name) definitions.set(entry.name, `/TypeDefinitions/${id}`);
	}
	return { functions, typeDefinitions, segments, definitions, raw: doc };
}

// ---------------------------------------------------------------- locations

export type ResolvedTarget =
	| { kind: "function"; functionId: string }
	| { kind: "argument"; definitionId: string; index: number }
	| { kind: "returnValue"; definitionId: string }
	| { kind: "typeDefinition"; definitionId: string; typeKind: string }
	| { kind: "instruction"; functionId: string; address: string }
	/** Cible que l'ancien moteur émet APRÈS création d'un commentaire de ligne :
	 * `/statement-comment/<fonction>/<index>`, `data-allowed-actions="comment"`. */
	| { kind: "statementComment"; functionId: string; index: number }
	/** Variable locale d'une fonction : identifiée par son index PTML. */
	| { kind: "localVariable"; functionId: string; index: number }
	/** Variable de pile (`/stack-frame-variable/…`) : non prouvée. */
	| { kind: "stackFrameVariable"; functionId: string; index: number }
	/** Variable globale (`/segment/<n>`) : index dans la liste des segments. */
	| { kind: "segment"; index: number }
	/** Champ de structure : non prouvé (aucun binaire de test éditable). */
	| { kind: "structField"; definitionId: string };

/**
 * Analyse une valeur de `data-action-context-location`.
 * Les identifiants sont ceux du PTML : `/function/<id métadonnée>`,
 * `/cabi-argument/<N>-CABIFunctionDefinition/<index>`, etc.
 */
export function parseLocation(location: string): ResolvedTarget | null {
	const parts = location.split("/").filter(Boolean);
	if (parts.length === 0) return null;
	const [head, ...rest] = parts;

	if (head === "function" && rest.length === 1) {
		return { kind: "function", functionId: rest[0]! };
	}
	if (head === "instruction" && rest.length >= 3) {
		// `/instruction/<fonction>/<bloc>/<instruction>` : on retient la fonction et
		// l'adresse de l'instruction (le dernier segment).
		return { kind: "instruction", functionId: rest[0]!, address: rest[rest.length - 1]! };
	}
	if (head === "cabi-argument" && rest.length >= 2) {
		const index = Number(rest[rest.length - 1]);
		if (!Number.isInteger(index) || index < 0) return null;
		return { kind: "argument", definitionId: rest[0]!, index };
	}
	if (head === "statement-comment" && rest.length === 2) {
		const index = Number(rest[1]);
		if (!Number.isInteger(index) || index < 0) return null;
		return { kind: "statementComment", functionId: rest[0]!, index };
	}
	if (head === "local-variable" && rest.length === 2) {
		const index = Number(rest[1]);
		if (!Number.isInteger(index) || index < 0) return null;
		return { kind: "localVariable", functionId: rest[0]!, index };
	}
	if (head === "stack-frame-variable" && rest.length === 2) {
		const index = Number(rest[1]);
		if (!Number.isInteger(index) || index < 0) return null;
		return { kind: "stackFrameVariable", functionId: rest[0]!, index };
	}
	if (head === "segment" && rest.length === 1) {
		const index = Number(rest[0]);
		if (!Number.isInteger(index) || index < 0) return null;
		return { kind: "segment", index };
	}
	if (head === "struct-field" && rest.length >= 1) {
		return { kind: "structField", definitionId: rest.join("/") };
	}
	if (head === "return-value" && rest.length === 1) {
		return { kind: "returnValue", definitionId: rest[0]! };
	}
	if (head === "type-definition" && rest.length === 1) {
		const definitionId = rest[0]!;
		const dash = definitionId.indexOf("-");
		if (dash === -1) return null;
		return { kind: "typeDefinition", definitionId, typeKind: definitionId.slice(dash + 1) };
	}
	return null;
}

// -------------------------------------------------------------------- diffs

export type Change =
	| { kind: "scalar"; path: string; remove: string; add: string }
	/** Sous-arbre de type : `Remove`/`Add` d'un objet `Type` complet. */
	| { kind: "type"; path: string; remove: unknown; add: unknown }
	/** Entrée de liste à clé (`LocalVariables`) : ajout ou retrait par nom. */
	| { kind: "map-add"; path: string; entry: Record<string, unknown> }
	| { kind: "map-remove"; path: string; name: string; entry?: Record<string, unknown> }
	/**
	 * Entrée de liste retirée par **clé du modèle** : l'ancien moteur attend
	 * `Remove: {Entry: …}` pour `/Functions`, là où `LocalVariables` attend
	 * `Remove: {Name: …}`. Prouvé sur le vrai daemon (message
	 * `missing required key 'Entry'`).
	 */
	| { kind: "list-remove"; path: string; entry: Record<string, unknown> }
	| { kind: "comment-add"; path: string; element: StatementComment }
	| { kind: "comment-remove"; path: string; element: StatementComment };

/** Bloc YAML d'un objet imbriqué (`Type`), indenté, scalaires échappés. */
function yamlBlock(value: Record<string, unknown>, depth: number): string[] {
	const lines: string[] = [];
	for (const [field, entry] of Object.entries(value)) {
		if (entry !== null && typeof entry === "object") {
			lines.push(`${indent(depth)}${field}:`);
			lines.push(...yamlBlock(entry as Record<string, unknown>, depth + 1));
			continue;
		}
		// Le YAML du modèle rend les scalaires en chaînes ("8", "true") : on les
		// réémet en nombre/booléen, sinon l'ancien moteur reçoit des types incompatibles.
		let scalarValue: unknown = entry;
		if (typeof scalarValue === "string" && /^-?\d+$/.test(scalarValue)) scalarValue = Number(scalarValue);
		if (scalarValue === "true" || scalarValue === "false") scalarValue = scalarValue === "true";
		const text =
			typeof scalarValue === "boolean" || typeof scalarValue === "number"
				? String(scalarValue)
				: scalar(String(scalarValue));
		lines.push(`${indent(depth)}${field}: ${text}`);
	}
	return lines;
}

/** Échappement d'un scalaire YAML : guillemets doubles + échappements JSON. */
const scalar = (value: string): string => {
	const escaped = value
		.replace(/\\/g, "\\\\")
		.replace(/"/g, '\\"')
		.replace(/\n/g, "\\n")
		.replace(/\r/g, "\\r")
		.replace(/\t/g, "\\t");
	return escaped.length === 0 ? "''" : `"${escaped}"`;
};

const indent = (depth: number): string => "  ".repeat(depth);

/**
 * Sérialise les changements au format attendu par `apply-diff`
 * (voir docs/EDIT-NOTES.md pour les trois formes et leurs preuves).
 */
export function serializeDiff(changes: Change[]): string {
	const lines = ["---", "Changes:"];
	for (const change of changes) {
		lines.push(`  - Path: '${change.path.replace(/'/g, "''")}'`);
		if (change.kind === "scalar") {
			lines.push(`${indent(2)}Remove: ${scalar(change.remove)}`);
			lines.push(`${indent(2)}Add: ${scalar(change.add)}`);
			continue;
		}
		if (change.kind === "type") {
			const remove = change.remove as Record<string, unknown> | null;
			const add = change.add as Record<string, unknown> | null;
			if (remove && typeof remove === "object") {
				lines.push(`${indent(2)}Remove:`);
				lines.push(...yamlBlock(remove, 3));
			} else {
				lines.push(`${indent(2)}Remove: ''`);
			}
			if (add && typeof add === "object") {
				lines.push(`${indent(2)}Add:`);
				lines.push(...yamlBlock(add, 3));
			} else {
				lines.push(`${indent(2)}Add: ''`);
			}
			continue;
		}
		if (change.kind === "map-remove") {
			lines.push(`${indent(2)}Remove:`);
			lines.push(`${indent(3)}Name: ${scalar(change.name)}`);
			continue;
		}
		if (change.kind === "list-remove") {
			lines.push(`${indent(2)}Remove:`);
			for (const [field, value] of Object.entries(change.entry)) {
				if (value !== null && typeof value === "object") {
					lines.push(`${indent(3)}${field}:`);
					lines.push(...yamlBlock(value as Record<string, unknown>, 4));
					continue;
				}
				lines.push(`${indent(3)}${field}: ${scalar(String(value))}`);
			}
			continue;
		}
		if (change.kind === "map-add") {
			lines.push(`${indent(2)}Add:`);
			for (const [field, value] of Object.entries(change.entry)) {
				if (Array.isArray(value)) {
					lines.push(`${indent(3)}${field}:`);
					for (const item of value) lines.push(`${indent(4)}- ${scalar(String(item))}`);
					continue;
				}
				if (value !== null && typeof value === "object") {
					lines.push(`${indent(3)}${field}:`);
					lines.push(...yamlBlock(value as Record<string, unknown>, 4));
					continue;
				}
				lines.push(`${indent(3)}${field}: ${scalar(String(value))}`);
			}
			continue;
		}
		const key = change.kind === "comment-add" ? "Add" : "Remove";
		lines.push(`${indent(2)}${key}:`);
		lines.push(`${indent(3)}Index: ${change.element.index}`);
		lines.push(`${indent(3)}Location:`);
		for (const address of change.element.location) {
			lines.push(`${indent(4)}- ${scalar(address)}`);
		}
		lines.push(`${indent(3)}Body: ${scalar(change.element.body)}`);
	}
	lines.push("...");
	return `${lines.join("\n")}\n`;
}

// -------------------------------------------------------------- traduction

/**
 * l'ancien moteur exige des `Index` de commentaires contigus à partir de 0 : après la
 * suppression de l'élément 0 d'une liste de deux, l'élément restant garde
 * `Index: 1` et le moteur meurt (code=139) au `disassemble` suivant
 * (docs/smoke-disasm.md §2). Toute écriture de la liste passe donc par un diff
 * qui retire la liste entière puis la réécrit avec des index contigus.
 */
export function contiguousComments(comments: StatementComment[]): StatementComment[] {
	return comments.map((comment, index) => ({ ...comment, index }));
}

/** Remplace la liste `Comments` d'une fonction par `next`, réindexée. */
export function rewriteComments(
	functionId: string,
	current: StatementComment[],
	next: StatementComment[],
): Change[] {
	const path = `/Functions/${functionId}/Comments`;
	const changes: Change[] = current.map((comment) => ({ kind: "comment-remove", path, element: comment }));
	for (const comment of contiguousComments(next)) {
		changes.push({ kind: "comment-add", path, element: comment });
	}
	return changes;
}

export interface Translation {
	changes: Change[];
	before: string | null;
	after: string | null;
	label: string;
	/**
	 * Location canonique de la cible, enregistrée dans l'historique.
	 * Pour une ligne, c'est l'ADRESSE qui compte : l'index de la liste `Comments`
	 * change (création, suppression, undo) et ne peut pas servir d'identité.
	 */
	target: string;
}

export type TranslationResult =
	| { ok: true; translation: Translation }
	| { ok: false; code: string; message: string };

type TranslationResultInner =
	| { ok: true; translation: Omit<Translation, "target"> }
	| { ok: false; code: string; message: string };

const unsupported = (message: string): TranslationResultInner => ({
	ok: false,
	code: "unsupported-target",
	message,
});

/**
 * Location canonique et STABLE d'une cible, telle qu'enregistrée dans
 * l'historique. Une ligne est identifiée par son adresse, jamais par son index
 * dans la liste `Comments` (cet index bouge au fil des créations/suppressions
 * et rendrait l'annulation d'une suppression impossible).
 */
export function canonicalTarget(target: ResolvedTarget, model: ModelIndex): string {
	switch (target.kind) {
		case "function":
			return `/function/${target.functionId}`;
		case "localVariable":
			return `/local-variable/${target.functionId}/${target.index}`;
		case "stackFrameVariable":
			return `/stack-frame-variable/${target.functionId}/${target.index}`;
		case "segment":
			return `/segment/${target.index}`;
		case "structField":
			return `/struct-field/${target.definitionId}`;
		case "argument":
			return `/cabi-argument/${target.definitionId}/${target.index}`;
		case "returnValue":
			return `/return-value/${target.definitionId}`;
		case "typeDefinition":
			return `/type-definition/${target.definitionId}`;
		case "instruction":
			return `/instruction/${target.functionId}/${target.address}/${target.address}`;
		case "statementComment": {
			const address = model.functions
				.get(target.functionId)
				?.comments.find((comment) => comment.index === target.index)?.location[0];
			return address
				? `/instruction/${target.functionId}/${address}/${address}`
				: `/statement-comment/${target.functionId}/${target.index}`;
		}
	}
}

/** Traduit une intention, en joignant toujours la cible canonique. */
export function translate(
	action: EditAction,
	target: ResolvedTarget,
	value: string,
	model: ModelIndex,
	context: TranslationContext = {},
): TranslationResult {
	const result =
		action === "retype"
			? translateRetype(target, value, model, context)
			: translateTarget(action, target, value, model, context);
	if (!result.ok) return result;
	return {
		ok: true,
		translation: { ...result.translation, target: canonicalTarget(target, model) },
	};
}

/** Nom lisible pour les libellés d'historique. */
function describeTarget(target: ResolvedTarget, model: ModelIndex): string {
	switch (target.kind) {
		case "function":
			return model.functions.get(target.functionId)?.name ?? target.functionId;
		case "argument":
			return `argument ${target.index} of ${model.typeDefinitions.get(target.definitionId)?.name ?? target.definitionId}`;
		case "returnValue":
			return `return value of ${model.typeDefinitions.get(target.definitionId)?.name ?? target.definitionId}`;
		case "typeDefinition":
			return `type ${model.typeDefinitions.get(target.definitionId)?.name ?? target.definitionId}`;
		case "instruction":
			return `instruction at ${target.address}`;
		case "statementComment": {
			const entry = model.functions.get(target.functionId);
			const address = entry?.comments.find((comment) => comment.index === target.index)?.location[0];
			return address ? `line comment at ${address}` : `line comment #${target.index}`;
		}
		case "localVariable":
			return `local variable ${target.index} of ${model.functions.get(target.functionId)?.name ?? target.functionId}`;
		case "stackFrameVariable":
			return `stack variable ${target.index} of ${model.functions.get(target.functionId)?.name ?? target.functionId}`;
		case "segment": {
			const segment = model.segments[target.index];
			return segment ? `segment ${segment.address}` : `segment ${target.index}`;
		}
		case "structField":
			return `field of ${target.definitionId}`;
	}
}

/** Cherche un autre porteur du même nom (conflit que l'ancien moteur accepte, cf. notes §4). */
function findNameConflict(
	target: ResolvedTarget,
	model: ModelIndex,
	value: string,
): string | null {
	if (target.kind === "function") {
		for (const [id, entry] of model.functions) {
			if (id !== target.functionId && entry.name === value) return `function ${id}`;
		}
		return null;
	}
	if (target.kind === "typeDefinition") {
		for (const [id, entry] of model.typeDefinitions) {
			if (id !== target.definitionId && entry.name === value && entry.kind === target.typeKind) {
				return `type ${id}`;
			}
		}
		return null;
	}
	if (target.kind === "argument") {
		const definition = model.typeDefinitions.get(target.definitionId);
		if (!definition) return null;
		for (const argument of definition.arguments) {
			if (argument.index !== target.index && argument.name === value) {
				return `argument ${argument.index} of the same prototype`;
			}
		}
		return null;
	}
	return null;
}

/**
 * Traduit une intention en changements de modèle, en lisant l'état courant
 * dans le modèle indexé. Aucune supposition : une cible que le service ne sait
 * pas adresser donne `unsupported-target`.
 */
/** Le modèle contient-il déjà une entrée pour ce nom, dans cette fonction ? */
function hasLocalEntry(model: ModelIndex, functionId: string, name: string): boolean {
	const list = readNode(model, `/Functions/${functionId}/LocalVariables`);
	if (!Array.isArray(list)) return false;
	return (list as Array<Record<string, unknown>>).some((entry) => entry && entry.Name === name);
}

/**
 * `retype` : expression de type → objet `Type` du modèle, puis diff.
 *
 * Chemins et formes prouvés (docs/TYPES-NOTES.md) :
 *  - argument   → `/TypeDefinitions/<id>/<Kind>::Arguments/<i>/Type`
 *  - retour     → `/TypeDefinitions/<id>/<Kind>::ReturnType`
 *  - segment    → `/Segments/<StartAddress>/Type`
 *  - locale     → retrait par nom + ajout `{Name, Type, Location}`
 */
function translateRetype(
	target: ResolvedTarget,
	value: string,
	model: ModelIndex,
	context: TranslationContext,
): TranslationResultInner {
	const unsupported = (message: string): TranslationResultInner => ({
		ok: false,
		code: "unsupported-target",
		message,
	});
	const parsed = parseTypeExpression(value);
	if (!parsed.ok) return { ok: false, code: "invalid-type", message: parsed.message };
	const built = buildTypeObject(parsed.spelled, model.definitions, { allowVoid: target.kind === "returnValue" });
	if (!built.ok) return { ok: false, code: "unknown-type", message: built.message };

	const name = describeTarget(target, model);
	const label = (before: string | null): string =>
		`Retype ${name}: ${before ?? "unknown"} → ${value.trim()}`;

	if (target.kind === "argument" || target.kind === "returnValue") {
		const definition = model.typeDefinitions.get(target.definitionId);
		if (!definition) return unsupported(`Unknown type "${target.definitionId}".`);
		const path =
			target.kind === "argument"
				? `/TypeDefinitions/${target.definitionId}/${definition.kind}::Arguments/${target.index}/Type`
				: `/TypeDefinitions/${target.definitionId}/${definition.kind}::ReturnType`;
		const current = readNode(model, path) as TypeObject | null;
		if (!current || typeof current !== "object") return unsupported(`The current type of ${name} is not in the model.`);
		return {
			ok: true,
			translation: {
				changes: [{ kind: "type", path, remove: current, add: built.type }],
				before: formatTypeObject(current, model.definitions),
				after: value.trim(),
				label: label(formatTypeObject(current, model.definitions)),
			},
		};
	}

	if (target.kind === "segment") {
		const segment = model.segments[target.index];
		if (!segment) return unsupported(`Unknown segment ${target.index}.`);
		const path = `/Segments/${segment.address}/Type`;
		const current = readNode(model, path) as TypeObject | null;
		return {
			ok: true,
			translation: {
				changes: [
					{
						kind: "type",
						path,
						remove: current && typeof current === "object" ? current : null,
						add: built.type,
					},
				],
				before: current && typeof current === "object" ? formatTypeObject(current, model.definitions) : null,
				after: value.trim(),
				label: label(current && typeof current === "object" ? formatTypeObject(current, model.definitions) : null),
			},
		};
	}

	if (target.kind === "localVariable") {
		const path = `/local-variable/${target.functionId}/${target.index}`;
		const local = context.locals?.get(path);
		if (!local) {
			return unsupported(
				`The local variable ${path} is not in the current C of the function: l'ancien moteur may have renumbered it.`,
			);
		}
		const listPath = `/Functions/${target.functionId}/LocalVariables`;
		const addEntry = { Name: local.name, Type: built.type, Location: local.location };
		return {
			ok: true,
			translation: {
				changes: hasLocalEntry(model, target.functionId, local.name)
					? [
							{ kind: "map-remove", path: listPath, name: local.name, entry: { Name: local.name } },
							{ kind: "map-add", path: listPath, entry: addEntry },
						]
					: [{ kind: "map-add", path: listPath, entry: addEntry }],
				before: local.type ? formatTypeObject(local.type, model.definitions) : null,
				after: value.trim(),
				label: label(local.type ? formatTypeObject(local.type, model.definitions) : null),
			},
		};
	}

	if (target.kind === "stackFrameVariable") {
		return unsupported(
			"Stack variables are not supported yet: l'ancien moteur edits them through the stack frame's struct type, which this service has not proven.",
		);
	}
	if (target.kind === "structField") {
		return unsupported(
			"Struct fields are not supported yet: no test binary exposes an editable /struct-field/ target, so the model path is unproven.",
		);
	}
	return unsupported(`A ${target.kind} target cannot be retyped in this release.`);
}

function translateTarget(
	action: EditAction,
	target: ResolvedTarget,
	value: string,
	model: ModelIndex,
	context: TranslationContext = {},
): TranslationResultInner {
	const name = describeTarget(target, model);

	if (action === "rename") {
		let path: string = "";
		let before: string | null = null;
		switch (target.kind) {
			case "function": {
				const entry = model.functions.get(target.functionId);
				if (!entry) return unsupported(`Unknown function "${target.functionId}" in the current model.`);
				path = `/Functions/${target.functionId}/Name`;
				before = entry.name;
				break;
			}
			case "argument": {
				const definition = model.typeDefinitions.get(target.definitionId);
				const argument = definition?.arguments.find((item) => item.index === target.index);
				if (!definition || !argument) {
					return unsupported(`Unknown argument ${target.index} on "${target.definitionId}".`);
				}
				path = `/TypeDefinitions/${target.definitionId}/${definition.kind}::Arguments/${target.index}/Name`;
				before = argument.name;
				break;
			}
			case "typeDefinition": {
				const entry = model.typeDefinitions.get(target.definitionId);
				if (!entry) return unsupported(`Unknown type "${target.definitionId}".`);
				path = `/TypeDefinitions/${target.definitionId}/${entry.kind}::Name`;
				before = entry.name;
				break;
			}
			case "returnValue":
				return unsupported("A return value cannot be renamed in this release (only commented).");
			case "instruction":
				return unsupported("An instruction cannot be renamed in this release (only commented).");
			case "statementComment":
				return unsupported("A line comment cannot be renamed in this release (only commented or removed).");
			case "localVariable": {
				const path = `/local-variable/${target.functionId}/${target.index}`;
				const local = context?.locals?.get(path);
				if (!local) {
					return unsupported(
						`The local variable ${path} is not in the current C of the function: l'ancien moteur may have renumbered it.`,
					);
				}
				const listPath = `/Functions/${target.functionId}/LocalVariables`;
				const entry: Record<string, unknown> = { Name: value, Location: local.location };
				if (local.type) entry.Type = local.type;
				// Une variable jamais renommée n'a aucune entrée à retirer : l'ancien moteur
				// refuse alors un `Remove` (« Subtree removal failed », mesuré).
				const changes: Change[] = hasLocalEntry(model, target.functionId, local.name)
					? [
							{ kind: "map-remove", path: listPath, name: local.name, entry: { Name: local.name } },
							{ kind: "map-add", path: listPath, entry },
						]
					: [{ kind: "map-add", path: listPath, entry }];
				return {
					ok: true,
					translation: {
						changes,
						before: local.name,
						after: value,
						label: `Rename ${describeTarget(target, model)} (${local.name}) \u2192 ${value}`,
					},
				};
			}
			case "segment": {
				const segment = model.segments[target.index];
				if (!segment) return unsupported(`Unknown segment ${target.index}.`);
				return {
					ok: true,
					translation: {
						changes: [
							{ kind: "scalar", path: `/Segments/${segment.address}/Name`, remove: segment.name ?? "", add: value },
						],
						before: segment.name,
						after: value,
						label: `Rename segment ${segment.address} \u2192 ${value}`,
					},
				};
			}
			case "stackFrameVariable":
				return unsupported(
					"Stack variables cannot be renamed yet: l'ancien moteur edits them through the stack frame's struct type, which this service has not proven.",
				);
			case "structField":
				return unsupported(
					"Struct fields cannot be renamed yet: no test binary exposes an editable /struct-field/ target, so the model path is unproven.",
				);
		}

		const conflict = findNameConflict(target, model, value);
		if (conflict) {
			return { ok: false, code: "name-conflict", message: `The name "${value}" is already used by ${conflict}.` };
		}
		return {
			ok: true,
			translation: {
				changes: [{ kind: "scalar", path, remove: before ?? "", add: value }],
				before,
				after: value,
				label: `Rename ${name} \u2192 ${value}`,
			},
		};
	}

	// comment
	if (target.kind === "statementComment") {
		const entry = model.functions.get(target.functionId);
		const existing = entry?.comments.find((comment) => comment.index === target.index);
		const address = existing?.location[0];
		if (!entry || !address) {
			return unsupported(`Unknown line comment ${target.index} on "${target.functionId}".`);
		}
		// Une fois l'adresse retrouvée, le traitement est celui d'une cible
		// `/instruction/...` : l'ancien moteur adresse ses commentaires de ligne par
		// adresse, l'index n'est qu'une clé de liste.
		return translate(
			"comment",
			{ kind: "instruction", functionId: target.functionId, address },
			value,
			model,
		);
	}
	const after = value.length === 0 ? null : value;
	switch (target.kind) {
		case "function": {
			const entry = model.functions.get(target.functionId);
			if (!entry) return unsupported(`Unknown function "${target.functionId}" in the current model.`);
			return {
				ok: true,
				translation: {
					changes: [
						{
							kind: "scalar",
							path: `/Functions/${target.functionId}/Comment`,
							remove: entry.comment ?? "",
							add: after ?? "",
						},
					],
					before: entry.comment,
					after,
					label: describeCommentLabel(name, after),
				},
			};
		}
		case "argument": {
			const definition = model.typeDefinitions.get(target.definitionId);
			const argument = definition?.arguments.find((item) => item.index === target.index);
			if (!definition || !argument) {
				return unsupported(`Unknown argument ${target.index} on "${target.definitionId}".`);
			}
			return {
				ok: true,
				translation: {
					changes: [
						{
							kind: "scalar",
							path: `/TypeDefinitions/${target.definitionId}/${definition.kind}::Arguments/${target.index}/Comment`,
							remove: argument.comment ?? "",
							add: after ?? "",
						},
					],
					before: argument.comment,
					after,
					label: describeCommentLabel(name, after),
				},
			};
		}
		case "returnValue": {
			const definition = model.typeDefinitions.get(target.definitionId);
			if (!definition) return unsupported(`Unknown prototype "${target.definitionId}".`);
			return {
				ok: true,
				translation: {
					changes: [
						{
							kind: "scalar",
							path: `/TypeDefinitions/${target.definitionId}/${definition.kind}::ReturnValueComment`,
							remove: definition.returnValueComment ?? "",
							add: after ?? "",
						},
					],
					before: definition.returnValueComment,
					after,
					label: describeCommentLabel(name, after),
				},
			};
		}
		case "typeDefinition":
			return unsupported("A type cannot be commented in this release (only renamed).");
		case "instruction": {
			const entry = model.functions.get(target.functionId);
			if (!entry) return unsupported(`Unknown function "${target.functionId}" in the current model.`);
			const existing = entry.comments.find((comment) => comment.location.includes(target.address));
			if (!existing) {
				if (after === null) {
					return {
						ok: true,
						translation: {
							changes: [],
							before: null,
							after: null,
							label: `Clear comment on ${name}`,
						},
					};
				}
				return {
					ok: true,
					translation: {
						changes: rewriteComments(target.functionId, entry.comments, [
							...entry.comments,
							{ index: entry.comments.length, location: [target.address], body: after },
						]),
						before: null,
						after,
						label: describeCommentLabel(name, after),
					},
				};
			}
			if (after === null) {
				return {
					ok: true,
					translation: {
						// Retirer la seule entrée laisserait un trou dans les `Index`.
						changes: rewriteComments(
							target.functionId,
							entry!.comments,
							entry!.comments.filter((comment) => comment.index !== existing.index),
						),
						before: existing.body,
						after: null,
						label: `Remove comment on ${name}`,
					},
				};
			}
			if (existing.body === after) {
				return { ok: true, translation: { changes: [], before: after, after, label: describeCommentLabel(name, after) } };
			}
			return {
				ok: true,
				translation: {
					changes: [
						{
							kind: "scalar",
							path: `/Functions/${target.functionId}/Comments/${existing.index}/Body`,
							remove: existing.body,
							add: after,
						},
					],
					before: existing.body,
					after,
					label: describeCommentLabel(name, after),
				},
			};
		}
		default:
			// Variables locales, segments, champs : aucun commentaire dans le modèle.
			return unsupported(`A ${target.kind} target cannot carry a comment in this release.`);
	}
}

const describeCommentLabel = (name: string, after: string | null): string =>
	after === null ? `Remove comment on ${name}` : `Comment ${name}`;

/** Changements inverses (annuler) : on échange `remove` et `add`. */
export function invertChanges(changes: Change[]): Change[] {
	return changes
		.map((change): Change => {
			if (change.kind === "scalar") {
				return { kind: "scalar", path: change.path, remove: change.add, add: change.remove };
			}
			if (change.kind === "type") {
				return { kind: "type", path: change.path, remove: change.add, add: change.remove };
			}
			if (change.kind === "map-add") {
				return {
					kind: "map-remove",
					path: change.path,
					name: String(change.entry.Name ?? ""),
					entry: change.entry,
				};
			}
			if (change.kind === "map-remove") {
				return { kind: "map-add", path: change.path, entry: change.entry ?? { Name: change.name } };
			}
			// Retrait par clé : l'inverse est l'ajout de la même entrée.
			if (change.kind === "list-remove") {
				return { kind: "map-add", path: change.path, entry: change.entry };
			}
			return change.kind === "comment-add"
				? { kind: "comment-remove" as const, path: change.path, element: change.element }
				: { kind: "comment-add" as const, path: change.path, element: change.element };
		})
		// Une modification de `Body` inversée reste une modification ; une
		// création devient une suppression et réciproquement (déjà traité).
		.map((change) => change);
}

/**
 * Type courant d'une cible, écrit comme dans le C. **Lecteur unique** : il sert
 * au contrôle d'undo/redo, à `/edits/current` et au `before` des éditions.
 * Renvoie `null` si la cible n'est pas typée ou si le type n'est pas dans le modèle.
 */
export function currentType(
	target: ResolvedTarget,
	model: ModelIndex,
	context: TranslationContext = {},
): string | null {
	if (target.kind === "argument" || target.kind === "returnValue") {
		const definition = model.typeDefinitions.get(target.definitionId);
		if (!definition) return null;
		const path =
			target.kind === "argument"
				? `/TypeDefinitions/${target.definitionId}/${definition.kind}::Arguments/${target.index}/Type`
				: `/TypeDefinitions/${target.definitionId}/${definition.kind}::ReturnType`;
		const node = readNode(model, path) as Record<string, unknown> | null;
		return node && typeof node === "object" ? formatTypeObject(node as unknown as TypeObject, model.definitions) : null;
	}
	if (target.kind === "segment") {
		const address = model.segments[target.index]?.address;
		if (!address) return null;
		const node = readNode(model, `/Segments/${address}/Type`) as Record<string, unknown> | null;
		return node && typeof node === "object" ? formatTypeObject(node as unknown as TypeObject, model.definitions) : null;
	}
	if (target.kind === "localVariable") {
		const local = context.locals?.get(`/local-variable/${target.functionId}/${target.index}`);
		return local?.type ? formatTypeObject(local.type, model.definitions) : null;
	}
	return null;
}

/** Valeur courante d'une cible, relue dans le modèle (sert à `history-conflict`). */
export function currentValue(
	target: ResolvedTarget,
	action: EditAction,
	model: ModelIndex,
	context: TranslationContext = {},
): string | null {
	// Un `retype` se contrôle sur le type, un `rename` sur le nom : même lecteur
	// que `/edits/current`, sinon le contrôle et la route se contredisent.
	if (action === "retype") return currentType(target, model, context);
	if (action === "rename") {
		switch (target.kind) {
			case "function":
				return model.functions.get(target.functionId)?.name ?? null;
			case "argument":
				return (
					model.typeDefinitions
						.get(target.definitionId)
						?.arguments.find((item) => item.index === target.index)?.name ?? null
				);
			case "typeDefinition":
				return model.typeDefinitions.get(target.definitionId)?.name ?? null;
			case "localVariable":
				return context.locals?.get(`/local-variable/${target.functionId}/${target.index}`)?.name ?? null;
			case "segment":
				return model.segments[target.index]?.name ?? null;
			default:
				return null;
		}
	}
	switch (target.kind) {
		case "function":
			return model.functions.get(target.functionId)?.comment ?? null;
		case "argument":
			return (
				model.typeDefinitions
					.get(target.definitionId)
					?.arguments.find((item) => item.index === target.index)?.comment ?? null
			);
		case "returnValue":
			return model.typeDefinitions.get(target.definitionId)?.returnValueComment ?? null;
		case "instruction":
			return (
				model.functions
					.get(target.functionId)
					?.comments.find((comment) => comment.location.includes(target.address))?.body ?? null
			);
		case "statementComment":
			return (
				model.functions
					.get(target.functionId)
					?.comments.find((comment) => comment.index === target.index)?.body ?? null
			);
		default:
			return null;
	}
}

// ------------------------------------------------------------------ stockage

/** Historique persistant, un fichier JSON par projet (`/data/projects/<id>/edits.json`). */
export class EditHistoryStore {
	readonly #projectsDir: string;

	constructor(projectsDir: string) {
		this.#projectsDir = projectsDir;
	}

	#path(projectId: string): string {
		return join(this.#projectsDir, projectId, "edits.json");
	}

	load(projectId: string): EditHistory {
		const path = this.#path(projectId);
		if (!existsSync(path)) return { undo: [], redo: [] };
		try {
			const parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<EditHistory>;
			return {
				undo: Array.isArray(parsed.undo) ? (parsed.undo as Edit[]) : [],
				redo: Array.isArray(parsed.redo) ? (parsed.redo as Edit[]) : [],
			};
		} catch {
			// Fichier illisible : on repart d'un historique vide plutôt que de
			// bloquer le projet (le modèle reste la source de vérité).
			return { undo: [], redo: [] };
		}
	}

	save(projectId: string, history: EditHistory): void {
		const path = this.#path(projectId);
		mkdirSync(dirname(path), { recursive: true });
		const temporary = `${path}.tmp`;
		writeFileSync(temporary, `${JSON.stringify(history, null, 2)}\n`);
		renameSync(temporary, path);
	}
}

/** Identifiant court d'une entrée d'historique. */
export function newEditId(): string {
	const bytes = crypto.getRandomValues(new Uint8Array(6));
	return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
