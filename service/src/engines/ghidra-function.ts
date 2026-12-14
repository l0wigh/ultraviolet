/**
 * Attributs de fonction et frame de pile Ghidra (bloc G7) — logique **pure**, sans Ghidra ni HTTP.
 *
 * Contrat : `docs/CONTRACT-function-attrs.md`. Quatre responsabilités, chacune testable sans session :
 *
 * 1. **Cibles** : `/function/0x406920[:espace]`, `/address/0x406920` (entrée de fonction) et
 *    `/function/0x406920/frame/<offset>` (variable du frame), identifiants d'URL (`<id>`).
 * 2. **Attributs** : une action `/edits` (`set-cc`, `noreturn`…) devient une requête `function.set`.
 * 3. **Adresses** : `FunctionInfo` / `FrameBody` rendus par la session (adresses Ghidra) → adresses du service.
 * 4. **Rejeu** : une entrée de journal devient une requête de session (`function.set` avec le côté voulu, ou
 *    `function.frameEdit` `restore`) pour l'undo / le redo.
 */
import { ghidraToService } from "./ghidra-types";

/** Actions de journal propres aux attributs de fonction et au frame (s'ajoutent à `Edit.action`). */
export type FunctionAttributeAction = "set-cc" | "noreturn" | "clear-noreturn" | "inline" | "varargs";
export type FrameJournalAction = "frame-rename" | "frame-retype" | "frame-create" | "frame-delete";
export type FunctionAction = FunctionAttributeAction | FrameJournalAction;

export const FUNCTION_ATTRIBUTE_ACTIONS: readonly FunctionAttributeAction[] = ["set-cc", "noreturn", "clear-noreturn", "inline", "varargs"];
export const FRAME_JOURNAL_ACTIONS: readonly FrameJournalAction[] = ["frame-rename", "frame-retype", "frame-create", "frame-delete"];

export function isFunctionAttributeAction(action: string): action is FunctionAttributeAction {
	return (FUNCTION_ATTRIBUTE_ACTIONS as readonly string[]).includes(action);
}

export function isFrameJournalAction(action: string): action is FrameJournalAction {
	return (FRAME_JOURNAL_ACTIONS as readonly string[]).includes(action);
}

/** Entrée de journal G7 (attribut ou frame) ? Sert au routage de l'undo / du redo. */
export function isFunctionAction(action: string): action is FunctionAction {
	return isFunctionAttributeAction(action) || isFrameJournalAction(action);
}

/** Actions du corps de `POST /api/uv/functions/<id>/frame`. */
export type FrameAction = "rename" | "retype" | "create" | "delete";
export const FRAME_ACTIONS: readonly FrameAction[] = ["rename", "retype", "create", "delete"];

/** Statut HTTP des codes d'erreur des ops `function.*` (contrat, section 1) et des codes propres au service. */
export const FUNCTION_ERROR_STATUS: Readonly<Record<string, number>> = {
	"invalid-request": 400,
	"invalid-value": 400,
	"invalid-name": 400,
	"invalid-type": 400,
	"invalid-offset": 400,
	"unsupported-attribute": 400,
	"function-not-found": 404,
	"variable-not-found": 404,
	"type-not-found": 404,
	"unsupported-target": 422,
	"variable-exists": 409,
	"name-conflict": 409,
	"already-noreturn": 409,
	"not-noreturn": 409,
};

// ------------------------------------------------------------------ interfaces de la session

export interface FunctionInfo {
	address: string;
	name: string;
	callingConvention: string;
	callingConventions: string[];
	noReturn: boolean;
	inline: boolean;
	varArgs: boolean;
	isThunk: boolean;
	signature: string;
}

export interface FrameVariable {
	offset: number;
	name: string;
	type: string;
	size: number;
	kind: "param" | "local";
	comment?: string;
}

export interface FrameBody {
	address: string;
	name: string;
	frame: { localSize: number; parameterSize: number; parameterOffset: number; returnAddressOffset: number; growsNegative: boolean };
	variables: FrameVariable[];
}

// ------------------------------------------------------------------ cibles

const ADDRESS = "0x[0-9a-fA-F]+";

/**
 * Cible d'attribut du service → adresse de la fonction (`0x406920`), ou `null`.
 * Accepte `/function/0x406920`, `/function/0x406920:ram` et `/address/0x406920` (entrée de fonction).
 */
export function functionAddressFromTarget(target: string): string | null {
	const match = new RegExp(`^/(?:function|address)/(${ADDRESS})(?::[^/]+)?$`).exec(target);
	return match ? match[1]!.toLowerCase().replace(/^0x0+(?=[0-9a-f])/, "0x") : null;
}

/** `<id>` d'URL (déjà décodé) → adresse du service : `0x406920` ou `/function/0x406920:ram`. `null` si illisible. */
export function functionAddressFromId(id: string): string | null {
	const plain = new RegExp(`^(${ADDRESS})$`).exec(id.trim());
	if (plain) return functionAddressFromTarget(`/function/${plain[1]}`);
	return functionAddressFromTarget(id.trim());
}

/** Cible de journal d'une variable du frame : `/function/0x406920/frame/-8`. */
export function frameTarget(address: string, offset: number): string {
	return `/function/${address}/frame/${offset}`;
}

/** `/function/0x406920/frame/-8` → `{ address, offset }`, ou `null`. */
export function parseFrameTarget(target: string): { address: string; offset: number } | null {
	const match = new RegExp(`^/function/(${ADDRESS})/frame/(-?\\d+)$`).exec(target);
	return match ? { address: match[1]!, offset: Number.parseInt(match[2]!, 10) } : null;
}

// ------------------------------------------------------------------ attributs

export type AttributeRequest =
	| { ok: true; attribute: "callingConvention" | "noReturn" | "inline" | "varArgs"; value: string | boolean }
	| { ok: false; code: string; message: string };

/** Action `/edits` + valeur → requête `function.set` (hors adresse). Une valeur mal formée est `invalid-value`. */
export function attributeRequest(action: FunctionAttributeAction, value: string): AttributeRequest {
	switch (action) {
		case "set-cc": {
			const name = value.trim();
			return name.length === 0
				? { ok: false, code: "invalid-value", message: "A calling convention name is required." }
				: { ok: true, attribute: "callingConvention", value: name };
		}
		case "noreturn":
			return { ok: true, attribute: "noReturn", value: true };
		case "clear-noreturn":
			return { ok: true, attribute: "noReturn", value: false };
		case "inline":
		case "varargs": {
			if (value !== "true" && value !== "false") {
				return { ok: false, code: "invalid-value", message: `The value of "${action}" must be "true" or "false".` };
			}
			return { ok: true, attribute: action === "inline" ? "inline" : "varArgs", value: value === "true" };
		}
	}
}

/** Valeur d'un attribut rendue par la session (`before` / `after`) → texte du journal (`"true"`, `"__cdecl"`). */
export function attributeText(value: unknown): string {
	return typeof value === "string" ? value : String(value);
}

/** Libellé d'une entrée de journal d'attribut. */
export function attributeLabel(action: FunctionAttributeAction, name: string, after: string): string {
	switch (action) {
		case "set-cc":
			return `Set calling convention of ${name} to ${after}`;
		case "noreturn":
			return `Mark ${name} as noreturn`;
		case "clear-noreturn":
			return `Clear noreturn on ${name}`;
		case "inline":
			return after === "true" ? `Mark ${name} as inline` : `Clear inline on ${name}`;
		case "varargs":
			return after === "true" ? `Mark ${name} as varargs` : `Clear varargs on ${name}`;
	}
}

// ------------------------------------------------------------------ adresses

/** `FunctionInfo` de la session → adresse du service. */
export function infoToService(info: unknown, imageBase: number, mapBase: number): FunctionInfo {
	const body = info as FunctionInfo;
	return { ...body, address: ghidraToService(String(body.address), imageBase, mapBase) };
}

/** `FrameBody` de la session → adresse du service. */
export function frameToService(frame: unknown, imageBase: number, mapBase: number): FrameBody {
	const body = frame as FrameBody;
	return { ...body, address: ghidraToService(String(body.address), imageBase, mapBase) };
}

// ------------------------------------------------------------------ frame

export type FrameRequest =
	| { ok: true; action: FrameAction; offset: number; name?: string; type?: string }
	| { ok: false; code: string; message: string };

/** Corps de `POST /functions/<id>/frame` → requête validée (`400 invalid-request` : champ manquant ou mal typé). */
export function parseFrameRequest(body: Record<string, unknown>): FrameRequest {
	const { action, offset, name, type } = body;
	if (typeof action !== "string" || !(FRAME_ACTIONS as readonly string[]).includes(action)) {
		return { ok: false, code: "invalid-request", message: `"action" must be one of ${FRAME_ACTIONS.join(", ")}.` };
	}
	if (typeof offset !== "number" || !Number.isInteger(offset)) {
		return { ok: false, code: "invalid-request", message: "\"offset\" must be an integer." };
	}
	const needsName = action === "rename" || action === "create";
	const needsType = action === "retype" || action === "create";
	if (needsName && (typeof name !== "string" || name.length === 0)) {
		return { ok: false, code: "invalid-request", message: `"name" is required for "${action}".` };
	}
	if (needsType && (typeof type !== "string" || type.trim().length === 0)) {
		return { ok: false, code: "invalid-request", message: `"type" is required for "${action}".` };
	}
	return {
		ok: true,
		action: action as FrameAction,
		offset,
		...(needsName ? { name: name as string } : {}),
		...(needsType ? { type: type as string } : {}),
	};
}

/** Action du corps HTTP → action de journal (`rename` → `frame-rename`). */
export function frameJournalAction(action: FrameAction): FrameJournalAction {
	return `frame-${action}`;
}

/** Variable lue dans la réponse de session (`null` = absente). */
export function parseVariable(raw: unknown): FrameVariable | null {
	if (raw === null || raw === undefined) return null;
	return raw as FrameVariable;
}

/** Deux variables sont-elles identiques (nom, type, taille, genre, commentaire, offset) ? `null` = absente. */
export function sameVariable(a: FrameVariable | null, b: FrameVariable | null): boolean {
	if (a === null || b === null) return a === b;
	return (
		a.offset === b.offset &&
		a.name === b.name &&
		a.type === b.type &&
		a.size === b.size &&
		a.kind === b.kind &&
		(a.comment ?? "") === (b.comment ?? "")
	);
}

/** Côté de journal d'une variable : `JSON.stringify(FrameVariable | null)`. */
export function serialiseVariable(variable: FrameVariable | null): string {
	return JSON.stringify(variable);
}

/** Côté de journal → variable ; `undefined` si le texte n'est pas du JSON de variable (entrée inexploitable). */
export function deserialiseVariable(side: string | null): FrameVariable | null | undefined {
	if (typeof side !== "string") return undefined;
	try {
		const parsed = JSON.parse(side) as unknown;
		if (parsed === null) return null;
		if (typeof parsed === "object" && !Array.isArray(parsed) && typeof (parsed as FrameVariable).offset === "number") {
			return parsed as FrameVariable;
		}
	} catch {
		// texte illisible : entrée inexploitable
	}
	return undefined;
}

/** Libellé d'une entrée de journal du frame. */
export function frameLabel(action: FrameAction, offset: number, before: FrameVariable | null, after: FrameVariable | null): string {
	switch (action) {
		case "rename":
			return `Rename frame variable ${before?.name ?? `@${offset}`} to ${after?.name ?? ""}`.trim();
		case "retype":
			return `Retype frame variable ${after?.name ?? before?.name ?? `@${offset}`} to ${after?.type ?? ""}`.trim();
		case "create":
			return `Create frame variable ${after?.name ?? `@${offset}`}`;
		case "delete":
			return `Delete frame variable ${before?.name ?? `@${offset}`}`;
	}
}

// ------------------------------------------------------------------ rejeu

export interface ReplayRequest {
	op: "function.set" | "function.frameEdit";
	/** Adresse **du service** de la fonction : l'appelant la convertit en adresse Ghidra. */
	address: string;
	payload: Record<string, unknown>;
}

/** Valeur d'attribut d'un côté de journal : `"true"` / `"false"` pour les booléens, le nom pour la convention. */
function attributeValue(action: FunctionAttributeAction, side: string): string | boolean {
	return action === "set-cc" ? side : side === "true";
}

/**
 * Entrée de journal + sens → requête de session qui rétablit le côté voulu (`before` pour un undo, `after` pour un
 * redo). `null` : entrée inexploitable (cible illisible, côté absent).
 */
export function replayRequest(entry: { action: string; target: string; before: string | null; after: string | null }, direction: "undo" | "redo"): ReplayRequest | null {
	const side = direction === "undo" ? entry.before : entry.after;
	if (typeof side !== "string") return null;
	if (isFunctionAttributeAction(entry.action)) {
		const address = functionAddressFromTarget(entry.target);
		if (address === null) return null;
		if (entry.action === "set-cc" && side.length === 0) return null;
		const attribute = entry.action === "set-cc" ? "callingConvention" : entry.action === "inline" ? "inline" : entry.action === "varargs" ? "varArgs" : "noReturn";
		return { op: "function.set", address, payload: { attribute, value: attributeValue(entry.action, side) } };
	}
	if (isFrameJournalAction(entry.action)) {
		const parsed = parseFrameTarget(entry.target);
		if (parsed === null) return null;
		const variable = deserialiseVariable(side);
		if (variable === undefined) return null;
		return { op: "function.frameEdit", address: parsed.address, payload: { action: "restore", offset: parsed.offset, variable } };
	}
	return null;
}
