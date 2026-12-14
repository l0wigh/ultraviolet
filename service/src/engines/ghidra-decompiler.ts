/**
 * Décompileur avancé Ghidra (bloc G8) — logique **pure**, sans Ghidra ni HTTP.
 *
 * Contrat : `docs/CONTRACT-decompiler-advanced.md`. Responsabilités, chacune testable sans session :
 *
 * 1. **Options** : validation du corps de `PUT /api/uv/decompiler/options` (le service refuse avant la session).
 * 2. **Cibles** : `/address/0x401234/operand/<i>`, `/function/0x401000/local/<nom>`, `/address/0x401234`.
 * 3. **Éditions** : une action `/edits` (`convert`, `equate`, `split-var`, `merge-vars`, `call-override`) devient
 *    une requête de session `decompiler.*`, et son résultat une entrée de journal.
 * 4. **Rejeu** : une entrée de journal devient un `decompiler.restore` (côté voulu, **opaque**, renvoyé tel quel).
 * 5. **Jetons** : identifiants `t<index>` (§0 du contrat) et paramètres du slice.
 */

/** Actions de journal propres au décompileur avancé (s'ajoutent à `Edit.action`). */
export type DecompilerAction = "convert" | "equate" | "split-var" | "merge-vars" | "call-override";
export const DECOMPILER_ACTIONS: readonly DecompilerAction[] = ["convert", "equate", "split-var", "merge-vars", "call-override"];

export function isDecompilerAction(action: string): action is DecompilerAction {
	return (DECOMPILER_ACTIONS as readonly string[]).includes(action);
}

/** Statut HTTP des codes d'erreur des ops `decompiler.*` (contrat, section 2) et des codes propres au service. */
export const DECOMPILER_ERROR_STATUS: Readonly<Record<string, number>> = {
	"invalid-request": 400,
	"invalid-format": 400,
	"invalid-name": 400,
	"invalid-option": 400,
	"invalid-signature": 400,
	"function-not-found": 404,
	"token-not-found": 404,
	"variable-not-found": 404,
	"enum-not-found": 404,
	"name-conflict": 409,
	"not-a-variable": 422,
	"enum-value-not-found": 422,
	"operand-not-found": 422,
	"not-a-call": 422,
	"cannot-split": 422,
	"cannot-merge": 422,
	"unsupported-target": 422,
};

// ------------------------------------------------------------------ options

export interface DecompilerOptions {
	simplification: "decompile" | "normalize" | "register" | "param-id" | "firstpass";
	showCasts: boolean;
	eliminateUnreachable: boolean;
	respectReadonly: boolean;
	maxInstructions: number;
	commentStyle: "cpp" | "c";
}

export const MAX_INSTRUCTIONS = { min: 1, max: 10_000_000 } as const;
export const SIMPLIFICATIONS = ["decompile", "normalize", "register", "param-id", "firstpass"] as const;
export const COMMENT_STYLES = ["cpp", "c"] as const;
const OPTION_KEYS = ["simplification", "showCasts", "eliminateUnreachable", "respectReadonly", "maxInstructions", "commentStyle"] as const;
const BOOLEAN_OPTIONS = ["showCasts", "eliminateUnreachable", "respectReadonly"] as const;

export type OptionsRequest =
	| { ok: true; options?: Partial<DecompilerOptions>; reset?: true }
	| { ok: false; code: string; message: string };

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

/** Corps de `PUT /api/uv/decompiler/options` : `{ options: Partial<Options> }` ou `{ reset: true }`. */
export function parseOptionsRequest(body: unknown): OptionsRequest {
	if (!isRecord(body)) return { ok: false, code: "invalid-request", message: "The body must be a JSON object." };
	const hasOptions = body.options !== undefined;
	const hasReset = body.reset !== undefined;
	if (hasReset && body.reset !== true && body.reset !== false) {
		return { ok: false, code: "invalid-request", message: "\"reset\" must be a boolean." };
	}
	if (body.reset === true) {
		if (hasOptions) return { ok: false, code: "invalid-request", message: "Send either \"options\" or \"reset\", not both." };
		return { ok: true, reset: true };
	}
	if (!hasOptions) return { ok: false, code: "invalid-request", message: "The body needs \"options\" or \"reset\": true." };
	if (!isRecord(body.options)) return { ok: false, code: "invalid-request", message: "\"options\" must be an object." };
	const options: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(body.options)) {
		if (!(OPTION_KEYS as readonly string[]).includes(key)) {
			return { ok: false, code: "invalid-option", message: `Unknown decompiler option "${key}".` };
		}
		if ((BOOLEAN_OPTIONS as readonly string[]).includes(key)) {
			if (typeof value !== "boolean") return { ok: false, code: "invalid-option", message: `"${key}" must be true or false.` };
		} else if (key === "simplification") {
			if (typeof value !== "string" || !(SIMPLIFICATIONS as readonly string[]).includes(value)) {
				return { ok: false, code: "invalid-option", message: `"simplification" must be one of ${SIMPLIFICATIONS.join(", ")}.` };
			}
		} else if (key === "commentStyle") {
			if (typeof value !== "string" || !(COMMENT_STYLES as readonly string[]).includes(value)) {
				return { ok: false, code: "invalid-option", message: `"commentStyle" must be "cpp" or "c".` };
			}
		} else if (key === "maxInstructions") {
			if (typeof value !== "number" || !Number.isInteger(value) || value < MAX_INSTRUCTIONS.min || value > MAX_INSTRUCTIONS.max) {
				return {
					ok: false,
					code: "invalid-option",
					message: `"maxInstructions" must be an integer between ${MAX_INSTRUCTIONS.min} and ${MAX_INSTRUCTIONS.max}.`,
				};
			}
		}
		options[key] = value;
	}
	return { ok: true, options: options as Partial<DecompilerOptions> };
}

/** Réponse de `GET` / `PUT /api/uv/decompiler/options` depuis le corps de `decompiler.options`. */
export function optionsBody(result: Record<string, unknown>): {
	options: unknown;
	defaults: unknown;
	limits: { maxInstructions: { min: number; max: number } };
} {
	return { options: result.options, defaults: result.defaults, limits: { maxInstructions: { ...MAX_INSTRUCTIONS } } };
}

/** Les deux jeux d'options sont-ils identiques (clés dans n'importe quel ordre) ? */
export function sameOptions(a: unknown, b: unknown): boolean {
	if (!isRecord(a) || !isRecord(b)) return false;
	return OPTION_KEYS.every((key) => a[key] === b[key]);
}

// ------------------------------------------------------------------ jetons

/** Identifiant de jeton (§0) : `t12` pour l'index 12 de la liste `tokens` de l'instantané. */
export const tokenId = (index: number): string => `t${index}`;

/** `t12` → `12` ; `null` si ce n'est pas un identifiant de jeton. */
export function parseTokenId(text: unknown): number | null {
	if (typeof text !== "string") return null;
	const match = /^t(0|[1-9]\d{0,8})$/.exec(text);
	return match ? Number.parseInt(match[1]!, 10) : null;
}

export type SliceQuery =
	| { ok: true; function: string; token: number; tokenId: string; direction: "forward" | "backward" }
	| { ok: false; code: string; message: string };

/** `?function=<id>&token=t12&direction=forward|backward`. */
export function parseSliceQuery(params: URLSearchParams): SliceQuery {
	const fn = params.get("function");
	const token = params.get("token");
	const direction = params.get("direction");
	if (fn === null || fn.length === 0) return { ok: false, code: "invalid-request", message: "A \"function\" is required." };
	if (token === null || token.length === 0) return { ok: false, code: "invalid-request", message: "A \"token\" is required." };
	if (direction === null || direction.length === 0) return { ok: false, code: "invalid-request", message: "A \"direction\" is required." };
	if (direction !== "forward" && direction !== "backward") {
		return { ok: false, code: "invalid-request", message: "The direction must be \"forward\" or \"backward\"." };
	}
	const index = parseTokenId(token);
	if (index === null) return { ok: false, code: "invalid-request", message: `"${token}" is not a token id (t0, t12…).` };
	return { ok: true, function: fn, token: index, tokenId: tokenId(index), direction };
}

/** Indices rendus par la session → identifiants triés, sans doublon. */
export function sliceTokens(raw: unknown): string[] {
	const list = Array.isArray(raw) ? raw : [];
	const indices = [...new Set(list.filter((item): item is number => typeof item === "number" && Number.isInteger(item) && item >= 0))];
	return indices.sort((a, b) => a - b).map(tokenId);
}

// ------------------------------------------------------------------ cibles

const ADDRESS = "0x[0-9a-fA-F]+";
const normaliseAddress = (hex: string): string => hex.toLowerCase().replace(/^0x0+(?=[0-9a-f])/, "0x");

/** `/address/0x401234/operand/-1` → `{ address, operandIndex }` (`operandIndex` ≥ -1), ou `null`. */
export function parseOperandTarget(target: string): { address: string; operandIndex: number } | null {
	const match = new RegExp(`^/address/(${ADDRESS})/operand/(-?\\d+)$`).exec(target);
	if (!match) return null;
	const operandIndex = Number.parseInt(match[2]!, 10);
	return operandIndex < -1 ? null : { address: normaliseAddress(match[1]!), operandIndex };
}

/** `/address/0x401234` → `0x401234`, ou `null`. */
export function parseAddressOnly(target: string): string | null {
	const match = new RegExp(`^/address/(${ADDRESS})$`).exec(target);
	return match ? normaliseAddress(match[1]!) : null;
}

/** `/function/0x401000/local/<nom>` → `{ address, name }`, ou `null`. */
export function parseVariableTarget(target: string): { address: string; name: string } | null {
	const match = new RegExp(`^/function/(${ADDRESS})(?::[^/]+)?/local/(.+)$`).exec(target);
	return match ? { address: normaliseAddress(match[1]!), name: match[2]! } : null;
}

export const operandTarget = (address: string, operandIndex: number): string => `/address/${address}/operand/${operandIndex}`;

/** `hex | dec | oct | bin | char | default | enum:<type>`. */
export function isFormat(value: string): boolean {
	return /^(hex|dec|oct|bin|char|default)$/.test(value) || /^enum:\S+$/.test(value);
}

// ------------------------------------------------------------------ éditions

/** Ce que le service sait résoudre : adresses du service → adresses Ghidra. */
export interface AddressResolver {
	/** Adresse du service → adresse Ghidra (`0x101234`), ou `null`. */
	toGhidra(address: string): string | null;
	/** Fonction qui contient l'adresse (adresse du service) → entrée en adresse Ghidra, ou `null`. */
	enclosing(address: string): string | null;
	/** Nom de la fonction (adresse Ghidra), pour les libellés. */
	nameOf(ghidraEntry: string): string | null;
}

export interface EditExtra {
	token?: unknown;
	constant?: unknown;
}

export type EditPlan =
	| {
			ok: true;
			op: string;
			/** Charge utile complète de la requête de session (adresses Ghidra). */
			payload: Record<string, unknown>;
			/** Cible de journal avant résolution de l'opérande (`/address/0x401234/operand/-1`…). */
			target: string;
			/** Adresse du service qui fait foi pour `invalidate` (fonction ou instruction). */
			address: string;
			/** Fonction (adresse Ghidra) : sert à nommer le libellé. */
			function: string;
			/** `convert`/`equate` : le listing change aussi, le modèle est ré-exporté. */
			reexport: boolean;
			/** Libellé de journal (complété par `editLabel` une fois le résultat connu). */
			constant?: string;
			value: string;
	  }
	| { ok: false; code: string; message: string };

const fail = (code: string, message: string): { ok: false; code: string; message: string } => ({ ok: false, code, message });

function constantText(constant: unknown): string | { ok: false; code: string; message: string } | undefined {
	if (constant === undefined || constant === null) return undefined;
	if (typeof constant === "number" && Number.isFinite(constant)) return String(constant);
	if (typeof constant === "string") return constant.length > 0 ? constant : undefined;
	return fail("invalid-request", "\"constant\" must be a string.");
}

/** Une action `/edits` du décompileur avancé → requête de session. Rien n'est envoyé si elle est refusée. */
export function buildEditPlan(action: DecompilerAction, target: string, value: string, extra: EditExtra, resolver: AddressResolver): EditPlan {
	const unsupported = (): EditPlan => fail("unsupported-target", `The location "${target}" is not supported by "${action}".`);
	if (action === "convert" || action === "equate") {
		const parsed = parseOperandTarget(target);
		if (!parsed) return unsupported();
		if (action === "convert" && !isFormat(value)) {
			return fail("invalid-format", `"${value}" is not a format (hex, dec, oct, bin, char, default or enum:<type>).`);
		}
		const constant = constantText(extra.constant);
		if (typeof constant === "object") return constant;
		const address = resolver.toGhidra(parsed.address);
		const fn = resolver.enclosing(parsed.address);
		if (address === null) return unsupported();
		if (fn === null) return fail("function-not-found", `No function contains ${parsed.address}.`);
		const payload: Record<string, unknown> = { function: fn, address, operandIndex: parsed.operandIndex };
		if (constant !== undefined) payload.constant = constant;
		if (action === "convert") payload.format = value;
		else payload.name = value;
		return {
			ok: true,
			op: action === "convert" ? "decompiler.convert" : "decompiler.equate",
			payload,
			target,
			address: parsed.address,
			function: fn,
			reexport: true,
			...(constant === undefined ? {} : { constant }),
			value,
		};
	}
	if (action === "split-var" || action === "merge-vars") {
		const parsed = parseVariableTarget(target);
		if (!parsed) return unsupported();
		const token = parseTokenId(extra.token);
		if (token === null) return fail("invalid-request", "A \"token\" (t0, t12…) is required.");
		if (action === "merge-vars" && value.length === 0) return fail("invalid-request", "The name of the variable to merge is required.");
		const fn = resolver.toGhidra(parsed.address);
		if (fn === null) return unsupported();
		const payload: Record<string, unknown> = { function: fn, token };
		if (action === "merge-vars") payload.other = value;
		return {
			ok: true,
			op: action === "split-var" ? "decompiler.splitVar" : "decompiler.mergeVars",
			payload,
			target,
			address: parsed.address,
			function: fn,
			reexport: false,
			value,
		};
	}
	// call-override
	const callAddress = parseAddressOnly(target);
	if (callAddress === null) return unsupported();
	const ghidra = resolver.toGhidra(callAddress);
	const fn = resolver.enclosing(callAddress);
	if (ghidra === null) return unsupported();
	if (fn === null) return fail("function-not-found", `No function contains ${callAddress}.`);
	return {
		ok: true,
		op: "decompiler.callOverride",
		payload: { function: fn, callAddress: ghidra, signature: value },
		target,
		address: callAddress,
		function: fn,
		reexport: false,
		value,
	};
}

/** Résultat d'une écriture de la session, au format commun du journal. */
export interface EditOutcome {
	before: string;
	after: string;
	/** `convert` / `equate` : nom écrit, valeur, opérande réellement touché. */
	equate?: { name: string; value: number; operandIndex: number; addressDelta: number };
	/** `split-var` / `merge-vars` : nom résultant. */
	variable?: string;
}

const text = (value: unknown): string => (typeof value === "string" ? value : "");

/** Corps rendu par la session → `EditOutcome` ; `null` si `before` / `after` manquent. */
export function parseOutcome(action: DecompilerAction, result: Record<string, unknown>): EditOutcome | null {
	if (typeof result.before !== "string" || typeof result.after !== "string") {
		// `callOverride` : `before` / `after` sont des signatures, `""` = aucun ; un champ absent n'est pas « aucun ».
		return null;
	}
	const outcome: EditOutcome = { before: result.before, after: result.after };
	if (action === "convert" || action === "equate") {
		const operandIndex = typeof result.operandIndex === "number" ? result.operandIndex : -1;
		outcome.equate = {
			name: text(result.name),
			value: typeof result.value === "number" ? result.value : 0,
			operandIndex,
			addressDelta: typeof result.addressDelta === "number" ? result.addressDelta : 0,
		};
	} else if (action === "split-var" || action === "merge-vars") {
		outcome.variable = text(result.variable);
	}
	return outcome;
}

/** Cible de journal : pour `convert` / `equate`, l'opérande **réellement** touché remplace `-1`. */
export function journalTarget(action: DecompilerAction, plan: { target: string; address: string }, outcome: EditOutcome): string {
	if ((action === "convert" || action === "equate") && outcome.equate && outcome.equate.operandIndex >= 0) {
		// la constante d'un argument d'appel porte l'adresse du CALL : la session rend l'écart vers l'instruction qui la porte
		const moved = outcome.equate.addressDelta === 0 ? plan.address : `0x${(Number.parseInt(plan.address, 16) + outcome.equate.addressDelta).toString(16)}`;
		return operandTarget(moved, outcome.equate.operandIndex);
	}
	return plan.target;
}

const hexValue = (value: number): string => (value < 0 ? `-0x${(-value).toString(16)}` : `0x${value.toString(16)}`);

/** Libellé de journal : `Convert 0x10 to hex`, `Set equate FLAG_X`, `Split f:x`, `Merge a into b`, `Override call at 0x401234`. */
export function editLabel(
	action: DecompilerAction,
	input: { value: string; constant?: string; address: string; variable: string; functionName: string },
	outcome: EditOutcome,
): string {
	const literal = input.constant ?? (outcome.equate ? hexValue(outcome.equate.value) : "constant");
	switch (action) {
		case "convert":
			if (input.value === "default") return `Clear conversion of ${literal}`;
			return `Convert ${literal} to ${input.value.startsWith("enum:") ? `enum ${input.value.slice("enum:".length)}` : input.value}`;
		case "equate":
			return input.value.length === 0 ? `Clear equate of ${literal}` : `Set equate ${input.value}`;
		case "split-var":
			return `Split ${input.functionName}:${input.variable}`;
		case "merge-vars":
			return `Merge ${input.value} into ${input.variable}`;
		case "call-override":
			return input.value.length === 0 ? `Clear call override at ${input.address}` : `Override call at ${input.address}`;
	}
}

// ------------------------------------------------------------------ rejeu

/** Une entrée de journal vue par le rejeu (sous-ensemble de `Edit`). */
export interface ReplayEntry {
	action: string;
	target: string;
	before: string | null;
	after: string | null;
}

export type ReplayPlan = {
	action: DecompilerAction;
	/** Côté voulu, **opaque**, renvoyé tel quel à `decompiler.restore`. */
	state: string;
	/** Adresse du service qui désigne la fonction : l'adresse elle-même (`direct`) ou celle qui la contient. */
	address: string;
	direct: boolean;
	/** Champs d'adresse de la requête, en adresses du **service** (le service les convertit). */
	operandIndex?: number;
	addressField?: "address" | "callAddress";
};

/** `undo` → côté `before`, `redo` → côté `after` ; `null` si l'entrée est illisible ou si ce côté manque. */
export function replayPlan(entry: ReplayEntry, direction: "undo" | "redo"): ReplayPlan | null {
	if (!isDecompilerAction(entry.action)) return null;
	const state = direction === "undo" ? entry.before : entry.after;
	if (state === null) return null;
	const action = entry.action;
	if (action === "convert" || action === "equate") {
		const parsed = parseOperandTarget(entry.target);
		if (!parsed || parsed.operandIndex < 0) return null;
		return { action, state, address: parsed.address, direct: false, operandIndex: parsed.operandIndex, addressField: "address" };
	}
	if (action === "split-var" || action === "merge-vars") {
		const parsed = parseVariableTarget(entry.target);
		return parsed ? { action, state, address: parsed.address, direct: true } : null;
	}
	const address = parseAddressOnly(entry.target);
	return address ? { action, state, address, direct: false, addressField: "callAddress" } : null;
}

/** Charge utile de `decompiler.restore` (adresses Ghidra fournies par l'appelant). */
export function restorePayload(plan: ReplayPlan, ghidra: { function: string; address: string }): Record<string, unknown> {
	const payload: Record<string, unknown> = { function: ghidra.function, action: plan.action, state: plan.state };
	if (plan.addressField) payload[plan.addressField] = ghidra.address;
	if (plan.operandIndex !== undefined) payload.operandIndex = plan.operandIndex;
	return payload;
}
