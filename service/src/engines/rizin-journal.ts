/**
 * Journal d'édition Rizin : logique pure (sans moteur ni HTTP) pour être testable
 * directement. Le service s'appuie dessus pour `/edits`, `undo`, `redo`,
 * `edits/current` et le rejeu au démarrage.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

/** Entrée du journal, même forme que `Edit` côté référence. */
/** Actions structurelles portées sur rizin (B2). */
/** Commande rizin native tapée dans la barre (mutations déjà validées par la garde). */
export type RzNativeAction = "native";

export type RzStructureAction =
	| "create-function"
	| "delete-function"
	| "undefine"
	| "define-data"
	| "define-string";

/** Actions de la famille « fonctions » du clic droit (T3). */
export type RzFunctionAction = "set-cc" | "noreturn" | "clear-noreturn";

/** Actions de la famille « globales et données » du clic droit (T4). */
export type RzGlobalAction =
	| "create-global"
	| "convert-global"
	| "rename-global"
	| "retype-global"
	| "delete-global"
	| "rename-flag";

/** Actions de la famille « types et structures » du clic droit (T5). */
export type RzTypeAction = "create-type" | "edit-type" | "delete-type";

export interface RzJournalEntry {
	id: string;
	action:
		| "rename"
		| "comment"
		| "retype"
		| "signature"
		| RzStructureAction
		| RzFunctionAction
		| RzGlobalAction
		| RzTypeAction
		| RzNativeAction;
	/**
	 * Commandes rizin exactes à rejouer, dans l'ordre. Renseigné pour les
	 * actions **structurelles** : `Cd <taille>` dépend du type résolu au moment
	 * de l'édition, on ne peut pas le recalculer à partir de `after` seul.
	 */
	commands?: string[];
	target: string;
	label: string;
	before: string | null;
	after: string | null;
	at: string;
}

export interface RzJournal {
	entries: RzJournalEntry[];
	cursor: number;
}

export const RZ_JOURNAL_FORMAT = 1;

export type RzTarget =
	| { kind: "function" | "address"; address: number }
	| { kind: "var"; functionAddress: number; name: string };

/** Cibles d'édition : `/function/0x…`, `/address/0x…`, `/rz-var/0x…/<nom>`. */
export function parseRzTarget(target: string): RzTarget | null {
	const functionMatch = /^\/function\/(0x[0-9a-f]+)(?::Code_x86_64)?$/i.exec(target);
	if (functionMatch) return { kind: "function", address: Number.parseInt(functionMatch[1]!, 16) };
	const addressMatch = /^\/address\/(0x[0-9a-f]+)$/i.exec(target);
	if (addressMatch) return { kind: "address", address: Number.parseInt(addressMatch[1]!, 16) };
	const varMatch = /^\/rz-var\/(0x[0-9a-f]+)\/([A-Za-z_][\w.]*)$/i.exec(target);
	if (varMatch) {
		return { kind: "var", functionAddress: Number.parseInt(varMatch[1]!, 16), name: varMatch[2]! };
	}
	return null;
}

/** Ajoute une entrée et **tronque le redo** : éditer après un undo repart de là. */
export function journalRecord(journal: RzJournal, entry: Omit<RzJournalEntry, "id" | "at">): RzJournal {
	const kept = journal.entries.slice(0, journal.cursor);
	const full: RzJournalEntry = {
		id: `${Date.now()}-${kept.length}`,
		at: new Date().toISOString(),
		...entry,
	};
	return { entries: [...kept, full], cursor: kept.length + 1 };
}

/** Entrée visée par un undo/redo, avec la valeur à appliquer. `null` = rien à faire. */
export function journalStep(
	journal: RzJournal,
	direction: "undo" | "redo",
): { entry: RzJournalEntry; value: string } | null {
	if (direction === "undo") {
		const entry = journal.entries[journal.cursor - 1];
		if (!entry) return null;
		return { entry, value: entry.before ?? "" };
	}
	const entry = journal.entries[journal.cursor];
	if (!entry) return null;
	return { entry, value: entry.after ?? "" };
}

/** Réponse `EditState`, identique en forme à celle de l'ancien moteur. */
export function editStatePayload(journal: RzJournal, engine: "rizin"): Record<string, unknown> {
	const undo = journal.entries.slice(0, journal.cursor);
	const redo = journal.entries.slice(journal.cursor);
	return {
		epoch: 0,
		engine,
		undo,
		redo: [...redo].reverse(),
		canUndo: undo.length > 0,
		canRedo: redo.length > 0,
	};
}

/** Migration de l'ancien `rizin-edits.json` (renames + comments) vers un journal. */
export function journalMigrate(legacy: {
	renames: Array<{ address: string; name: string }>;
	comments: Array<{ address: string; text: string }>;
}): RzJournal {
	const at = new Date(0).toISOString();
	const entries: RzJournalEntry[] = [];
	for (const rename of legacy.renames) {
		entries.push({
			id: `legacy-rename-${rename.address}`,
			action: "rename",
			target: `/function/${rename.address}:Code_x86_64`,
			label: `Rename → ${rename.name}`,
			before: null,
			after: rename.name,
			at,
		});
	}
	for (const comment of legacy.comments) {
		entries.push({
			id: `legacy-comment-${comment.address}`,
			action: "comment",
			target: `/address/${comment.address}`,
			label: "Comment",
			before: null,
			after: comment.text,
			at,
		});
	}
	return { entries, cursor: entries.length };
}

/** Lecture du journal ; `null` si absent ou d'un format antérieur (ignoré). */
export function readJournalFile(path: string): RzJournal | null {
	if (!existsSync(path)) return null;
	try {
		const raw = JSON.parse(readFileSync(path, "utf8")) as {
			format?: unknown;
			entries?: unknown;
			cursor?: unknown;
		};
		if (raw.format !== RZ_JOURNAL_FORMAT || !Array.isArray(raw.entries)) return null;
		const entries = raw.entries as RzJournalEntry[];
		const cursor =
			typeof raw.cursor === "number"
				? Math.min(Math.max(raw.cursor, 0), entries.length)
				: entries.length;
		return { entries, cursor };
	} catch {
		return null;
	}
}

export function writeJournalFile(path: string, journal: RzJournal): void {
	mkdirSync(dirname(path), { recursive: true });
	writeFileSync(
		path,
		JSON.stringify({ format: RZ_JOURNAL_FORMAT, entries: journal.entries, cursor: journal.cursor }, null, "\t"),
	);
}

/**
 * Variables d'une fonction d'après `afvl` : `var unknown_t var_b8h @ stack - 0xb8`
 * donne `var_b8h` → `unknown_t`. Les arguments (`arg1`…) et les registres n'y
 * sont pas : rz-ghidra les nomme lui-même (`param_1`, `iVar7`).
 */
export function rzVariablesFromAfvl(raw: string): Map<string, string> {
	const variables = new Map<string, string>();
	for (const line of raw.split("\n")) {
		// Le type peut contenir des espaces (`char *var_b8h`) : on prend tout ce
		// qui précède le nom, puis le nom juste avant `@`.
		// Rizin colle le `*` au nom (`var char *var_10h @ …`) : le type peut donc
		// finir par un astérisque sans espace avant le nom.
		const match = /^var\s+(.*?)\s*([A-Za-z_][\w.]*)\s+@/.exec(line.trim());
		if (match) variables.set(match[2]!, match[1]!);
	}
	return variables;
}

/**
 * Seules les variables connues de Rizin portent une cible d'édition : celles que
 * rz-ghidra invente (`iVar7`, `param_1`) n'en ont pas, un clic ne doit pas
 * promettre un renommage qui n'aurait aucun effet.
 */
export function makeVarTarget(
	functionAddress: number,
	variables: ReadonlyMap<string, string> | ReadonlySet<string>,
): (text: string) => string | null {
	const known = variables instanceof Map ? new Set(variables.keys()) : variables;
	const address = `0x${functionAddress.toString(16)}`;
	return (text: string) => (known.has(text) ? `/rz-var/${address}/${text}` : null);
}

/** Adresse Rizin : toujours en hexadécimal (jamais l'entier décimal). */
export function hexAddress(value: number): string {
	return `0x${value.toString(16)}`;
}

/** État d'une fonction lu dans `afij` (nom, convention, noreturn, signature). */
export interface RzFunctionState {
	address: number;
	name: string;
	cc: string | null;
	noreturn: boolean;
	signature: string | null;
	/** Noms d'arguments dans l'ordre, pour vérifier `afs`. */
	params?: string[];
}

export type RzFunctionPlan =
	| { ok: true; commands: string[]; label: string; before: string | null; after: string | null }
	| { ok: false; code: string; message: string; status: number };

/**
 * Traduit une action « fonction » (T3) en commandes rizin, à partir de l'état
 * réellement lu dans `afij` et de la liste `afclj`. Toute la validation est ici
 * (pure) : aucune commande client, seulement une convention **de la liste** et
 * une adresse déjà parsée.
 */
export function planRzFunctionEdit(
	action: RzFunctionAction,
	state: RzFunctionState,
	value: string,
	ccList: readonly string[],
): RzFunctionPlan {
	const at = hexAddress(state.address);
	// Nom et signature viennent du binaire analysé : jamais de métacaractère de
	// commande rizin dans une commande construite (le `;` final de `afij` est
	// retiré, il fait partie de la syntaxe du prototype, pas du nom).
	const signature = state.signature?.replace(/;\s*$/, "").trim() ?? "";
	const unsafe = (text: string) => /[;|`]|\$\(|>|"|\\|\r|\n/.test(text);
	if (unsafe(state.name) || unsafe(signature)) {
		return {
			ok: false,
			code: "unsafe-name",
			message: `Refusing to build a command from an unsafe function name or signature (${JSON.stringify(state.name)}).`,
			status: 422,
		};
	}
	if (action === "set-cc") {
		const cc = value.trim();
		if (!ccList.includes(cc)) {
			return {
				ok: false,
				code: "invalid-cc",
				message: `"${cc}" is not a calling convention of this engine (${ccList.join(", ")}).`,
				status: 400,
			};
		}
		return {
			ok: true,
			commands: [`afc ${cc} @ ${at}`],
			label: `Calling convention of ${state.name} → ${cc}`,
			before: `cc:${state.cc ?? "none"}`,
			after: `cc:${cc}`,
		};
	}
	if (action === "noreturn") {
		if (state.noreturn) {
			return { ok: false, code: "already-noreturn", message: `${state.name} is already noreturn.`, status: 409 };
		}
		return {
			ok: true,
			commands: [`tn ${at}`],
			label: `Mark ${state.name} as noreturn`,
			before: "noreturn:false",
			after: "noreturn:true",
		};
	}
	if (!state.noreturn) {
		return { ok: false, code: "not-noreturn", message: `${state.name} is not marked noreturn.`, status: 409 };
	}
	// `tn-` seul ne remet pas `fcn->is_noreturn` à faux dans rizin 0.9.1 ; `afs`
	// avec un prototype `void` le fait (set_type réécrit le drapeau), sans
	// toucher au C produit (le retour est ignoré par rz-ghidra).
	const commands = [`tn- ${state.name}`];
	if (signature.length > 0) {
		commands.push(`afs ${JSON.stringify(`void ${signature};`)} @ ${at}`);
	}
	return {
		ok: true,
		commands,
		label: `Clear noreturn on ${state.name}`,
		before: "noreturn:true",
		after: "noreturn:false",
	};
}

/** État d'une globale/donnée à une adresse, lu dans `avglj` + `fl`. */
export interface RzGlobalState {
	address: number;
	kind: "global" | "flag" | "none";
	/** Nom de la globale typée, ou nom court du flag (`g_count`). */
	name: string | null;
	/** Type de la globale typée (`int`, `char[4]`…), sinon `null`. */
	type: string | null;
	/** Nom exact du flag rizin (`obj.g_count`), pour `fr`. */
	flagName: string | null;
}

export type RzGlobalPlan =
	| { ok: true; commands: string[]; label: string; before: string | null; after: string | null }
	| { ok: false; code: string; message: string; status: number };

const C_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** Métacaractères refusés dans un nom ou un type construit depuis le binaire. */
const UNSAFE_TEXT = /[;|`]|\$\(|>|"|\\|\r|\n/;
const MAX_TYPE = 120;

const isCIdentifier = (text: string): boolean => C_IDENTIFIER.test(text) && text.length <= 80;

/**
 * Type canonique rizin, ou `null` si le type n'existe pas dans `tj`. Gère les
 * pointeurs, tableaux et qualificateurs (`Pair`, `struct Pair`, `char[4]`,
 * `unsigned long *`, `foo_t`). `index` vient de `tj` (nom → kind).
 */
export function canonicalRzType(input: string, index: ReadonlyMap<string, string>): string | null {
	let text = input.trim().replace(/\s+/g, " ");
	if (text.length === 0 || text.length > MAX_TYPE) return null;
	text = text.replace(/\b(const|volatile|restrict)\b/g, "").replace(/\s+/g, " ").trim();
	let suffix = "";
	for (;;) {
		const array = /\[\d*\]$/.exec(text);
		if (!array) break;
		suffix = `${array[0]}${suffix}`;
		text = text.slice(0, array.index).trim();
	}
	while (text.endsWith("*")) {
		suffix = `*${suffix}`;
		text = text.slice(0, -1).trim();
	}
	if (text.length === 0) return null;
	const qualified = /^(struct|union|enum)\s+([A-Za-z_][A-Za-z0-9_]*)$/.exec(text);
	if (qualified) {
		const kind = index.get(qualified[2]!);
		if (kind !== qualified[1]) return null;
		return `${qualified[1]} ${qualified[2]}${suffix}`;
	}
	const kind = index.get(text);
	if (kind === "struct" || kind === "union" || kind === "enum") return `${kind} ${text}${suffix}`;
	if (kind !== undefined) return `${text}${suffix}`;
	// Mots-clés C sans entrée `tj` : `unsigned`, `signed`, `long`… restent
	// acceptés par rizin (mesuré : `unsigned` repris tel quel).
	const keywords = new Set(["void", "char", "short", "int", "long", "unsigned", "signed", "float", "double", "_Bool", "bool"]);
	const words = text.split(" ").filter(Boolean);
	if (words.length > 0 && words.every((word) => keywords.has(word))) return `${text}${suffix}`;
	return null;
}

/** Plan préparé (type canonique) avant toute commande. */
export type RzGlobalPrepared =
	| {
			ok: true;
			commands: string[];
			label: string;
			before: string | null;
			after: string | null;
			wantedName: string | null;
			wantedType: string | null;
	  }
	| { ok: false; code: string; message: string; status: number };

/**
 * Valide une action globale **avant** d'envoyer une commande : résout le type
 * dans la base rizin (un inconnu ne produit aucune commande), puis construit le
 * plan avec le type canonique (journalisé ensuite depuis `avglj`).
 */
export function prepareRzGlobalEdit(
	action: RzGlobalAction,
	state: RzGlobalState,
	value: string,
	typeIndex: ReadonlyMap<string, string>,
): RzGlobalPrepared {
	let editValue = value;
	let wantedName: string | null = null;
	let wantedType: string | null = null;
	if (action === "create-global") {
		let body: { name?: unknown; type?: unknown };
		try {
			body = JSON.parse(value) as { name?: unknown; type?: unknown };
		} catch {
			return { ok: false, code: "invalid-request", message: "create-global expects {name,type}.", status: 400 };
		}
		if (typeof body.name !== "string" || typeof body.type !== "string") {
			return { ok: false, code: "invalid-request", message: "create-global expects {name,type}.", status: 400 };
		}
		const canonical = canonicalRzType(body.type, typeIndex);
		if (canonical === null) {
			return {
				ok: false,
				code: "invalid-type",
				message: `"${body.type}" is not a type known by this engine (struct/union/enum/typedef/base).`,
				status: 400,
			};
		}
		wantedName = body.name.trim();
		wantedType = canonical;
		editValue = JSON.stringify({ name: wantedName, type: canonical });
	} else if (action === "convert-global" || action === "retype-global") {
		const canonical = canonicalRzType(value, typeIndex);
		if (canonical === null) {
			return {
				ok: false,
				code: "invalid-type",
				message: `"${value}" is not a type known by this engine (struct/union/enum/typedef/base).`,
				status: 400,
			};
		}
		wantedType = canonical;
		wantedName = state.name;
		editValue = canonical;
	} else if (action === "rename-global" || action === "rename-flag") {
		wantedName = value.trim();
		if (action === "rename-global") wantedType = state.type;
	}
	const plan = planRzGlobalEdit(action, state, editValue);
	if (!plan.ok) return plan;
	return { ...plan, wantedName, wantedType };
}

/**
 * Vérifie l'état relu après commande. Si l'effet n'est pas exactement celui
 * demandé, rend les commandes **inverses** à exécuter avant toute persistance.
 */
export function verifyRzGlobalEdit(
	action: RzGlobalAction,
	before: RzGlobalState,
	after: RzGlobalState,
	wantedName: string | null,
	wantedType: string | null,
): { ok: true } | { ok: false; inverse: string[] } {
	const normalize = (text: string | null): string => (text ?? "").replace(/\s+/g, "").trim();
	const ok =
		action === "delete-global"
			? after.kind !== "global"
			: action === "rename-flag"
				? after.kind === "flag" && (after.name === wantedName || after.flagName === wantedName)
				: after.kind === "global" &&
					after.name === wantedName &&
					normalize(after.type) === normalize(wantedType ?? before.type);
	if (ok) return { ok: true };
	const inverse: string[] = [];
	if ((action === "create-global" || action === "convert-global") && after.kind === "global" && after.name) {
		inverse.push(`avgm ${after.name}`);
	} else if (action === "rename-global" && after.kind === "global" && after.name && before.name) {
		inverse.push(`avgn ${after.name} ${before.name}`);
	} else if (action === "retype-global" && after.kind === "global" && before.name && before.type) {
		inverse.push(`avgt ${before.name} ${JSON.stringify(before.type)}`);
	} else if (action === "rename-flag" && after.kind === "flag" && after.flagName && before.flagName && after.flagName !== before.flagName) {
		inverse.push(`fr ${after.flagName} ${before.flagName}`);
	}
	return { ok: false, inverse };
}

/**
 * Traduit une action « globale/donnée » (T4) en commandes rizin. Tout est
 * validé ici, à partir de l'état réellement lu : nom C, type sans
 * métacaractère, adresse déjà parsée. `value` porte le nom, le type, ou un
 * objet JSON `{name,type}` pour `create-global`.
 */
export function planRzGlobalEdit(action: RzGlobalAction, state: RzGlobalState, value: string): RzGlobalPlan {
	const at = hexAddress(state.address);
	const stateName = state.name ?? "";
	const stateType = state.type ?? "";
	const flagName = state.flagName ?? "";
	if (UNSAFE_TEXT.test(stateName) || UNSAFE_TEXT.test(stateType) || UNSAFE_TEXT.test(flagName)) {
		return {
			ok: false,
			code: "unsafe-name",
			message: `Refusing to build a command from an unsafe name or type (${JSON.stringify(stateName)}).`,
			status: 422,
		};
	}
	const checkType = (
		type: string,
	): { ok: true; type: string } | { ok: false; code: string; message: string; status: number } => {
		const clean = type.trim();
		if (clean.length === 0 || clean.length > MAX_TYPE || UNSAFE_TEXT.test(clean)) {
			return {
				ok: false,
				code: "invalid-type",
				message: "A type is required and must be a C type without command metacharacters.",
				status: 400,
			};
		}
		return { ok: true, type: clean };
	};
	if (action === "create-global" || action === "convert-global") {
		if (state.kind === "global") {
			return { ok: false, code: "already-global", message: `${at} already has a typed global.`, status: 409 };
		}
		let name: string;
		let type: string;
		if (action === "convert-global") {
			if (state.kind !== "flag" || !flagName) {
				return { ok: false, code: "not-a-flag", message: `${at} has no flag to convert.`, status: 409 };
			}
			name = stateName;
			const typed = checkType(value);
			if (!typed.ok) return typed;
			type = typed.type;
		} else {
			let parsed: unknown;
			try {
				parsed = JSON.parse(value);
			} catch {
				return { ok: false, code: "invalid-request", message: "create-global expects {name,type}.", status: 400 };
			}
			const body = parsed as { name?: unknown; type?: unknown };
			if (typeof body?.name !== "string" || typeof body?.type !== "string") {
				return { ok: false, code: "invalid-request", message: "create-global expects {name,type}.", status: 400 };
			}
			name = body.name.trim();
			if (!isCIdentifier(name)) {
				return { ok: false, code: "invalid-name", message: `"${name}" is not a C identifier.`, status: 400 };
			}
			const typed = checkType(body.type);
			if (!typed.ok) return typed;
			type = typed.type;
		}
		if (!isCIdentifier(name)) {
			return { ok: false, code: "invalid-name", message: `"${name}" is not a C identifier.`, status: 400 };
		}
		return {
			ok: true,
			commands: [`avga ${name} ${JSON.stringify(type)} @ ${at}`],
			label: `${action === "convert-global" ? "Convert flag to global" : "Create global"} ${name}: ${type} at ${at}`,
			before: state.kind === "flag" ? `flag:${flagName}` : "none",
			after: `global:${name}:${type}`,
		};
	}
	if (action === "rename-global" || action === "retype-global" || action === "delete-global") {
		if (state.kind !== "global" || !state.name) {
			return { ok: false, code: "not-a-global", message: `${at} has no typed global.`, status: 409 };
		}
		if (action === "delete-global") {
			return {
				ok: true,
				commands: [`avgm ${state.name}`],
				label: `Remove global ${state.name}`,
				before: `global:${state.name}:${stateType}`,
				after: "none",
			};
		}
		if (action === "rename-global") {
			const name = value.trim();
			if (!isCIdentifier(name)) {
				return { ok: false, code: "invalid-name", message: `"${name}" is not a C identifier.`, status: 400 };
			}
			return {
				ok: true,
				commands: [`avgn ${state.name} ${name}`],
				label: `Rename global ${state.name} → ${name}`,
				before: `global:${state.name}:${stateType}`,
				after: `global:${name}:${stateType}`,
			};
		}
		const typed = checkType(value);
		if (!typed.ok) return typed;
		return {
			ok: true,
			commands: [`avgt ${state.name} ${JSON.stringify(typed.type)}`],
			label: `Change type of ${state.name} → ${typed.type}`,
			before: `global:${state.name}:${stateType}`,
			after: `global:${state.name}:${typed.type}`,
		};
	}
	// rename-flag
	if (state.kind !== "flag" || !flagName) {
		return { ok: false, code: "not-a-flag", message: `${at} has no flag to rename.`, status: 409 };
	}
	const name = value.trim();
	if (!isCIdentifier(name)) {
		return { ok: false, code: "invalid-name", message: `"${name}" is not a C identifier.`, status: 400 };
	}
	return {
		ok: true,
		commands: [`fr ${flagName} ${name}`],
		label: `Rename flag ${flagName} → ${name}`,
		before: `flag:${flagName}`,
		after: `flag:${name}`,
	};
}

/** Déclaration C complète d'un enum depuis `tej` (jamais `tec`, tronqué). */
export function enumDeclarationFromTej(name: string, raw: string): string | null {
	const start = raw.indexOf("{");
	if (start < 0) return null;
	let parsed: { values?: Record<string, unknown> } | null = null;
	try {
		parsed = JSON.parse(raw.slice(start)) as { values?: Record<string, unknown> };
	} catch {
		return null;
	}
	const values = parsed?.values;
	if (!values || typeof values !== "object") return null;
	const members = Object.entries(values).map(([member, value]) => `${member} = ${String(value)}`);
	if (members.length === 0) return null;
	return `enum ${name} { ${members.join(", ")} };`;
}

/** État d'un type nommé, lu dans `tj` + sa déclaration (`tsc/tec/ttc`). */
export interface RzTypeState {
	name: string;
	kind: string;
	declaration: string | null;
	/** Fonctions et globales qui utilisent ce type (noms lisibles). */
	usages: string[];
}

export type RzTypeDefinition = { name: string; kind: string; declaration: string };

export type RzTypeParse =
	| { ok: true; definition: RzTypeDefinition }
	| { ok: false; code: string; message: string; status: number };

const TYPEDEF_NAME = /^typedef\s+.+?\s+([A-Za-z_][A-Za-z0-9_]*)\s*;$/s;

/**
 * Valide une déclaration C destinée à `td`. Une seule définition, un nom C,
 * pas de métacaractère de commande (`"` `\` backtick `$(`), sauts de ligne
 * remplacés par des espaces, longueur bornée.
 */
export function parseRzTypeDeclaration(input: string): RzTypeParse {
	let declaration = input.replace(/\r?\n/g, " ").replace(/\s+/g, " ").trim();
	if (declaration.length === 0) {
		return { ok: false, code: "invalid-declaration", message: "A type declaration is required.", status: 400 };
	}
	if (declaration.length > 4000) {
		return { ok: false, code: "invalid-declaration", message: "Type declaration is too long (max 4000).", status: 400 };
	}
	if (/["\\`]|\$\(/.test(declaration)) {
		return {
			ok: false,
			code: "invalid-declaration",
			message: 'A type declaration cannot contain `"`, `\\`, backtick or `$(`.',
			status: 400,
		};
	}
	if (!declaration.endsWith(";")) {
		return { ok: false, code: "invalid-declaration", message: "A type declaration must end with `;`.", status: 400 };
	}
	const definitions = [...declaration.matchAll(/\b(struct|union|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{/g)];
	if (definitions.length > 1) {
		return {
			ok: false,
			code: "invalid-declaration",
			message: "A type declaration must define exactly one type.",
			status: 400,
		};
	}
	if (definitions.length === 1) {
		const kind = definitions[0]![1]!;
		const name = definitions[0]![2]!;
		if (!declaration.includes("}")) {
			return { ok: false, code: "invalid-declaration", message: "Unclosed type body.", status: 400 };
		}
		return { ok: true, definition: { name, kind, declaration } };
	}
	if (declaration.includes("{")) {
		return {
			ok: false,
			code: "invalid-declaration",
			message: "Anonymous or typedef struct declarations are not supported here.",
			status: 400,
		};
	}
	const typedef = TYPEDEF_NAME.exec(declaration);
	if (typedef) return { ok: true, definition: { name: typedef[1]!, kind: "typedef", declaration } };
	return {
		ok: false,
		code: "invalid-declaration",
		message: "Declaration must be `struct/union/enum Name { … };` or `typedef … Name;`.",
		status: 400,
	};
}

export type RzTypePrepared =
	| {
			ok: true;
			commands: string[];
			label: string;
			before: string | null;
			after: string | null;
			name: string;
			kind: string;
			declaration: string;
	  }
	| { ok: false; code: string; message: string; status: number };

/** Planifie create/edit/delete d'un type, avant toute commande. */
export function prepareRzTypeEdit(action: RzTypeAction, state: RzTypeState, value: string): RzTypePrepared {
	if (action === "delete-type") {
		if (state.declaration === null) {
			return { ok: false, code: "unknown-type", message: `Type "${state.name}" does not exist.`, status: 404 };
		}
		if (state.usages.length > 0) {
			return {
				ok: false,
				code: "type-in-use",
				message: `Type "${state.name}" is used by ${state.usages.slice(0, 8).join(", ")}${state.usages.length > 8 ? "…" : ""}; remove those uses first.`,
				status: 409,
			};
		}
		return {
			ok: true,
			commands: [`t- ${state.name}`],
			label: `Delete type ${state.name}`,
			before: state.declaration,
			after: null,
			name: state.name,
			kind: state.kind,
			declaration: state.declaration,
		};
	}
	const parsed = parseRzTypeDeclaration(value);
	if (!parsed.ok) return parsed;
	const definition = parsed.definition;
	if (action === "create-type" && state.declaration !== null) {
		return { ok: false, code: "type-exists", message: `Type "${definition.name}" already exists.`, status: 409 };
	}
	if (action === "edit-type") {
		if (state.declaration === null) {
			return { ok: false, code: "unknown-type", message: `Type "${state.name}" does not exist.`, status: 404 };
		}
		if (definition.name !== state.name || definition.kind !== state.kind) {
			return {
				ok: false,
				code: "wrong-type",
				message: `The declaration must redefine exactly ${state.kind} ${state.name}.`,
				status: 400,
			};
		}
	}
	const commands =
		action === "edit-type"
			? [`t- ${definition.name}`, `td ${JSON.stringify(definition.declaration)}`]
			: [`td ${JSON.stringify(definition.declaration)}`];
	return {
		ok: true,
		commands,
		label:
			action === "create-type"
				? `Create ${definition.kind} ${definition.name}`
				: `Edit ${definition.kind} ${definition.name}`,
		before: state.declaration,
		after: `type:${definition.name}:${definition.kind}`,
		name: definition.name,
		kind: definition.kind,
		declaration: definition.declaration,
	};
}

export interface RzTypeAfter {
	exists: boolean;
	kind: string | null;
	declaration: string | null;
}

/** Vérifie l'effet puis rend les commandes inverses (avant persist). */
export function verifyRzTypeEdit(
	action: RzTypeAction,
	before: RzTypeState,
	after: RzTypeAfter,
	wanted: { name: string; kind: string; declaration: string },
): { ok: true } | { ok: false; inverse: string[] } {
	const fieldNames = (declaration: string, kind: string): string[] => {
		const body = declaration.slice(declaration.indexOf("{") + 1, declaration.lastIndexOf("}"));
		const keywords = new Set([
			"int", "char", "short", "long", "unsigned", "signed", "void", "float", "double",
			"const", "volatile", "struct", "union", "enum", "typedef",
		]);
		const names: string[] = [];
		for (const part of body.split(/[;,]/)) {
			const text = part.trim();
			if (!text) continue;
			const match =
				kind === "enum"
					? /^([A-Za-z_][A-Za-z0-9_]*)/.exec(text)
					: /\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*$/.exec(text);
			const name = match?.[1];
			if (name && !keywords.has(name)) names.push(name);
		}
		return names;
	};
	const declarationOk =
		after.exists &&
		after.declaration !== null &&
		after.declaration.length > 0 &&
		(after.kind === null || after.kind === wanted.kind) &&
		(wanted.kind === "typedef" ||
			fieldNames(wanted.declaration, wanted.kind).every((field) => new RegExp(`\\b${field}\\b`).test(after.declaration!)));
	const ok = action === "delete-type" ? !after.exists : declarationOk;
	if (ok) return { ok: true };
	const inverse: string[] = [];
	if (action === "create-type") inverse.push(`t- ${wanted.name}`);
	else if (action === "edit-type") {
		inverse.push(`t- ${wanted.name}`);
		if (before.declaration) inverse.push(`td ${JSON.stringify(before.declaration)}`);
	}
	return { ok: false, inverse };
}

export interface RzReplayStep {
	/** Type d'effet, pour le diagnostic. */
	kind:
		| "rename-function"
		| "rename-var"
		| "retype-var"
		| "comment"
		| "comment-remove"
		| RzStructureAction
		| RzFunctionAction
		| RzGlobalAction
		| RzTypeAction
		| RzNativeAction;
	/** Commande Rizin à exécuter, adresse en hexadécimal. */
	command: string;
}

/**
 * Plan de rejeu jusqu'à un curseur : la **seule** source de vérité de l'état
 * édité. Un undo/redo n'applique pas une valeur inverse, il reconstruit
 * l'analyse puis rejoue ce plan, ce qui garantit « état live == état rejoué à
 * froid au même curseur ».
 */
export function replayPlan(journal: RzJournal, cursor = journal.cursor): RzReplayStep[] {
	const steps: RzReplayStep[] = [];
	const bounded = Math.min(Math.max(cursor, 0), journal.entries.length);
	for (const entry of journal.entries.slice(0, bounded)) {
		// Actions structurelles : les commandes sont **journalisées** (la taille
		// d'un `Cd` dépend du type résolu au moment de l'édition).
		if (entry.commands && entry.commands.length > 0 && entry.action !== "rename" && entry.action !== "comment" && entry.action !== "retype") {
			for (const command of entry.commands) {
				steps.push({ kind: entry.action as RzReplayStep["kind"], command });
			}
			continue;
		}
		const parsed = parseRzTarget(entry.target);
		if (!parsed) continue;
		if (entry.action === "comment") {
			if (parsed.kind === "var") continue;
			const address = hexAddress(parsed.address);
			if (entry.after === null || entry.after === "") {
				steps.push({ kind: "comment-remove", command: `CC- @ ${address}` });
			} else {
				steps.push({ kind: "comment", command: `CCu ${JSON.stringify(entry.after)} @ ${address}` });
			}
			continue;
		}
		if (entry.after === null) continue;
		if (parsed.kind === "var") {
			const functionAddress = hexAddress(parsed.functionAddress);
			if (entry.action === "rename") {
				steps.push({
					kind: "rename-var",
					command: `afvn ${entry.after} ${parsed.name} @ ${functionAddress}`,
				});
			} else if (entry.action === "retype") {
				steps.push({
					kind: "retype-var",
					command: `afvt ${parsed.name} ${entry.after} @ ${functionAddress}`,
				});
			}
			continue;
		}
		if (parsed.kind === "function" && entry.action === "rename") {
			steps.push({ kind: "rename-function", command: `afn ${entry.after} @ ${hexAddress(parsed.address)}` });
		}
	}
	return steps;
}
