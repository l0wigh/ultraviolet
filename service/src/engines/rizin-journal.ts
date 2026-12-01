/**
 * Journal d'édition Rizin : logique pure (sans moteur ni HTTP) pour être testable
 * directement. Le service s'appuie dessus pour `/edits`, `undo`, `redo`,
 * `edits/current` et le rejeu au démarrage.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

/** Entrée du journal, même forme que `Edit` côté rev.ng. */
/** Actions structurelles portées sur rizin (B2). */
/** Commande rizin native tapée dans la barre (mutations déjà validées par la garde). */
export type RzNativeAction = "native";

export type RzStructureAction =
	| "create-function"
	| "delete-function"
	| "undefine"
	| "define-data"
	| "define-string";

export interface RzJournalEntry {
	id: string;
	action: "rename" | "comment" | "retype" | RzStructureAction | RzNativeAction;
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

/** Réponse `EditState`, identique en forme à celle de rev.ng. */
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

export interface RzReplayStep {
	/** Type d'effet, pour le diagnostic. */
	kind:
		| "rename-function"
		| "rename-var"
		| "retype-var"
		| "comment"
		| "comment-remove"
		| RzStructureAction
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
