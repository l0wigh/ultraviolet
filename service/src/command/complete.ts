/**
 * Autocomplétion de la barre de commandes — partie **pure** : découpage de la
 * ligne et table statique du langage `uv`. Rien ici ne lance de processus.
 */
import { commandHelp, SPECS } from "./parse";

export interface CompletionItem {
	insert: string;
	usage: string;
	description: string;
	allowed: boolean;
}

export interface CompletionCurrent {
	usage: string;
	description: string;
	example: string;
}

export interface Completion {
	items: CompletionItem[];
	current: CompletionCurrent | null;
}

/** Au plus 30 entrées renvoyées (contrat). */
export const MAX_ITEMS = 30;

/**
 * Dernier segment d'une ligne (`;` sépare les commandes) et « mot en cours » :
 * le premier mot, sauf si l'utilisateur a déjà tapé une espace (il est alors
 * dans les arguments).
 */
export function splitLine(line: string): { segment: string; word: string; inArguments: boolean } {
	const segments = line.split(";");
	const segment = (segments.at(-1) ?? "").trimStart();
	const trimmed = segment.trimEnd();
	const inArguments = /\s/.test(trimmed);
	const word = inArguments ? (trimmed.split(/\s+/, 1)[0] ?? "") : trimmed;
	return { segment: trimmed, word, inArguments };
}

/** Table `uv` : commandes dont le nom commence par le mot en cours. */
export function completeUv(word: string, limit = MAX_ITEMS): CompletionItem[] {
	const wanted = word.toLowerCase();
	const items: Array<CompletionItem & { exact: number }> = [];
	for (const entry of commandHelp()) {
		const names = [entry.name, ...entry.aliases];
		const match = names.find((name) => name.toLowerCase().startsWith(wanted));
		if (!match) continue;
		items.push({
			insert: `${match} `,
			usage: entry.usage,
			description: entry.description,
			allowed: true,
			// Un nom **exactement** tapé passe devant : `x` propose `x` (hexdump)
			// avant `xrefs`, qui ne fait que commencer par la même lettre.
			exact: match.toLowerCase() === wanted ? 0 : 1,
		});
	}
	items.sort((a, b) => a.exact - b.exact);
	return items.slice(0, limit).map(({ exact: _exact, ...item }) => item);
}

/** Au plus 20 noms de scripts (contrat G12 § 4). */
export const MAX_SCRIPT_ITEMS = 20;

/** Premier argument de `script` en cours de frappe (`script Re` → `Re`, `script ` → ``) ; `null` hors de ce cas. */
export function scriptWord(line: string): string | null {
	const segment = (line.split(";").at(-1) ?? "").trimStart();
	const match = /^script[ \t]+(\S*)$/i.exec(segment);
	return match ? (match[1] ?? "") : null;
}

/** Noms de scripts (`RenameMain.java`, sans doublons, scripts utilisateur d'abord) commençant par `word`, avec ou sans `.java`. */
export function completeScripts(
	word: string,
	scripts: ReadonlyArray<{ name: string; description: string; category: string }>,
	limit = MAX_SCRIPT_ITEMS,
): CompletionItem[] {
	const wanted = word.toLowerCase();
	const seen = new Set<string>();
	const items: CompletionItem[] = [];
	for (const script of scripts) {
		if (seen.has(script.name) || !script.name.toLowerCase().startsWith(wanted)) continue;
		seen.add(script.name);
		items.push({
			insert: `${script.name} `,
			usage: "script <name> [args]",
			description: script.description || script.category,
			allowed: true,
		});
		if (items.length >= limit) break;
	}
	return items;
}

/** `usage` / `description` / `example` d'une commande `uv` déjà tapée. */
export function currentUv(segment: string): CompletionCurrent | null {
	const head = (segment.split(/\s+/, 1)[0] ?? "").toLowerCase();
	if (head === "") return null;
	const spec = SPECS.find((entry) => entry.name === head || entry.aliases.includes(head));
	if (!spec) return null;
	const doc = commandHelp().find((entry) => entry.name === spec.name);
	if (!doc) return null;
	return { usage: doc.usage, description: doc.description, example: doc.example };
}
