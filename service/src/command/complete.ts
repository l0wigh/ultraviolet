/**
 * Autocomplétion de la barre de commandes — partie **pure** : découpage de la
 * ligne, analyse de l'aide rizin, et table statique du langage `uv`.
 *
 * Rien ici ne lance de processus : le service fournit les sorties d'aide (avec
 * son cache) et la garde.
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

/** Préfixe d'aide à interroger : 1 à 2 caractères (contrat). */
export function helpPrefix(word: string): string | null {
	if (word.length === 0) return null;
	return word.slice(0, 2);
}

/**
 * Une ligne d'aide rizin : `│ af [<name>]   # Analyze functions recursively`.
 * Renvoie `null` pour les lignes d'en-tête (`Usage: …`) et les lignes vides.
 */
export function parseHelpLine(line: string): CompletionItem | null {
	const cleaned = line.replace(/^[│|\s]+/, "").trimEnd();
	if (cleaned === "" || cleaned.startsWith("Usage:")) return null;
	const hash = cleaned.indexOf("#");
	if (hash < 0) return null;
	const usage = cleaned.slice(0, hash).trim();
	const description = cleaned.slice(hash + 1).trim();
	if (usage === "" || description === "") return null;
	// La tête est le premier mot de l'usage (`af [<name>]` → `af`).
	const head = usage.split(/\s+/, 1)[0] ?? "";
	if (head === "") return null;
	return { insert: `${head} `, usage, description, allowed: true };
}

/**
 * Entrées d'aide rizin, dédoublonnées par tête, filtrées par la garde et
 * limitées à `MAX_ITEMS`.
 */
export function parseHelp(
	output: string,
	filter: (head: string) => boolean,
	limit = MAX_ITEMS,
): CompletionItem[] {
	const seen = new Set<string>();
	const items: CompletionItem[] = [];
	for (const line of output.split("\n")) {
		const item = parseHelpLine(line);
		if (!item) continue;
		const head = item.usage.split(/\s+/, 1)[0]!;
		if (seen.has(head)) continue;
		seen.add(head);
		if (!filter(head)) continue;
		items.push(item);
		if (items.length >= limit) break;
	}
	return items;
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

/** Têtes dont la commande **écrit** dans le projet (l'usage gagne ` @ <addr>`). */
export function isMutatingHead(head: string): boolean {
	if (head === "af" || head === "afn" || head === "af-" || head.startsWith("afv")) return true;
	if (head === "C" || head.startsWith("Cd") || head.startsWith("Cs") || head === "C-" || head.startsWith("CC")) return true;
	return false;
}

/** `current` en mode rizin : usage enrichi d'un ` @ <addr>` si la commande mute. */
export function currentRizin(segment: string, example: string | null): CompletionCurrent | null {
	const head = segment.split(/\s+/, 1)[0] ?? "";
	if (head === "") return null;
	const mutating = isMutatingHead(head);
	const usage = mutating && !/@\s*\S+/.test(segment) ? `${segment} @ <addr>` : segment;
	return {
		usage,
		description: mutating ? "Mutating rizin command (needs an explicit @ address)" : "Rizin command",
		example: example ?? (mutating ? `${head} @ 0x10017c0` : `${head}`),
	};
}
