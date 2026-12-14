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
	// `insert` est ce que l'utilisateur insère : les variantes d'aide entre
	// crochets (`pd[jqt]`, `afns[j]`) ne sont **pas** des commandes tapables.
	const typable = head.replace(/\[[^\]]*\]/g, "");
	if (typable === "" || !/^[A-Za-z?%\/.]+$/.test(typable)) return null;
	return { insert: `${typable} `, usage, description, allowed: true };
}

/**
 * Tête **tapable** d'une ligne d'aide : `wx[f]` → `wx`. C'est elle que la garde
 * évalue — sinon `wx[f]` n'était pas reconnu comme une tête d'écriture et
 * disparaissait de la complétion (P3).
 */
function typableHead(usage: string): string {
	return (usage.split(/\s+/, 1)[0] ?? "").replace(/\[[^\]]*\]/g, "");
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
		const head = typableHead(item.usage);
		if (head === "" || seen.has(head)) continue;
		seen.add(head);
		if (!filter(head)) continue;
		items.push(item);
		if (items.length >= limit) break;
	}
	return items;
}

/**
 * Entrées d'aide rizin dont la **tête commence par le mot tapé** : `afn` ne
 * propose que `afn`, `afna`, `afns`. Le préfixe de 2 caractères ne sert qu'à
 * borner le cache, jamais à filtrer.
 */
export function completeRizin(
	output: string,
	word: string,
	filter: (head: string) => boolean,
	limit = MAX_ITEMS,
): CompletionItem[] {
	const wanted = word.toLowerCase();
	const seen = new Set<string>();
	const items: CompletionItem[] = [];
	for (const line of output.split("\n")) {
		const item = parseHelpLine(line);
		if (!item) continue;
		const head = typableHead(item.usage);
		if (!head.toLowerCase().startsWith(wanted)) continue;
		if (seen.has(head)) continue;
		seen.add(head);
		if (!filter(head)) continue;
		items.push(item);
		if (items.length >= limit) break;
	}
	return items;
}

/** Valeurs concrètes pour les placeholders d'usage (`<new name>`, `<addr>`…). */
const PLACEHOLDERS: Record<string, string> = {
	"new name": "my_func",
	name: "my_func",
	addr: "0x10017c0",
	address: "0x10017c0",
	"tbl_addr": "0x10017c0",
	type: "int32_t",
	n_instrs: "5",
	len: "16",
	length: "16",
	size: "4",
	elements: "4",
	expr: "1+1",
};

/**
 * Exemple **valide** construit sur l'usage : groupes optionnels retirés,
 * placeholders remplacés, puis ` @ 0x10017c0` si la commande mute.
 */
export function exampleFromUsage(usage: string, mutating: boolean): string {
	// Groupes optionnels **sans** placeholder : retirés (`[jqt]`). Groupes qui en
	// contiennent un : on garde le contenu (`[<n_instrs>]` → `5`), sinon un
	// exemple `pd` perdrait son argument le plus utile.
	const concrete = usage
		.replace(/\[([^\]]*)\]/g, (_match, inner: string) => (/<[^>]+>/.test(inner) ? inner : ""))
		.replace(/\s+/g, " ")
		.trim()
		.replace(/<([^>]+)>/g, (_match, name: string) => PLACEHOLDERS[name.trim().toLowerCase()] ?? "0x10017c0");
	const needsAddress = mutating && !/@\s*\S+/.test(concrete);
	return needsAddress ? `${concrete} @ 0x10017c0` : concrete;
}

/**
 * `current` en mode rizin, à partir de l'**entrée d'aide exacte** du premier mot :
 * usage d'origine (plus ` @ <addr>` si mutation), description réelle, et exemple
 * valide. Repli générique seulement si l'aide ne dit rien de cette commande.
 */
export function currentFromHelp(segment: string, help: string | null): CompletionCurrent | null {
	const head = segment.split(/\s+/, 1)[0] ?? "";
	if (head === "") return null;
	const wanted = head.toLowerCase();
	let match: { usage: string; description: string } | null = null;
	if (help !== null) {
		for (const line of help.split("\n")) {
			const item = parseHelpLine(line);
			if (!item) continue;
			if ((item.usage.split(/\s+/, 1)[0] ?? "").toLowerCase() === wanted) {
				match = { usage: item.usage, description: item.description };
				break;
			}
		}
	}
	const mutating = isMutatingHead(head) || isMutatingHead(wanted) || /^(afn|af-|af|C|Cd|Cs|C-|CC)/.test(head);
	if (match === null) {
		const usage = mutating && !/@\s*\S+/.test(segment) ? `${segment} @ <addr>` : segment;
		return {
			usage,
			description: mutating
				? "Mutating rizin command (needs an explicit @ address)"
				: "Rizin command (no help entry for this name)",
			example: exampleFromUsage(head, mutating),
		};
	}
	const withAddress = mutating && !/@\s+<addr>/.test(match.usage) ? `${match.usage} @ <addr>` : match.usage;
	return {
		usage: withAddress,
		description: mutating
			? `${match.description} (mutating: needs an explicit @ address)`
			: match.description,
		example: exampleFromUsage(match.usage, mutating),
	};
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

/** Têtes dont la commande **écrit** dans le projet (l'usage gagne ` @ <addr>`). */
export function isMutatingHead(head: string): boolean {
	if (head === "af" || head === "afn" || head === "af-" || head.startsWith("afv")) return true;
	if (head === "C" || head.startsWith("Cd") || head.startsWith("Cs") || head === "C-" || head.startsWith("CC")) return true;
	return false;
}

