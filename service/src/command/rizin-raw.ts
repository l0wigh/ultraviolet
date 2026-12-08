/**
 * Mode `rz>` de la barre de commandes : une commande rizin **brute**, en
 * **lecture seule**, sous liste blanche stricte.
 *
 * Différence avec `rizin-guard.ts` (mode `rizin`, qui accepte aussi des
 * mutations d'analyse) : ici rien ne mute. Chaque ligne est UNE commande, de
 * forme `<tête> [arguments] [@ <cible>]`, où :
 *
 *  - la tête est dans {@link RZ_READONLY_COMMANDS}, **égalité exacte** (pas de
 *    préfixe : `pdf` autorisé ne rend pas `pdfs` ni `pd?` autorisés) ;
 *  - un argument est un nombre (`0x401000`, `32`, `-4`) ou un nom de symbole
 *    (`main`, `sym.main`, `fcn.00401000`), éventuellement `+`/`-` un décalage ;
 *  - la cible `@` suit la même grammaire ;
 *  - une longueur (`px`, `pxw`, `pd`, `ps`) est bornée à {@link RZ_MAX_LENGTH}.
 *
 * Tout le reste est refusé : `;` (chaînage), `|`, `>`, `<`, `!`, `` ` ``, `$`,
 * `~` (grep interne), `@@` (itérateurs), `\n`, `#`, `(`, `)`, `{`, `}`, `?`, etc.
 * Aucun d'eux n'est dans la grammaire d'un argument, donc la liste est blanche
 * jusque dans les caractères.
 */

export interface RzReadOnlyCommand {
	name: string;
	usage: string;
	description: string;
	/** Commande dont le premier nombre est une longueur à borner. */
	length?: boolean;
}

/** Commandes autorisées en `rz>`. Ordre = ordre d'affichage de l'aide. */
export const RZ_READONLY_COMMANDS: readonly RzReadOnlyCommand[] = [
	{ name: "afl", usage: "afl", description: "List functions" },
	{ name: "afll", usage: "afll", description: "List functions, detailed table" },
	{ name: "afi", usage: "afi [@ <addr|name>]", description: "Function information" },
	{ name: "afb", usage: "afb [@ <addr|name>]", description: "Basic blocks of a function" },
	{ name: "px", usage: "px [len] [@ <addr|name>]", description: "Hexdump", length: true },
	{ name: "pxw", usage: "pxw [len] [@ <addr|name>]", description: "Hexdump, 32-bit words", length: true },
	{ name: "pd", usage: "pd [n] [@ <addr|name>]", description: "Disassemble n instructions", length: true },
	{ name: "pdf", usage: "pdf [@ <addr|name>]", description: "Disassemble a function" },
	{ name: "ps", usage: "ps [len] [@ <addr|name>]", description: "Print string", length: true },
	{ name: "axt", usage: "axt [<addr|name>]", description: "Xrefs to an address" },
	{ name: "axf", usage: "axf [<addr|name>]", description: "Xrefs from an address" },
	{ name: "iz", usage: "iz", description: "Strings in data sections" },
	{ name: "izz", usage: "izz", description: "Strings in the whole binary" },
	{ name: "ii", usage: "ii", description: "Imports" },
	{ name: "ie", usage: "ie", description: "Entry points" },
	{ name: "is", usage: "is", description: "Symbols" },
	{ name: "iS", usage: "iS", description: "Sections" },
	{ name: "i", usage: "i", description: "File information" },
];

/** Longueur maximale d'un `px`/`pd`/`ps` (évite une sortie de plusieurs Gio). */
export const RZ_MAX_LENGTH = 65536;
/** Longueur maximale de la ligne entière. */
export const RZ_MAX_LINE = 200;
/** Nombre maximal d'arguments avant `@`. */
export const RZ_MAX_ARGS = 3;
/** Sortie tronquée à 256 Kio, comme le mode `uv`. */
export const RZ_OUTPUT_LIMIT = 256 * 1024;

export type RzRawResult = { ok: true; command: string } | { ok: false; message: string };

const NUMBER = /^-?(0x[0-9a-fA-F]+|[0-9]+)$/;
const SYMBOL = /^[A-Za-z_.][A-Za-z0-9_.]*([+-](0x[0-9a-fA-F]+|[0-9]+))?$/;

function isArgument(token: string): boolean {
	return NUMBER.test(token) || SYMBOL.test(token);
}

function refuse(message: string): RzRawResult {
	return { ok: false, message };
}

export function guardRizinRaw(line: string): RzRawResult {
	const text = line.trim();
	if (text === "") return refuse("Empty command.");
	if (text.length > RZ_MAX_LINE) return refuse(`Command is too long (${RZ_MAX_LINE} characters at most).`);
	// ASCII imprimable seulement : `\n` sépare deux commandes pour rizin.
	if (!/^[\x20-\x7e]+$/.test(text)) return refuse("Only printable ASCII characters are allowed.");
	if (text.includes(";")) return refuse('Chaining with ";" is not allowed in rz> (one command at a time).');
	if (text.includes("@@")) return refuse('Iterators ("@@") are not allowed in rz>.');
	const bad = /[!|><`$~#(){}\[\]?\\"'&*=:,%^]/.exec(text);
	if (bad) return refuse(`Character "${bad[0]}" is not allowed in rz> (shell, pipe, redirection, grep, eval and config are refused).`);

	const at = text.indexOf("@");
	const left = (at === -1 ? text : text.slice(0, at)).trim();
	const target = at === -1 ? null : text.slice(at + 1).trim();
	if (target !== null && (target === "" || !isArgument(target))) {
		return refuse("The target after @ must be an address or a symbol name.");
	}
	const tokens = left.split(/\s+/);
	const name = tokens[0] ?? "";
	const spec = RZ_READONLY_COMMANDS.find((entry) => entry.name === name);
	if (!spec) {
		return refuse(`Command "${name}" is not allowed in rz> (read-only: ${RZ_READONLY_COMMANDS.map((entry) => entry.name).join(", ")}).`);
	}
	const args = tokens.slice(1);
	if (args.length > RZ_MAX_ARGS) return refuse(`Too many arguments (${RZ_MAX_ARGS} at most).`);
	for (const arg of args) {
		if (!isArgument(arg)) return refuse(`Argument "${arg}" must be an address, a number or a symbol name.`);
	}
	if (spec.length && args.length > 0 && NUMBER.test(args[0] as string)) {
		const value = Math.abs(Number(args[0]));
		if (!(value <= RZ_MAX_LENGTH)) return refuse(`Length is limited to ${RZ_MAX_LENGTH}.`);
	}
	return { ok: true, command: text };
}

/** Tronque à 256 Kio ; `truncated` dit si la sortie a été coupée. */
export function truncateRzOutput(output: string): { output: string; truncated: boolean } {
	if (output.length <= RZ_OUTPUT_LIMIT) return { output, truncated: false };
	return { output: `${output.slice(0, RZ_OUTPUT_LIMIT)}\n… (output truncated)`, truncated: true };
}
