/**
 * Garde des commandes rizin tapées dans la barre (mode `rizin`).
 *
 * **Liste blanche**, pas liste noire : B0 a montré que `e cfg.sandbox` n'existe
 * pas dans ce rizin et que `!echo pwned` s'exécute. Une liste noire serait
 * toujours en retard d'une famille de commandes ; ici, tout ce qui n'est pas
 * explicitement autorisé est refusé.
 *
 * Trois règles, dans cet ordre :
 *  1. les caractères `!`, `|`, `>`, `` ` ``, `$(` sont refusés **partout** ;
 *  2. chaque commande (séparée par `;`) doit avoir une tête autorisée ;
 *  3. une commande de **mutation** doit porter un `@ 0x…` explicite : sans
 *     adresse, le rejeu à froid ne saurait pas où l'appliquer.
 */
export type GuardResult =
	| { ok: true; mutating: boolean; commands: string[] }
	| { ok: false; code: "forbidden-command" | "invalid-command"; message: string };

/** Shell, pipe, redirection, sous-commande : refusés partout, même en lecture. */
const FORBIDDEN_CHARS = /[!|>`]|\$\(/;

/**
 * Têtes **de lecture** : affichage, informations, listes, xrefs lues, recherche,
 * aide. Aucune n'écrit dans le projet ni dans un fichier.
 */
const READ_HEADS = [
	"p", // p*, pd, pdg, pdf, px, ps…
	"i", // ij, iSj, is, ii, izz…
	"afl", // liste des fonctions
	"afi", // infos d'une fonction
	"afb", // blocs d'une fonction
	"axt", // xrefs vers
	"axf", // xrefs depuis
	"iz", // chaînes
	"/", // recherche
	"?", // aide
	"%", // calculs : `% 0x10+1`, `%vi …` (remplace `?v`/`?`, absents de ce rizin)
	"echo", // `?e` n'existe pas dans notre rizin 0.9.1 ; `echo` écrit sur stdout
];

/**
 * Têtes **de mutation**, uniquement les familles d'analyse (jamais fichiers,
 * configuration, écriture binaire, débogage, projets) :
 *
 *  - `af` (analyser une fonction), `afn` (la nommer), `af-` (la supprimer),
 *    `afv…` (variables : renommer, retyper) ;
 *  - `C…` (marques de données : `Cd`, `Cs`, `C-`) et `CC…` (commentaires).
 *
 * `t…` (types) est **volontairement exclu** : `to` charge un fichier de types
 * depuis le disque, donc la famille n'est pas sûre telle quelle.
 */
const MUTATING_HEADS = [
	"af", // af, afj, af @ …
	"afn",
	"af-",
	"afv",
	"Cd",
	"Cs",
	"C-",
	"CC", // CC, CCu, CC- …
];

/**
 * Écritures **exactes** réécrites en patchs du store par `/command`. Ce sont des
 * têtes exactes, pas des préfixes : `waf <fichier>` et `wai` commencent par `wa`
 * et liraient un fichier, ils restent refusés.
 */
const WRITE_HEADS = new Set(["wx", "wa", "wao"]);

/** `C` seul ajoute une marque de données à l'offset courant : refusé sans `@`. */
const BARE_C = "C";

/**
 * Têtes explicitement refusées même si elles commencent par une famille
 * autorisée : `af-*` supprime **toutes** les fonctions du projet, ce n'est pas
 * une mutation à une adresse.
 */
const NEVER_HEADS = new Set(["af-*", "af-", "C-*"]);

/** Une adresse explicite : `@ 0x…` (les noms ne sont pas rejouables à froid). */
const EXPLICIT_ADDRESS = /@\s*0x[0-9a-fA-F]+\b/;

function head(command: string): string {
	return command.split(/[\s@]/, 1)[0] ?? "";
}

/** Vrai si la tête commence par une des familles autorisées, la plus longue d'abord. */
function matches(prefixes: string[], value: string): boolean {
	return prefixes.some((prefix) => value === prefix || value.startsWith(prefix));
}

export function guardRizin(line: string): GuardResult {
	if (FORBIDDEN_CHARS.test(line)) {
		return {
			ok: false,
			code: "forbidden-command",
			message: "Shell, pipe, redirection and command substitution are not allowed in the command bar.",
		};
	}
	const commands = line
		.split(";")
		.map((part) => part.trim())
		.filter((part) => part !== "");
	if (commands.length === 0) return { ok: false, code: "invalid-command", message: "Empty command." };

	let mutating = false;
	for (const command of commands) {
		const name = head(command);
		if (name === "") return { ok: false, code: "invalid-command", message: "Empty command." };
		if (NEVER_HEADS.has(name) && name === "af-*") {
			return {
				ok: false,
				code: "forbidden-command",
				message: 'Command "af-*" is not allowed in the command bar (it deletes every function).',
			};
		}
		// La lecture passe avant la mutation : `afl` et `afi` commencent par `af`.
		const readOnly = matches(READ_HEADS, name);
		const writes = !readOnly && (WRITE_HEADS.has(name) || matches(MUTATING_HEADS, name) || name === BARE_C);
		if (!readOnly && !writes) {
			return {
				ok: false,
				code: "forbidden-command",
				message: `Command "${name}" is not allowed in the command bar (read and analysis mutations only).`,
			};
		}
		if (!writes) continue;
		mutating = true;
		if (!EXPLICIT_ADDRESS.test(command)) {
			return {
				ok: false,
				code: "invalid-command",
				message: "Mutating commands need an explicit @ address.",
			};
		}
	}
	return { ok: true, mutating, commands };
}
