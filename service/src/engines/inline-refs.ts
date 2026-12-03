/**
 * V5 — **références en ligne** dans l'ASM : quand un opérande pointe sur une
 * chaîne ou un symbole connu, l'instruction porte
 * `ref: { kind, address, text }` (contrat : `docs/CONTRACT-disasm.md`).
 *
 * Deux règles qui viennent du contrat :
 *  - **une seule `ref` par instruction** : la première opérande d'adresse qui se
 *    résout ;
 *  - le texte d'une chaîne est **échappé** (`\n`, `\t`, `"`), tronqué à
 *    `REF_TEXT_MAX` caractères avec un `…` final, et **sans** guillemets (c'est
 *    l'interface qui les ajoute).
 *
 * Le module est pur : les tables (chaînes, symboles, fonctions) sont fournies
 * par l'appelant, qui les a **déjà en cache**. Aucune commande moteur ici.
 */

/** Longueur maximale du texte d'une `ref` (contrat V5). */
export const REF_TEXT_MAX = 64;

export interface InlineRef {
	kind: "string" | "data" | "function";
	/** `0x…` minuscules, espace d'adresses Ultraviolet. */
	address: string;
	text: string;
}

/** Résout une adresse en référence, ou `null` si rien de connu ne s'y trouve. */
export type RefResolver = (address: number) => InlineRef | null;

export interface RefTables {
	/** Chaînes connues (`izj` pour rizin, données du modèle pour ghidra). */
	strings: ReadonlyMap<number, string>;
	/** Symboles de données. */
	names: ReadonlyMap<number, string>;
	/** Entrées de fonction. */
	functions: ReadonlyMap<number, string>;
	/**
	 * Drapeaux du moteur (rizin `fl`), dernier recours : c'est le **nom du flag**
	 * qui sert de texte (`data_10017c0`, `__libc_start_main`). Un opérande
	 * symbolisé n'a plus d'adresse dans son texte, le flag en donne une.
	 */
	flags?: ReadonlyMap<number, { name: string; kind: "data" | "function" }>;
}

/**
 * Décode un texte **déjà échappé par le moteur** (`izj` de rizin, `ExportModel`
 * de ghidra rendent `Correct! %s\n` avec un antislash et un `n`, pas un vrai
 * retour à la ligne). Sans ce décodage, `escapeRefText` ré-échappait et l'API
 * renvoyait `\\n` — mesuré sur `0x1001959`.
 */
export function decodeRefText(value: string): string {
	return value
		.replace(/\\r/g, "\r")
		.replace(/\\n/g, "\n")
		.replace(/\\t/g, "\t")
		.replace(/\\"/g, '"')
		.replace(/\\\\/g, "\\");
}

/** Échappe et tronque le texte affiché après l'instruction. */
export function escapeRefText(value: string): string {
	const escaped = value.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t").replace(/"/g, '\\"');
	if (escaped.length <= REF_TEXT_MAX) return escaped;
	return `${escaped.slice(0, REF_TEXT_MAX)}…`;
}

/**
 * Résolveur des trois tables, **dans l'ordre du contrat** : chaîne, puis
 * symbole de donnée, puis fonction.
 */
export function stringRefResolver(tables: RefTables): RefResolver {
	return (address: number): InlineRef | null => {
		const key = `0x${address.toString(16)}`;
		const value = tables.strings.get(address);
		if (value !== undefined) return { kind: "string", address: key, text: escapeRefText(value) };
		const name = tables.names.get(address);
		if (name !== undefined) return { kind: "data", address: key, text: escapeRefText(name) };
		const fn = tables.functions.get(address);
		if (fn !== undefined) return { kind: "function", address: key, text: escapeRefText(fn) };
		const flag = tables.flags?.get(address);
		if (flag !== undefined) return { kind: flag.kind, address: key, text: escapeRefText(flag.name) };
		return null;
	};
}

/**
 * L'opérande peut-il désigner quelque chose ? Registre seul (`rdx`, `eax, eax`)
 * non : une ref y serait un bruit (le `ptr` d'une instruction peut viser un
 * drapeau interne). Un crochet (`[reloc.x]`), une adresse (`0x…`) ou un nom de
 * flag (`data_10017c0`, `str_password`) oui.
 */
export function looksAddressLike(operands: string): boolean {
	return /\[|0x|[A-Za-z_][\w.:]*[._][\w.:]+/.test(operands);
}

/** Adresse hexadécimale d'un opérande : `[0x1000636]`, `0x1000636`, `qword [rax+0x10]`. */
const ADDRESS_IN_OPERAND = /0x([0-9a-fA-F]+)/g;

/**
 * Première opérande d'adresse **résolue** de l'instruction, ou `null`.
 *
 * Les adresses sont essayées dans l'ordre d'apparition : c'est la première qui
 * a une cible connue qui l'emporte, jamais une heuristique sur le sens de
 * l'instruction.
 */
/**
 * Première adresse **résolue** d'une liste explicite (ex. `ptr` et `xrefs_from`
 * de `pdj`, que rizin a déjà calculés), puis repli sur le texte des opérandes.
 * Rizin symbolise souvent l'opérande (`qword str.password:`) : le texte ne
 * contient alors plus d'adresse, mais `ptr` la porte.
 */
export function refOfAddresses(addresses: Array<number | null>, resolve: RefResolver): InlineRef | null {
	for (const address of addresses) {
		if (address === null || !Number.isFinite(address)) continue;
		const ref = resolve(address);
		if (ref !== null) return ref;
	}
	return null;
}

export function refOfOperands(
	operands: string,
	resolve: RefResolver,
	/** Noms de flags/symboles (`reloc.__libc_start_main`) → adresse. */
	names?: ReadonlyMap<string, number>,
): InlineRef | null {
	if (operands === "") return null;
	for (const match of operands.matchAll(ADDRESS_IN_OPERAND)) {
		const address = Number.parseInt(match[1]!, 16);
		if (!Number.isFinite(address)) continue;
		const ref = resolve(address);
		if (ref !== null) return ref;
	}
	// Rizin symbolise souvent l'opérande : `qword data_10017c0`, `sub_404870`.
	// Le nom du flag porte l'adresse, c'est une source déterministe.
	for (const match of operands.matchAll(/[A-Za-z_][\w.]*/g)) {
		const token = match[0]!;
		const embedded = /^(?:data|sub|loc|fcn|obj|bb|case|switch)_([0-9a-f]{4,})$/i.exec(token);
		if (embedded) {
			const ref = resolve(Number.parseInt(embedded[1]!, 16));
			if (ref !== null) return ref;
		}
		// `reloc.__libc_start_main`, `str_password`, un vrai nom de fonction : la
		// table des noms donne l'adresse, la résolution est la même.
		const address = names?.get(token);
		if (address !== undefined) {
			const ref = resolve(address);
			if (ref !== null) return ref;
		}
	}
	return null;
}
