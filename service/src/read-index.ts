/**
 * Index de lecture : fonctions, imports, chaînes, appelants et recherche dans le
 * code (docs/CONTRACT-read.md).
 *
 * Sources choisies par essais réels sur le daemon (docs/READ-NOTES.md) :
 *  - fonctions et imports : le modèle YAML (`Functions`, `ImportedDynamicFunctions`,
 *    `ImportedLibraries`) ;
 *  - chaînes : l'ancien moteur ne les expose pas (`detect-c-strings` est une analyse sans
 *    artefact accessible, `emit-strings` n'existe pas dans le pipeline) → le
 *    service lit le binaire et s'appuie sur les `Segments` du modèle
 *    (`StartAddress`, `StartOffset`, `FileSize`) pour l'adresse et l'offset ;
 *  - appelants et recherche : PTML `emit-c` de chaque fonction, par lots. Les
 *    appels y sont les `data-action-context-location` / `data-location-definition`
 *    qui pointent vers `/function/…` ou `/dynamic-function/…`.
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface FunctionEntry {
	id: string;
	address: string;
	name: string;
	size?: number;
}

export interface ImportEntry {
	id: string;
	name: string;
	library?: string;
}

export interface StringEntry {
	address: string;
	fileOffset: number;
	section?: string;
	encoding: "ascii" | "utf-16le";
	value: string;
	length: number;
	/** Nombre de références (xrefs) vers la chaîne ; absent si le moteur ne le calcule pas. */
	refs?: number;
}

export interface XrefEntry {
	function: string;
	name: string;
	count: number;
	/** Lignes du C (1 = première) où la référence apparaît, triées, plafonnées. */
	lines?: number[];
	/**
	 * Comment l'utilisation a été trouvée (diagnostic ; l'interface l'ignore).
	 * `address` : opérande du désassemblage (`offset_to(0x…)`) ; `literal` :
	 * littéral C ; `table` : table de pointeurs (relocation ou octets de données).
	 */
	via?: Array<"address" | "literal" | "table">;
}

/** Utilisation d'une chaîne à une ligne donnée. */
export interface LiteralUse {
	value: string;
	/** Décalage demandé par `&"…"[n]` (pointeur vers le milieu), 0 sinon. */
	offset: number;
}

export const MAX_XREF_LINES = 100;

/**
 * Étendue d'une fonction, **prouvée** : bornes des adresses d'instruction du
 * désassemblage, **bloc de base par bloc de base** (le modèle ne donne ni
 * taille ni blocs, et les blocs d'une fonction ne sont pas contigus : une
 * fonction peut partager du code placé plus bas). `end` est inclus.
 */
export interface FunctionRange {
	name: string;
	blocks: Array<[number, number]>;
}

export interface SearchHit {
	function: string;
	name: string;
	line: number;
	text: string;
}

export interface IndexStatus {
	epoch: number;
	state: "idle" | "building" | "ready" | "failed";
	done: number;
	total: number;
	error?: string;
}

/** Texte brut du C, par fonction, tel qu'indexé pour la recherche. */
export interface CodeEntry {
	name: string;
	lines: string[];
}

export interface Segment {
	startAddress: number;
	startOffset: number;
	fileSize: number;
	virtualSize: number;
	/** `IsExecutable` du modèle ; le modèle n'expose aucun drapeau d'écriture. */
	executable?: boolean;
}

/**
 * Version du format d'index. À incrémenter dès qu'un fichier est ajouté,
 * renommé ou change de forme : un index d'une autre version est reconstruit
 * (sinon une mise à jour du service laisse des index incomplets que les routes
 * servent comme prêts, et l'interface interroge sans fin — incident `uv-integ`).
 */
export const INDEX_FORMAT_VERSION = 10;

/** Fichiers qu'un index complet doit contenir, `status.json` en dernier. */
export const INDEX_FILES = [
	"functions.json",
	"imports.json",
	"strings.json",
	"xrefs.json",
	"string-uses.json",
	"ranges.json",
	"segments.json",
	"address-xrefs.json",
	"relays.json",
	"import-slots.json",
	"status.json",
] as const;

export interface IndexStatusFile {
	formatVersion: number;
	epoch: number;
	state: "ready";
	done: number;
	total: number;
	strings?: number;
}

export const MAX_STRING_LENGTH = 512;
export const MIN_STRING_LENGTH = 4;
export const SEARCH_LINE_LENGTH = 300;
export const MAX_SEARCH_LIMIT = 1000;
export const BATCH_SIZE = 25;

// ------------------------------------------------------------------ extraction

/** Retire les balises PTML et décode les entités HTML usuelles. */
export function ptmlToText(html: string): string {
	return html
		.replace(/<[^>]*>/g, "")
		.replace(/&lt;/g, "<")
		.replace(/&gt;/g, ">")
		.replace(/&quot;/g, '"')
		.replace(/&#39;/g, "'")
		.replace(/&amp;/g, "&");
}

/** Adresse `0x404000` ou `0x404000:<espace>` (n'importe quel suffixe) → nombre. */
export function parseAddress(value: string): number | null {
	const match = /^0x([0-9a-fA-F]+)/.exec(value.trim());
	return match ? Number.parseInt(match[1]!, 16) : null;
}

/**
 * Chaînes ASCII ou UTF-16LE d'au moins 4 caractères, avec adresse virtuelle et
 * offset de fichier calculés depuis les segments du modèle.
 */
export function extractStrings(binary: Uint8Array, segments: Segment[]): StringEntry[] {
	const results: StringEntry[] = [];
	const seen = new Set<string>();

	const locate = (fileOffset: number): { address: number; section?: string } | null => {
		for (const segment of segments) {
			if (fileOffset >= segment.startOffset && fileOffset < segment.startOffset + segment.fileSize) {
				return { address: segment.startAddress + (fileOffset - segment.startOffset) };
			}
		}
		return null;
	};

	// ASCII : suite d'octets imprimables (0x20-0x7e) terminée par autre chose.
	let index = 0;
	while (index < binary.length) {
		const byte = binary[index]!;
		if (byte >= 0x20 && byte <= 0x7e) {
			let end = index;
			while (end < binary.length && binary[end]! >= 0x20 && binary[end]! <= 0x7e) end += 1;
			const text = Buffer.from(binary.subarray(index, end)).toString("latin1");
			if (text.length >= MIN_STRING_LENGTH) {
				const place = locate(index);
				if (place) {
					const key = `${place.address}:ascii`;
					if (!seen.has(key)) {
						seen.add(key);
						results.push({
							address: `0x${place.address.toString(16)}`,
							fileOffset: index,
							encoding: "ascii",
							value: text.slice(0, MAX_STRING_LENGTH),
							length: text.length,
						});
					}
				}
			}
			index = end;
			continue;
		}
		index += 1;
	}

	// UTF-16LE : caractères ASCII suivis d'un zéro, au moins 4 caractères.
	index = 0;
	while (index + 1 < binary.length) {
		let end = index;
		const units: string[] = [];
		while (end + 1 < binary.length) {
			const low = binary[end]!;
			const high = binary[end + 1]!;
			if (high !== 0x00 || low < 0x20 || low > 0x7e) break;
			units.push(String.fromCharCode(low));
			end += 2;
		}
		if (units.length >= MIN_STRING_LENGTH) {
			const place = locate(index);
			if (place) {
				const key = `${place.address}:utf-16le`;
				if (!seen.has(key)) {
					seen.add(key);
					results.push({
						address: `0x${place.address.toString(16)}`,
						fileOffset: index,
						encoding: "utf-16le",
						value: units.join("").slice(0, MAX_STRING_LENGTH),
						length: units.length,
					});
				}
			}
			index = end;
			continue;
		}
		index += 1;
	}

	results.sort((left, right) => left.fileOffset - right.fileOffset);
	return results;
}

/** Références d'appel trouvées dans le PTML d'une fonction (hors elle-même). */
/**
 * Déséchappe un littéral C (`\n`, `\t`, `\\`, `\"`, `\xNN`, `\NNN`).
 */
export function unescapeCString(raw: string): string {
	let out = "";
	for (let index = 0; index < raw.length; index += 1) {
		const char = raw[index]!;
		if (char !== "\\") {
			out += char;
			continue;
		}
		const next = raw[index + 1];
		index += 1;
		if (next === undefined) break;
		switch (next) {
			case "n":
				out += "\n";
				break;
			case "t":
				out += "\t";
				break;
			case "r":
				out += "\r";
				break;
			case "a":
				out += "\u0007";
				break;
			case "b":
				out += "\b";
				break;
			case "f":
				out += "\f";
				break;
			case "v":
				out += "\v";
				break;
			case "x": {
				const hex = /^[0-9a-fA-F]{1,2}/.exec(raw.slice(index + 1))?.[0];
				if (hex) {
					out += String.fromCharCode(Number.parseInt(hex, 16));
					index += hex.length;
				}
				break;
			}
			default: {
				if (/[0-7]/.test(next)) {
					const octal = /^[0-7]{1,3}/.exec(raw.slice(index))![0];
					out += String.fromCharCode(Number.parseInt(octal, 8));
					index += octal.length - 1;
					break;
				}
				out += next;
			}
		}
	}
	return out;
}

/**
 * Littéraux de chaîne d'une ligne de C, avec le décalage de `&"…"[n]`.
 *
 * Le PTML porte le littéral dans un `<span data-token="c.string_literal">` qui
 * n'a **aucun** attribut de référence (vérifié sur 258 fonctions de `ls`) : la
 * seule source est donc le texte lui-même. Les littéraux coupés par un
 * caractère de contrôle (échappement `\n`, `\t`…) sont réduits à leur début,
 * parce que l'extracteur de chaînes s'arrête au premier octet non imprimable.
 */
export function extractStringLiterals(text: string): LiteralUse[] {
	const uses: LiteralUse[] = [];
	for (const match of text.matchAll(/"((?:[^"\\\n]|\\.)*)"(\s*\[\s*(\d+)(?:ULL|UL|L|U)?\s*\])?/g)) {
		const raw = match[1] ?? "";
		if (raw.length === 0) continue;
		const unescaped = unescapeCString(raw);
		const cut = unescaped.search(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/);
		const value = cut >= 0 ? unescaped.slice(0, cut) : unescaped;
		if (value.length < MIN_STRING_LENGTH) continue;
		const offset = match[3] ? Number.parseInt(match[3], 10) : 0;
		// Pointeur au-delà de ce qu'on sait lire (littéral coupé) : inutilisable.
		if (offset >= unescaped.length) continue;
		uses.push({ value, offset: cut >= 0 ? 0 : offset });
	}
	return uses;
}

/**
 * Adresses d'instruction d'une page de désassemblage PTML.
 *
 * La forme est `/instruction/<fonction>/<bloc>/<adresse>:<espace>` dans les
 * attributs de contexte des spans : c'est la seule liste d'adresses que l'ancien moteur
 * expose, et elle sert à délimiter les fonctions.
 */
export function extractInstructionAddresses(html: string, functionId?: string): number[] {
	const addresses = new Set<number>();
	// Le premier segment est la fonction propriétaire : une page de 0x406c00
	// contient des `data-location-references` vers les instructions d'autres
	// fonctions (cibles d'appel), qu'il ne faut pas compter dans son étendue.
	for (const match of html.matchAll(/\/instruction\/([^/"\s]+)\/([^/"\s]+)\/(0x[0-9a-fA-F]+):/g)) {
		if (functionId !== undefined && match[1] !== functionId) continue;
		const value = Number.parseInt(match[3]!, 16);
		if (Number.isFinite(value)) addresses.add(value);
	}
	return [...addresses].sort((left, right) => left - right);
}

/**
 * Étendues des blocs de base d'une fonction : pour chaque bloc, de sa première
 * à sa dernière instruction. C'est la seule étendue que l'ancien moteur permet de
 * prouver (les blocs sont contigus, la fonction ne l'est pas).
 */
export function extractBlockRanges(html: string, functionId: string): Array<[number, number]> {
	const blocks = new Map<string, { start: number; end: number }>();
	for (const match of html.matchAll(/\/instruction\/([^/"\s]+)\/([^/"\s]+)\/(0x[0-9a-fA-F]+):/g)) {
		if (match[1] !== functionId) continue;
		const block = match[2]!;
		const value = Number.parseInt(match[3]!, 16);
		if (!Number.isFinite(value)) continue;
		const current = blocks.get(block);
		if (!current) blocks.set(block, { start: value, end: value });
		else {
			if (value < current.start) current.start = value;
			if (value > current.end) current.end = value;
		}
	}
	return [...blocks.values()]
		.map((block) => [block.start, block.end] as [number, number])
		.sort((left, right) => left[0] - right[0]);
}

/**
 * Variables locales d'une page `emit-c`, telles que l'ancien moteur les adresse :
 * `/local-variable/<fonction>/<index>` → nom affiché + jeu d'adresses des
 * instructions **de cette fonction** qui l'utilisent.
 *
 * C'est la seule identité qu'accepte le modèle (`LocalVariable.Location`) :
 * elle doit correspondre exactement, sinon l'ancien moteur ignore l'entrée et reprend
 * le nom automatique (vérifié : un jeu incomplet ne change rien au C).
 */
export function extractLocalVariables(
	html: string,
	functionId: string,
): Map<string, { name: string; location: string[]; typeText: string | null }> {
	const variables = new Map<string, { name: string; location: Set<string>; typeText: string | null }>();
	const stack: Array<string | null> = [];
	let lastTypeText: string | null = null;
	for (const token of html.matchAll(/<span([^>]*)>|<\/span>/g)) {
		const attributes = token[1];
		if (attributes === undefined) {
			stack.pop();
			continue;
		}
		const context = /data-action-context-location="([^"]*)"/.exec(attributes)?.[1] ?? null;
		if (/data-token="c\.type"/.test(attributes)) {
			// Le type écrit par l'ancien moteur juste avant une déclaration : sert de valeur
			// courante (`before`) et de point de départ pour un retype.
			const text = /<span[^>]*data-token="c\.type"[^>]*>([^<]+)</.exec(html.slice(token.index ?? 0))?.[1];
			if (text) lastTypeText = text.trim();
		}
		stack.push(context);
		const definition = /data-location-definition="([^"]*)"/.exec(attributes)?.[1];
		const reference = definition ?? context;
		if (!reference || !reference.startsWith("/local-variable/")) continue;
		const parts = reference.split("/");
		if (parts[2] !== functionId) continue;
		const entry = variables.get(reference) ?? { name: "", location: new Set<string>(), typeText: lastTypeText };
		// Le nom affiché est le texte du span (premier rencontré = déclaration).
		if (entry.name === "") {
			const text = /<span[^>]*>(?:<[^>]*>)*([^<]+)</.exec(html.slice(token.index ?? 0))?.[1];
			if (text) entry.name = text.trim();
		}
		for (const ancestor of stack.slice(0, -1)) {
			if (!ancestor || !ancestor.startsWith("/instruction/")) continue;
			// Seules les instructions de la fonction comptent : une variable peut
			// apparaître dans un fragment inliné d'une autre fonction.
			if (ancestor.split("/")[2] !== functionId) continue;
			entry.location.add(ancestor.slice(ancestor.lastIndexOf("/") + 1));
		}
		variables.set(reference, entry);
	}
	const result = new Map<string, { name: string; location: string[]; typeText: string | null }>();
	for (const [key, entry] of variables) {
		if (entry.location.size === 0) continue;
		result.set(key, { name: entry.name, location: [...entry.location].sort(), typeText: entry.typeText });
	}
	return result;
}

/**
 * Adresses visées par les opérandes du désassemblage.
 *
 * l'ancien moteur écrit la cible **absolue** dans un span d'aide : `offset_to(0x419c8b)`
 * (vérifié sur `ls`, où 0x419c8b est bien la chaîne « QUOTING_STYLE » et
 * 0x4199a6 le milieu de « GNU coreutils »). Aucun calcul de déplacement RIP
 * n'est donc nécessaire : les accès relatifs à RIP sont déjà résolus.
 */
export function extractAddressTargets(html: string, functionId?: string): Map<number, string[]> {
	const targets = new Map<number, string[]>();
	// Une seule passe pour relever les instructions (position → fonction, adresse),
	// puis recherche dichotomique par `offset_to(`. L'ancienne version relançait un
	// `matchAll` sur tout le PTML à chaque opérande : quadratique, et 383 opérandes
	// dans la seule fonction 0x404d10 de `ls`.
	const instructions: Array<{ index: number; function: string | null; address: string }> = [];
	for (const match of html.matchAll(/\/instruction\/([^/"\s]+)\/[^/"\s]+\/((?:0x)?[0-9a-fA-F]+):/g)) {
		instructions.push({ index: match.index ?? 0, function: match[1] ?? null, address: match[2]! });
	}
	instructions.sort((left, right) => left.index - right.index);

	/** Instruction qui précède `position`, en O(log n). */
	const instructionBefore = (position: number): { function: string | null; address: string } | null => {
		let low = 0;
		let high = instructions.length - 1;
		let found: { function: string | null; address: string } | null = null;
		while (low <= high) {
			const middle = (low + high) >> 1;
			const entry = instructions[middle]!;
			if (entry.index <= position) {
				found = entry;
				low = middle + 1;
			} else {
				high = middle - 1;
			}
		}
		return found;
	};

	for (const match of html.matchAll(/offset_to\(/g)) {
		const position = match.index ?? 0;
		// L'adresse visée est dans le span **suivant** :
		// `offset_to(</span> <span …>0x419c8b</span>)`.
		const value = /(0x[0-9a-fA-F]+)/.exec(html.slice(position, position + 300))?.[1];
		if (!value) continue;
		const address = Number.parseInt(value, 16);
		if (!Number.isFinite(address)) continue;
		const owner = instructionBefore(position);
		if (functionId && owner?.function && owner.function !== functionId) continue;
		const list = targets.get(address) ?? [];
		if (owner && !list.includes(owner.address)) list.push(owner.address);
		targets.set(address, list);
	}
	return targets;
}

/**
 * Chaînes couvertes par une adresse : le **milieu** d'une chaîne compte comme
 * une utilisation (`&"GNU coreutils"[4]`), et deux chaînes identiques restent
 * distinctes puisqu'on raisonne par adresse.
 */
export function findStringsCovering(strings: StringEntry[], address: number): string[] {
	const covered: string[] = [];
	for (const entry of strings) {
		const start = Number.parseInt(entry.address, 16);
		const width = entry.encoding === "utf-16le" ? 2 : 1;
		const end = start + Math.max(entry.length, 1) * width;
		if (address >= start && address < end) covered.push(entry.address);
	}
	return covered;
}

/** Référence vers une adresse, telle que le désassemblage la donne. */
export interface AddressRef {
	kind: "call" | "jump" | "data";
	/** Adresse visée par la référence (clé de l'index). */
	target: string;
	/** Fonction qui contient l'instruction référente. */
	function: string;
	/** Adresse de l'instruction référente. */
	address: string;
	/** Texte de l'instruction (mnémonique et opérandes). */
	text: string;
}

/** Instruction du désassemblage, avec son bloc et son texte. */
export interface DisasmInstruction {
	address: string;
	block: string;
	text: string;
	/** Commentaire de ligne courant, tel que le PTML le rend. */
	comment?: string;
}

/**
 * Relais PLT d'un import, **prouvé** sur le désassemblage : la fonction ne peut
 * que sauter vers l'entrée GOT de l'import (aucun autre transfert de contrôle).
 *
 * C'est la source unique de la fusion relais → import : ni le nom du relais
 * (`free_2`), ni une heuristique de voisinage n'entrent dans la décision.
 */
export interface ImportRelay {
	/** Adresse du relais (`0x404670`), clé de `relays.json`. */
	address: string;
	/** Cible canonique de l'import (`/dynamic-function/free`). */
	importTarget: string;
	/** Texte de l'instruction de saut, repris tel quel du désassemblage. */
	text: string;
	/** Adresse de cette instruction : le site de l'appel vers l'import. */
	site: string;
}

/** Référence à un import depuis le désassemblage (avant mise en forme). */
export interface DynamicRef {
	name: string;
	function: string;
	address: string;
	text: string;
}

/**
 * Instructions et références d'une page de désassemblage.
 *
 * Sources **prouvées** (docs/READ-NOTES.md §5) :
 *  - `call`  : `data-location-references="/function/<id>"` sur l'étiquette appelée ;
 *  - `jump`  : `data-location-references="/basic-block/<fn>/<adresse>"` (`jmp bb_0x404ff0`) ;
 *  - `data`  : `offset_to(0x…)` (adresse absolue calculée par l'ancien moteur).
 */
export function parseDisassembly(
	html: string,
	functionId: string,
): { instructions: DisasmInstruction[]; refs: AddressRef[]; dynamicRefs: DynamicRef[] } {
	const instructions: DisasmInstruction[] = [];
	const refs: AddressRef[] = [];
	const dynamicRefs: DynamicRef[] = [];
	// Une instruction = un span dont l'attribut de contexte porte `/instruction/<fn>/<bloc>/<adresse>`.
	const pattern = /<(?:span|div)[^>]*data-action-context-location="\/instruction\/([^/"\s]+)\/([^/"\s]+)\/([^/"\s]+)[^"]*"[^>]*>/g;
	const marks: Array<{ index: number; block: string; address: string }> = [];
	for (const match of html.matchAll(pattern)) {
		if (match[1] !== functionId) continue;
		// L'adresse du PTML porte son suffixe d'espace d'adresses : `0x1008:<espace>`.
		marks.push({ index: match.index ?? 0, block: match[2]!.split(":")[0]!, address: match[3]!.split(":")[0]! });
	}
	marks.sort((left, right) => left.index - right.index);
	const seen = new Set<string>();
	for (let index = 0; index < marks.length; index += 1) {
		const mark = marks[index]!;
		if (seen.has(`${mark.block}|${mark.address}`)) continue;
		seen.add(`${mark.block}|${mark.address}`);
		const end = index + 1 < marks.length ? marks[index + 1]!.index : html.length;
		const chunk = html.slice(mark.index, end);
		// Texte réel de l'instruction, balises retirées : c'est lui que porte
		// chaque référence de cette instruction (contrat, champ `text`).
		// l'ancien moteur préfixe le contenu de l'instruction par son étiquette d'adresse
		// (« 404e5b: lea rdi, … ») : on la retire, l'adresse est déjà un champ.
		const text = ptmlToText(chunk)
			.replace(/\s+/g, " ")
			.trim()
			.replace(/^[0-9a-fA-Fx]+:\s*/, "");
		// Commentaire de ligne : l'ancien moteur le rend dans un span
		// `data-token="comment"` porteur de `data-action-context-location="/statement-comment/…"`.
		const commentSpan = /data-action-context-location="\/statement-comment\/[^"]*"[^>]*>([^<]*)</g;
		const commentBody = [...chunk.matchAll(commentSpan)].map((match) => unescapeCString(match[1]!.trim())).join(" ").trim();
		instructions.push({
			address: mark.address,
			block: mark.block,
			text,
			...(commentBody.length > 0 ? { comment: commentBody } : {}),
		});
		const location = `/function/${functionId}`;
		// Appels et sauts : la cible est dans une référence de la même instruction.
		for (const reference of chunk.matchAll(/data-location-references="(\/(?:function|dynamic-function|basic-block)\/[^"]+)"/g)) {
			const target = reference[1]!;
			const parts = target.split("/").filter(Boolean);
			if (parts[0] === "basic-block") {
				// Un saut dont le bloc appartient à une AUTRE fonction est un appel
				// terminal : sa cible est l'entrée de cette fonction, pas le bloc.
				const owner = parts[1]!.split(":")[0]!;
				if (owner !== functionId.split(":")[0]) {
					refs.push({
						kind: "jump",
						target: owner,
						function: location,
						address: mark.address,
						text,
					});
					continue;
				}
				const address = parts[parts.length - 1]!.split(":")[0]!;
				refs.push({
					kind: "jump",
					target: address,
					function: location,
					address: mark.address,
					text,
				});
			} else if (parts[0] === "dynamic-function") {
				// `/dynamic-function/<nom>` : appel (ou saut) vers un import. On le
				// garde à part : l'index ne peut pas en faire une clé d'adresse, mais
				// c'est la preuve qui rattache un relais PLT à son import.
				dynamicRefs.push({ name: parts[1]!.split(":")[0]!, function: location, address: mark.address, text });
			} else {
				const target = parts[1]!.split(":")[0]!;
				refs.push({ kind: "call", target, function: location, address: mark.address, text });
			}
		}
		// Données : chaque `offset_to(0x…)` de l'instruction.
		for (const data of chunk.matchAll(/offset_to\(<\/span>\s*<span[^>]*>(0x[0-9a-fA-F]+)/g)) {
			refs.push({ kind: "data", target: data[1]!, function: location, address: mark.address, text });
		}
	}
	// Les cibles : une entrée `call` porte l'identifiant de la fonction, qu'on
	// convertit en adresse (le PTML désassemble la cible, pas son entrée).
	return { instructions, refs, dynamicRefs };
}

/**
 * Mnémonique d'une instruction, préfixes x86 retirés.
 *
 * l'ancien moteur écrit le préfixe dans le texte : le relais PLT de `ls` sort en
 * « repne jmp qword ptr […] » (octet `notrack`), et un `endbr64` peut suivre un
 * `nop`. Sans ce décapage, aucun relais n'était reconnu.
 */
export function mnemonicOf(text: string): string {
	const prefixes = new Set(["rep", "repe", "repz", "repne", "repnz", "lock", "bnd", "notrack", "data16", "xacquire", "xrelease"]);
	const tokens = text.trim().split(/\s+/);
	let index = 0;
	while (index < tokens.length - 1 && prefixes.has(tokens[index]!.toLowerCase())) index += 1;
	return (tokens[index] ?? "").toLowerCase();
}

/**
 * Relais PLT prouvé, ou `null`.
 *
 * Preuve, dans cet ordre :
 *  1. **GOT** (cas réel de `ls`) : le corps de la fonction n'est fait que de
 *     `endbr64`/`nop` et d'un unique `jmp` dont l'opérande `offset_to(0x…)`
 *     désigne une cellule GOT chargée par une relocation d'import
 *     (`parseElfImportSlots`) → le relais ne peut que sauter vers cet import ;
 *  2. **référence directe** : si l'ancien moteur émet une `data-location-references`
 *     `/dynamic-function/<nom>` sur ce saut, elle fait foi.
 *
 * Dans les deux cas la fonction ne doit contenir **aucun** autre transfert de
 * contrôle (pas de `call`, pas de saut conditionnel, un seul saut).
 */
export function detectImportRelay(
	functionId: string,
	instructions: DisasmInstruction[],
	refs: AddressRef[],
	gotImports?: Map<string, string>,
	dynamicRefs: DynamicRef[] = [],
): ImportRelay | null {
	if (instructions.length === 0) return null;
	let jump: DisasmInstruction | undefined;
	for (const instruction of instructions) {
		const mnemonic = mnemonicOf(instruction.text);
		if (mnemonic === "jmp" || mnemonic === "b" || mnemonic === "br") {
			if (jump) return null;
			jump = instruction;
			continue;
		}
		// Neutre : préfixe CET et remplissage, rien d'autre n'est toléré.
		if (mnemonic === "endbr64" || mnemonic === "endbr32" || mnemonic.startsWith("nop")) continue;
		return null;
	}
	if (!jump) return null;
	const address = functionId.split(":")[0]!;

	// 2. Référence directe à l'import émise par l'ancien moteur (rare, mais fiable).
	const dynamic = dynamicRefs.filter((reference) => reference.address === jump!.address);
	if (dynamic.length === 1) {
		return { address, importTarget: `/dynamic-function/${dynamic[0]!.name}`, text: jump.text, site: jump.address };
	}

	// 1. Cellule GOT : un unique `offset_to(0x…)` sur l'instruction de saut.
	if (!gotImports || gotImports.size === 0) return null;
	const data = refs.filter((reference) => reference.kind === "data" && reference.address === jump!.address);
	if (data.length !== 1) return null;
	const name = gotImports.get(data[0]!.target.toLowerCase());
	if (!name) return null;
	// Le site est l'instruction du `jmp` : c'est là que le contrôle part vers
	// l'import, prouvé par le désassemblage lui-même.
	return { address, importTarget: `/dynamic-function/${name}`, text: jump.text, site: jump.address };
}

/** Longueur maximale d'une instruction x86-64. */
export const MAX_INSTRUCTION_BYTES = 15;

/**
 * Repli d'une cible qui tombe **au milieu d'une instruction** : on la ramène à
 * l'adresse de cette instruction.
 *
 * Deux marques séparées par plus de 15 octets ne sont pas deux instructions
 * voisines (une page de désassemblage peut contenir des blocs éloignés, voire
 * ceux d'une autre fonction) : sans cette borne, une cible parfaitement valide
 * était repliée sur l'instruction précédente — l'appel `malloc_2` de 0x407840
 * finissait enregistré sous 0x404674, et l'import perdait son site.
 */
export function foldIntoInstruction(target: number, instructionAddresses: number[]): number {
	for (let index = 0; index < instructionAddresses.length - 1; index += 1) {
		const start = instructionAddresses[index]!;
		const next = instructionAddresses[index + 1]!;
		if (next - start > MAX_INSTRUCTION_BYTES) continue;
		if (target > start && target < next) return start;
	}
	return target;
}

/** Adresse d'instruction (PTML du C) → numéro de ligne (1 = première). */
export function lineByInstruction(page: string): Map<string, number> {
	const mapping = new Map<string, number>();
	const lines = page.split("\n");
	for (let index = 0; index < lines.length; index += 1) {
		for (const match of lines[index]!.matchAll(/\/instruction\/[^/"\s]+\/[^/"\s]+\/(0x[0-9a-fA-F]+):/g)) {
			if (match[1] && !mapping.has(match[1])) mapping.set(match[1], index + 1);
		}
	}
	return mapping;
}

/**
 * Enregistre une utilisation d'une chaîne par une fonction : `count` avance,
 * `lines` ne retient qu'une ligne C connue (une référence vue seulement dans le
 * désassemblage reste une utilisation, sans ligne), `via` fusionne la source.
 */
export function recordStringUse(
	perUse: Map<string, XrefEntry>,
	location: string,
	name: string,
	line: number,
	via: "address" | "literal" | "table",
): XrefEntry {
	const entry = perUse.get(location) ?? { function: location, name, count: 0, lines: [] };
	entry.count += 1;
	entry.via = [...new Set([...(entry.via ?? []), via])];
	if (line > 0 && entry.lines && entry.lines.length < MAX_XREF_LINES && entry.lines[entry.lines.length - 1] !== line) {
		entry.lines.push(line);
	}
	perUse.set(location, entry);
	return entry;
}

/**
 * Relocations `R_X86_64_RELATIVE` d'un ELF : `{ entry, target }` en adresses
 * **non rebasées** (celles du fichier). Une table de pointeurs vers des chaînes
 * n'existe pas dans les octets bruts d'une PIE : elle est remplie à l'édition
 * de liens, donc seules les relocations la révèlent.
 */
export function parseRelativeRelocations(bytes: Uint8Array): Array<{ entry: number; target: number }> {
	const reader = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	if (bytes[4] !== 2) return []; // ELF32 non géré
	const tableOffset = Number(reader.getBigUint64(0x28, true));
	const entrySize = reader.getUint16(0x3a, true);
	const count = reader.getUint16(0x3c, true);
	if (tableOffset === 0 || entrySize === 0 || count === 0) return [];
	const sections: Array<{ type: number; offset: number; size: number }> = [];
	for (let index = 0; index < count; index += 1) {
		const base = tableOffset + index * entrySize;
		if (base + 64 > bytes.length) break;
		sections.push({
			type: reader.getUint32(base + 4, true),
			offset: Number(reader.getBigUint64(base + 0x18, true)),
			size: Number(reader.getBigUint64(base + 0x20, true)),
		});
	}
	const relocations: Array<{ entry: number; target: number }> = [];
	for (const section of sections) {
		if (section.type !== 4) continue; // SHT_RELA uniquement
		const limit = Math.min(section.offset + section.size, bytes.length);
		for (let offset = section.offset; offset + 24 <= limit; offset += 24) {
			const place = Number(reader.getBigUint64(offset, true));
			const info = reader.getBigUint64(offset + 8, true);
			const addend = Number(reader.getBigUint64(offset + 16, true));
			if (Number(info & 0xffffffffn) !== 8) continue; // R_X86_64_RELATIVE
			relocations.push({ entry: place, target: addend });
		}
	}
	return relocations;
}

/**
 * Entrées GOT qui portent un import : `slot` = adresse de la cellule dans le
 * fichier (non rebasée), `name` = symbole visé, lu dans la table de symboles
 * dynamiques.
 *
 * Source : les relocations ELF `R_X86_64_JUMP_SLOT` (7) et `R_X86_64_GLOB_DAT`
 * (6) de type SHT_RELA dont le symbole est **indéfini** (importé). C'est la
 * preuve qui relie le `jmp [rip + …]` d'un relais PLT à son import : l'ancien moteur
 * n'émet aucune `data-location-references` pour ce saut, mais l'opérande
 * `offset_to(0x…)` donne la cellule GOT, et la relocation donne le symbole.
 */
export function parseElfImportSlots(bytes: Uint8Array): Array<{ slot: number; name: string }> {
	if (bytes.length < 0x40 || bytes[4] !== 2) return []; // ELF32 non géré
	const reader = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const tableOffset = Number(reader.getBigUint64(0x28, true));
	const entrySize = reader.getUint16(0x3a, true);
	const count = reader.getUint16(0x3c, true);
	if (tableOffset === 0 || entrySize === 0 || count === 0) return [];
	const sections: Array<{ type: number; offset: number; size: number; link: number }> = [];
	for (let index = 0; index < count; index += 1) {
		const base = tableOffset + index * entrySize;
		if (base + 64 > bytes.length) break;
		sections.push({
			type: reader.getUint32(base + 4, true),
			offset: Number(reader.getBigUint64(base + 0x18, true)),
			size: Number(reader.getBigUint64(base + 0x20, true)),
			link: reader.getUint32(base + 0x28, true),
		});
	}
	const slots: Array<{ slot: number; name: string }> = [];
	const symbolName = (symbolSection: { offset: number; size: number; link: number }, symbolIndex: number): string | null => {
		const symbolOffset = symbolSection.offset + symbolIndex * 24;
		if (symbolOffset + 24 > symbolSection.offset + symbolSection.size) return null;
		const stringSection = sections[symbolSection.link];
		if (!stringSection) return null;
		const nameOffset = reader.getUint32(symbolOffset, true);
		const start = stringSection.offset + nameOffset;
		if (nameOffset === 0 || start >= stringSection.offset + stringSection.size) return null;
		let end = start;
		while (end < bytes.length && bytes[end] !== 0) end += 1;
		return new TextDecoder().decode(bytes.subarray(start, end));
	};
	for (const section of sections) {
		if (section.type !== 4) continue; // SHT_RELA
		const symbolSection = sections[section.link];
		if (!symbolSection || symbolSection.type !== 11) continue; // SHT_DYNSYM
		const limit = Math.min(section.offset + section.size, bytes.length);
		for (let offset = section.offset; offset + 24 <= limit; offset += 24) {
			const place = Number(reader.getBigUint64(offset, true));
			const info = reader.getBigUint64(offset + 8, true);
			const type = Number(info & 0xffffffffn);
			if (type !== 6 && type !== 7) continue; // GLOB_DAT / JUMP_SLOT
			const name = symbolName(symbolSection, Number(info >> 32n));
			if (!name) continue;
			slots.push({ slot: place, name });
		}
	}
	return slots;
}

export function extractCalls(
	html: string,
	selfId: string,
): { callees: Map<string, number> } {
	const callees = new Map<string, number>();
	const tokens = html.match(/<span[^>]*data-token="c\.function"[^>]*>[^<]*<\/span>/g) ?? [];
	for (const token of tokens) {
		const target =
			/data-action-context-location="([^"]+)"/.exec(token)?.[1] ??
			/data-location-definition="([^"]+)"/.exec(token)?.[1] ??
			dataLocationReferences(token);
		if (!target || target === selfId) continue;
		if (!target.startsWith("/function/") && !target.startsWith("/dynamic-function/")) continue;
		callees.set(target, (callees.get(target) ?? 0) + 1);
	}
	return { callees };
}

const dataLocationReferences = (token: string): string | undefined =>
	/data-location-references="([^"]+)"/.exec(token)?.[1];

// ------------------------------------------------------------------ persistance

/** Index persistés : `/data/projects/<id>/index/<epoch>/`. */
export class IndexStore {
	readonly #projectsDir: string;

	constructor(projectsDir: string) {
		this.#projectsDir = projectsDir;
	}

	#dir(projectId: string, epoch: number): string {
		return join(this.#projectsDir, projectId, "index", String(epoch));
	}

	path(projectId: string, epoch: number, name: string): string {
		return join(this.#dir(projectId, epoch), name);
	}

	/**
	 * Index complet et au bon format ? Vérifie **tous** les fichiers attendus et
	 * la version inscrite dans `status.json` : un index produit par une version
	 * antérieure du service n'est jamais servi.
	 */
	has(projectId: string, epoch: number): boolean {
		for (const name of INDEX_FILES) {
			if (!existsSync(this.path(projectId, epoch, name))) return false;
		}
		const status = this.#readRaw<IndexStatusFile>(projectId, epoch, "status.json");
		return status !== null && status.formatVersion === INDEX_FORMAT_VERSION;
	}

	#readRaw<T>(projectId: string, epoch: number, name: string): T | null {
		const file = this.path(projectId, epoch, name);
		if (!existsSync(file)) return null;
		try {
			return JSON.parse(readFileSync(file, "utf8")) as T;
		} catch {
			return null;
		}
	}

	read<T>(projectId: string, epoch: number, name: string): T | null {
		// Aucune donnée n'est lisible hors d'un index complet et au bon format.
		if (!this.has(projectId, epoch)) return null;
		return this.#readRaw<T>(projectId, epoch, name);
	}

	write(projectId: string, epoch: number, name: string, value: unknown): void {
		const dir = this.#dir(projectId, epoch);
		mkdirSync(dir, { recursive: true });
		const file = join(dir, name);
		const temporary = `${file}.tmp`;
		writeFileSync(temporary, JSON.stringify(value));
		renameSync(temporary, file);
	}

	/**
	 * Index complet le plus récent, quel que soit son epoch. Un index d'un autre
	 * epoch répond quand celui de l'epoch courante n'est pas encore construit
	 * (juste après une édition) : le service ne sert ainsi jamais une donnée
	 * fausse, seulement une donnée un peu plus ancienne.
	 */
	readNewest<T>(projectId: string, name: string, epoch: number): T | null {
		const seen = new Set<string>();
		for (let candidate = epoch; candidate >= 0; candidate -= 1) {
			const direct = String(candidate);
			if (!seen.has(direct) && this.has(projectId, candidate)) return this.#readRaw<T>(projectId, candidate, name);
		}
		const base = join(this.#projectsDir, projectId, "index");
		if (!existsSync(base)) return null;
		const epochs = readdirSync(base, { withFileTypes: true })
			.filter((entry) => entry.isDirectory() && /^\d+$/.test(entry.name))
			.map((entry) => Number(entry.name))
			.filter((value) => value <= epoch)
			.sort((left, right) => right - left);
		for (const candidate of epochs) {
			if (this.has(projectId, candidate)) return this.#readRaw<T>(projectId, candidate, name);
		}
		return null;
	}

	/**
	 * Lit un fichier de l'index **le plus récent présent sur disque**, sans
	 * exiger que l'index soit prêt. Utile aux routes servies depuis le modèle
	 * (`index/functions`), qui doivent rester immédiates : un index en cours de
	 * construction ne fait qu'omettre les champs facultatifs.
	 */
	readLatest<T>(projectId: string, name: string): T | null {
		const base = join(this.#projectsDir, projectId, "index");
		if (!existsSync(base)) return null;
		const epochs = readdirSync(base, { withFileTypes: true })
			.filter((entry) => entry.isDirectory() && /^\d+$/.test(entry.name))
			.map((entry) => Number(entry.name))
			.sort((left, right) => right - left);
		for (const candidate of epochs) {
			if (!this.has(projectId, candidate)) continue;
			const value = this.#readRaw<T>(projectId, candidate, name);
			if (value !== null) return value;
		}
		return null;
	}

	/** Supprime les index des autres epochs (une seule reste sur disque). */
	pruneOtherEpochs(projectId: string, keepEpoch: number): void {
		const base = join(this.#projectsDir, projectId, "index");
		if (!existsSync(base)) return;
		for (const entry of readdirSync(base, { withFileTypes: true })) {
			if (!entry.isDirectory() || entry.name === String(keepEpoch)) continue;
			rmSync(join(base, entry.name), { recursive: true, force: true });
		}
	}
}

/** Taille totale d'un dossier, en octets (mesure du smoke). */
export function directorySize(dir: string): number {
	if (!existsSync(dir)) return 0;
	let total = 0;
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		const path = join(dir, entry.name);
		total += entry.isDirectory() ? directorySize(path) : statSync(path).size;
	}
	return total;
}
