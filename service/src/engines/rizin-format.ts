/**
 * Mise en forme des sorties Rizin pour le contrat `rizin-4` et son **avenant 1**
 * (`briefs/ultraviolet-rizin-read-avenant-1.md`).
 *
 * Deux responsabilités, **un seul endroit** :
 *  - réécriture des noms Rizin (`sym.imp.free` → `free`, `fcn.00004670` → nom
 *    courant ou `sub_404670`, `data.000199a6` → `data_4199a6`, `str.COLORTERM`
 *    → `str_COLORTERM`) ;
 *  - formage des réponses `RzDisasm` / `RzDecompile` / `StringEntry` / xrefs,
 *    avec le **vocabulaire de coloration de l'ancien moteur** (`c.*` et `asm.*`).
 *
 * Les adresses ne sont **pas** réécrites ici : le moteur démarre Rizin à notre
 * base (`-B`), donc `pdfj`, `pdgj`, `izj` et `axtj` sortent déjà dans l'espace
 * Ultraviolet (prouvé sur `ls`, `sample-stripped` et `sample-vm`).
 */

import { looksAddressLike, refOfAddresses, refOfOperands, type InlineRef, type RefResolver } from "./inline-refs";

export interface RzNameContext {
	/** Nom courant d'une adresse (renommage de Thomas compris), ou `null`. */
	nameAt: (address: number) => string | null;
	/** Identifiant `/function/…` si l'adresse est le début d'une fonction connue. */
	functionAt: (address: number) => string | null;
	/**
	 * Registres de l'architecture, lus dans le **profil de Rizin** (`arj`).
	 * Jamais une liste écrite à la main : elle serait fausse pour une autre
	 * architecture, et l'avenant impose le profil du moteur.
	 */
	registers?: ReadonlySet<string>;
	/**
	 * Cible d'édition d'une **variable** du C, si elle correspond à une variable
	 * Rizin réellement éditable (`afv`) : renvoie `/rz-var/<fn>/<nom>`, sinon
	 * `null`. Les autres spans n'en portent pas.
	 */
	varTarget?: (text: string) => string | null;
	/**
	 * Cible d'édition d'une **globale/donnée** du C (`global_variable` de `pdgj`),
	 * ou `null` si l'annotation ne désigne pas une adresse connue.
	 */
	globalTarget?: (text: string, offset: number | null) => string | null;
	/** Cible `/type/<nom>` pour un nom de type nommé (struct/union/enum/typedef). */
	typeTarget?: (text: string) => string | null;
	/**
	 * Résolveur des références en ligne (V5). Construit par le service à partir
	 * des tables **déjà en cache** ; sans lui, aucune instruction ne porte `ref`.
	 */
	refAt?: RefResolver;
	/** Noms de flags/symboles → adresse, pour les opérandes symbolisés (V5). */
	refNames?: ReadonlyMap<string, number>;
}

/** Jeton d'assemblage, au vocabulaire de l'ancien moteur. */
export interface RzToken {
	text: string;
	token: string;
}

export interface RzInstruction {
	address: string;
	bytes: string;
	mnemonic: string;
	operands: string;
	/** Coloration : `join("")` des `text` === `mnemonic + " " + operands`. */
	tokens?: RzToken[];
	kind?: "call" | "jump" | "cjump" | "ret" | "other";
	target?: string;
	targetFunction?: string;
	comment?: string;
	label?: string;
	/**
	 * Référence en ligne (V5) : première opérande d'adresse qui pointe sur une
	 * chaîne, un symbole ou une fonction connue. **Absent** quand il n'y a rien
	 * de résolu — le champ ne vaut jamais `null`.
	 */
	ref?: InlineRef;
}

export interface RzDisasm {
	function: string;
	name: string;
	instructions: RzInstruction[];
}

/** Noms de jetons C de l'ancien moteur (l'interface les rend en `data-token`). */
export type CToken =
	| "c.keyword"
	| "c.type"
	| "c.function"
	| "c.function_parameter"
	| "c.variable"
	| "c.constant"
	| "c.comment"
	| "c.string_literal";

export interface RzDecompile {
	function: string;
	code: string;
	lines: Array<{ addresses: string[] }>;
	spans?: Array<{
		line: number;
		start: number;
		end: number;
		token: CToken;
		target?: string;
	}>;
	/**
	 * Avertissements rz-ghidra retirés du haut du C (`// WARNING …`), rendus à
	 * part : l'interface les affiche repliés. `lines` et `spans` sont calculés
	 * sur le `code` **sans** ces lignes.
	 */
	warnings?: string[];
}

/** Préfixes de symboles que Rizin accole à un nom ou à une adresse. */
const SYMBOL_PREFIXES = [
	"sym.imp.",
	"sym.",
	"imp.",
	"entry.",
	"fcn.",
	"data.",
	"obj.",
	"str.",
	"loc.",
	"bb.",
	"unk.",
	"method.",
	"case.",
	"switch.",
] as const;

/** `sym.imp.puts`, `entry.fini0`, `str.8.32`, `_data.00422738`… (avec ou sans `_`). */
const SYMBOL_NAME = /^_?(?:sym\.imp\.|sym\.|imp\.|entry\.|fcn\.|data\.|obj\.|str\.|loc\.|bb\.|unk\.|method\.|case\.|switch\.)[\w.]*[A-Za-z0-9_]/;

const hexAddress = (digits: string): number => Number.parseInt(digits, 16);
const isHexAddress = (text: string): boolean => /^[0-9a-fA-F]{4,16}$/.test(text);

/** Vrai si le nom est encore un nom Rizin (préfixe du moteur). */
export function hasRizinPrefix(name: string | null): boolean {
	return typeof name === "string" && SYMBOL_NAME.test(name);
}

/** Points d'un nom Rizin qui n'est pas une adresse : `str.8.32` → `str_8_32`. */
const dotted = (body: string): string => body.replace(/^\.+/, "").replace(/\./g, "_");

/** Contexte vide : nettoyer un nom sans renseignement de renommage. */
const NO_CONTEXT: RzNameContext = { nameAt: () => null, functionAt: () => null };

/**
 * Nettoie **un nom de symbole Rizin** — **une seule règle**, partagée par le C,
 * l'assembleur, `index/functions`, `index/strings` et les appelants d'`xrefs`.
 * Une même fonction porte donc le même nom partout.
 *
 * | Rizin | rendu | remarque |
 * |---|---|---|
 * | `sym.imp.puts`, `sym.free`, `imp.error` | `puts`, `free`, `error` | import ou symbole nommé |
 * | `entry.fini0`, `entry.init0` | `fini0`, `init0` | le préfixe `entry.` tombe |
 * | `fcn.00404670` | renommage courant, sinon `sub_404670` | le renommage de Thomas gagne |
 * | `data.00422738`, `_data.00422738`, `obj.…` | `data_422738` | |
 * | `str.00419a2b` | `str_419a2b` | chaîne désignée par son adresse |
 * | `str.8.32` | `str_8_32` | nom à points : les points deviennent `_` |
 * | `case.0x404abc`, `switch.…` | `case_0x404abc` | |
 *
 * Un nom sans préfixe (`main`, `sv_strlen`, `_start`) est rendu tel quel.
 */
export function cleanSymbolName(raw: string, context: RzNameContext): string {
	if (!raw) return raw;
	const name = raw.startsWith("_") && SYMBOL_NAME.test(raw) ? raw.slice(1) : raw;
	const prefix = SYMBOL_PREFIXES.find((candidate) => name.startsWith(candidate));
	if (!prefix) return raw;
	const body = name.slice(prefix.length);
	if (body.length === 0) return raw;
	switch (prefix) {
		case "sym.imp.":
		case "sym.":
		case "imp.":
		case "entry.":
			return body;
		case "fcn.":
		case "loc.":
		case "bb.":
		case "unk.":
		case "method.": {
			if (!isHexAddress(body)) return `sub_${dotted(body)}`;
			const address = hexAddress(body);
			const known = context.nameAt(address);
			return known && !hasRizinPrefix(known) ? known : `sub_${address.toString(16)}`;
		}
		case "data.":
		case "obj.": {
			if (!isHexAddress(body)) return `data_${dotted(body)}`;
			const address = hexAddress(body);
			const known = context.nameAt(address);
			return known && !hasRizinPrefix(known) ? known : `data_${address.toString(16)}`;
		}
		case "str.": {
			if (!isHexAddress(body)) return `str_${dotted(body)}`;
			const address = hexAddress(body);
			const known = context.nameAt(address);
			return known && !hasRizinPrefix(known) ? known : `str_${address.toString(16)}`;
		}
		case "case.":
		case "switch.":
			return `${prefix.slice(0, -1)}_${dotted(body)}`;
		default:
			return raw;
	}
}

/**
 * Nom affichable d'une fonction ou d'une donnée : tout nom Rizin est nettoyé
 * (`sym.imp.puts` → `puts`, `fcn.00417070` → `sub_417070`, `str.8.32` →
 * `str_8_32`) ; un vrai nom (`main`, renommage de Thomas) est conservé.
 */
export function displayName(name: string | null, address: number): string | null {
	if (!name) return null;
	if (!hasRizinPrefix(name)) return name;
	const cleaned = cleanSymbolName(name, NO_CONTEXT);
	return cleaned.length > 0 ? cleaned : `sub_${address.toString(16)}`;
}

/**
 * Réécrit les noms Rizin d'un texte : opérandes, désassemblage, C.
 *
 * Une seule règle, `cleanSymbolName`, partagée avec les listes. Les adresses
 * nues (`0x404d10`) sont déjà dans notre espace : elles ne sont pas touchées.
 */
export function cleanRizinSymbols(text: string, context: RzNameContext): string {
	if (!text) return text;
	return text.split("\n").map((line) => cleanLineWithMap(line, context).text).join("\n");
}

/** Règle de réécriture appliquée à une position : `match[0]` → `text`. */
interface Rule {
	pattern: RegExp;
	render: (match: RegExpExecArray, context: RzNameContext) => string;
	/** Vrai si la position est un début de mot (le préfixe ne colle pas à un identifiant). */
	boundary: boolean;
}

const SYMBOL_RULES: Rule[] = [
	{
		pattern: SYMBOL_NAME,
		render: (match, context) => cleanSymbolName(match[0], context),
		boundary: true,
	},
];

/**
 * Nettoie **une ligne** en gardant la correspondance des positions.
 *
 * Renvoie le texte nettoyé et une table `map` de `line.length + 1` entrées :
 * `map[index]` est la position du caractère `index` de la ligne d'origine dans
 * la ligne nettoyée. C'est ce qui permet aux `spans` de rester justes quand un
 * remplacement change la longueur (`sym.imp.free` → `free`) — sinon les
 * annotations de rz-ghidra dérivent à droite de chaque nom remplacé.
 *
 * L'indentation et tout le reste du texte sont recopiés **à l'identique**.
 */
export function cleanLineWithMap(line: string, context: RzNameContext): { text: string; map: number[] } {
	const map = new Array<number>(line.length + 1);
	let out = "";
	let index = 0;
	while (index < line.length) {
		const atWordStart = index === 0 || !/[\w.]/.test(line[index - 1]!);
		let rule: Rule | null = null;
		let match: RegExpExecArray | null = null;
		if (atWordStart) {
			for (const candidate of SYMBOL_RULES) {
				const found = candidate.pattern.exec(line.slice(index));
				if (found) {
					rule = candidate;
					match = found;
					break;
				}
			}
		}
		if (rule && match) {
			for (let cursor = index; cursor < index + match[0].length; cursor += 1) map[cursor] = out.length;
			out += rule.render(match, context);
			index += match[0].length;
			map[index] = out.length;
			continue;
		}
		map[index] = out.length;
		out += line[index];
		index += 1;
	}
	map[line.length] = out.length;
	return { text: out, map };
}

/**
 * Commentaire d'instruction, décodé.
 *
 * rizin renvoie `CC` en **base64** dès que le texte contient un caractère non
 * trivial (`Y29tbWVudGFpcmUg…` pour « commentaire de … »), parfois préfixé
 * `base64:`. On décode quand c'est du base64 plausible et du texte imprimable.
 */
export function decodeComment(value: unknown): string | undefined {
	if (typeof value !== "string" || value.length === 0) return undefined;
	const body = value.startsWith("base64:") ? value.slice("base64:".length) : value;
	if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body) || body.length % 4 !== 0) return value;
	try {
		const decoded = Buffer.from(body, "base64").toString("utf8");
		// Imprimable (et non vide) : c'est bien le commentaire de l'utilisateur.
		return /^[\x20-\x7e\u00a0-\uffff]+$/.test(decoded) && decoded.length > 0 ? decoded : value;
	} catch {
		return value;
	}
}

/** `kind` d'une instruction `pdfj` (les types Rizin sont déjà proches). */
const kindOf = (type: string | undefined): RzInstruction["kind"] => {
	switch (type) {
		case "call":
		case "ucall":
		case "icall":
			return "call";
		case "jmp":
			return "jump";
		case "cjmp":
		case "rcall":
			return "cjump";
		case "ret":
			return "ret";
		default:
			return "other";
	}
};

/**
 * Opérandes lisibles.
 *
 * `pdfj` ne fournit pas `opex.operands` sur ce rizin : la forme **symbolique**
 * est dans `disasm` (« call sym.imp.strrchr »), la forme numérique dans
 * `opcode` (« call 0x404900 »). On prend la première et on nettoie les noms ;
 * les adresses qu'elle contient sont déjà dans notre espace (`-B`).
 */
const operandsOf = (op: Record<string, unknown>): string => {
	const opex = op.opex as { operands?: unknown } | undefined;
	const raw = typeof opex?.operands === "string" ? opex.operands : "";
	if (raw.length > 0) return raw.replace(/,\s*/g, ", ").trim();
	const text = typeof op.disasm === "string" ? op.disasm : "";
	const space = text.indexOf(" ");
	return space < 0 ? "" : text.slice(space + 1).trim();
};

const hex = (value: unknown): string | null => {
	const numeric = typeof value === "number" ? value : Number.NaN;
	return Number.isFinite(numeric) ? `0x${numeric.toString(16)}` : null;
};

/** Préfixes de mnémonique : le mot suivant est le vrai mnémonique. */
const MNEMONIC_PREFIXES = new Set(["rep", "repe", "repne", "repnz", "repz", "lock", "bnd", "notrack"]);
/** Qualificatifs de taille : `asm.helper` dans le vocabulaire de l'ancien moteur. */
const SIZE_HELPERS = new Set([
	"byte",
	"word",
	"dword",
	"qword",
	"tbyte",
	"oword",
	"xmmword",
	"ymmword",
	"zmmword",
	"ptr",
	"near",
	"far",
	"short",
]);

/**
 * Découpe une instruction en jetons colorables (avenant 1, `asm.*`).
 *
 * **Invariant** (testé sur les 1 538 instructions de `main` de `ls`) :
 * `tokens.map((t) => t.text).join("") === mnemonic + (operands ? " " + operands : "")`.
 * Aucun caractère n'est perdu : tout ce qui n'a pas de couleur sort en `""`.
 *
 * Les registres viennent du **profil de Rizin** (`arj`), passé dans le contexte :
 * une architecture sans `rax` n'aura pas `rax` reconnu, et inversement.
 */
export function tokenizeInstruction(mnemonic: string, operands: string, context: RzNameContext): RzToken[] {
	const text = operands.length > 0 ? `${mnemonic} ${operands}` : mnemonic;
	const registers = context.registers ?? new Set<string>();
	const tokens: RzToken[] = [];
	const push = (value: string, token: string): void => {
		if (value.length > 0) tokens.push({ text: value, token });
	};
	let index = 0;
	let sawMnemonic = false;
	let afterPrefix = false;
	while (index < text.length) {
		const rest = text.slice(index);
		const character = text[index]!;
		// Opérande mémoire d'abord : `[rbx + 0x10]` sort d'un seul tenant, sinon
		// `[` serait neutre et `rbx` deviendrait un registre isolé.
		if (character === "[") {
			const close = text.indexOf("]", index);
			if (close > index) {
				push(text.slice(index, close + 1), "asm.memory-operand");
				index = close + 1;
				continue;
			}
		}
		// Espaces et séparateurs : neutres, mais toujours rendus.
		const neutral = /^(\s+|[,[\]{}():+*]+)/.exec(rest);
		if (neutral) {
			push(neutral[0], "");
			index += neutral[0].length;
			continue;
		}
		const number = /^(?:0x[0-9a-fA-F]+|\d+)/.exec(rest);
		if (number) {
			push(number[0], "asm.immediate-value");
			index += number[0].length;
			continue;
		}
		const word = /^[A-Za-z_][A-Za-z0-9_.]*/.exec(rest);
		if (word) {
			const value = word[0];
			const lower = value.toLowerCase();
			if (!sawMnemonic) {
				push(value, "asm.mnemonic");
				sawMnemonic = true;
				afterPrefix = MNEMONIC_PREFIXES.has(lower);
			} else if (afterPrefix) {
				// `repne jmp qword [...]` : le second mot est le mnémonique.
				push(value, "asm.mnemonic");
				afterPrefix = false;
			} else if (SIZE_HELPERS.has(lower)) {
				push(value, "asm.helper");
			} else if (registers.has(lower)) {
				push(value, "asm.register");
			} else {
				push(value, "asm.label");
			}
			index += value.length;
			continue;
		}
		// Tout le reste (un `-` isolé, un `%`, …) : neutre, jamais perdu.
		push(character, "");
		index += 1;
	}
	return tokens;
}

/**
 * `pdfj` de Rizin → `RzDisasm` du contrat + avenant.
 *
 * `name` est le nom courant de la fonction (renommage compris) ; les
 * commentaires utilisateur viennent de `pdfj.ops[].comment`.
 */
export function formatDisassembly(
	raw: Record<string, unknown>,
	functionId: string,
	name: string,
	context: RzNameContext,
	/** Bornes de la fonction : une cible à l'intérieur est un bloc `bb_0x…`. */
	bounds?: { start: number; end: number },
): RzDisasm {
	const ops = Array.isArray(raw.ops) ? (raw.ops as Array<Record<string, unknown>>) : [];
	const instructions: RzInstruction[] = ops.map((op) => {
		const address = hex(op.offset) ?? "0x0";
		const disasm = typeof op.disasm === "string" ? op.disasm : "";
		const mnemonic = (typeof op.type === "string" && disasm.length > 0
			? disasm.split(" ")[0]
			: typeof op.opcode === "string"
				? op.opcode.split(" ")[0]
				: "") ?? "";
		const kind = kindOf(typeof op.type === "string" ? op.type : undefined);
		let operands = cleanRizinSymbols(operandsOf(op), context);
		const lowerMnemonic = mnemonic.toLowerCase();
		const jump = typeof op.jump === "number" ? op.jump : null;
		const fail = typeof op.fail === "number" ? op.fail : null;
		const target = jump !== null && jump > 0 ? jump : kind === "call" ? null : fail;
		const targetFunction = target !== null ? context.functionAt(target) : null;
		// Cible de saut **intra-fonction** : rendue `bb_0x…` comme avant, sans
		// changer `target`, et le texte des tokens suit (invariant conservé).
		if (
			bounds &&
			(kind === "jump" || kind === "cjump") &&
			jump !== null &&
			jump >= bounds.start &&
			jump < bounds.end
		) {
			const text = `0x${jump.toString(16)}`;
			if (operands.startsWith(text)) operands = `bb_${operands}`;
		}
		const comment = decodeComment(op.comment);
		// Rizin calcule déjà l'adresse de l'opérande (`ptr`) et ses xrefs : c'est
		// la source la plus sûre, le texte étant souvent symbolisé
		// (`qword str.password:`). Pas de `ref` sur un saut ou un appel direct :
		// `target` dit déjà où il va.
		const self = typeof op.offset === "number" ? op.offset : null;
		const addresses = [
			// `ptr` qui pointe sur l'instruction elle-même (drapeau `case_…`) n'est
			// pas une référence : c'est le marqueur de l'instruction courante.
			typeof op.ptr === "number" && op.ptr > 0 && op.ptr !== self ? op.ptr : null,
			...(Array.isArray(op.xrefs_from)
				? (op.xrefs_from as Array<{ addr?: unknown }>).map((entry) => (typeof entry.addr === "number" ? entry.addr : null))
				: []),
		];
		// Un saut ou un appel **direct** a déjà `target` : pas de doublon. Un appel
		// indirect (`call qword [GOT]`) garde sa ref, c'est là qu'elle sert.
		const controlFlow = kind === "call" || kind === "jump" || kind === "cjump" || kind === "ret";
		const ref =
			context.refAt && !(controlFlow && target !== null) && looksAddressLike(operands)
				? refOfAddresses(addresses, context.refAt) ??
					refOfOperands(operands, context.refAt, context.refNames)
				: null;
		return {
			address,
			bytes: typeof op.bytes === "string" ? op.bytes.toLowerCase().replace(/\s+/g, "") : "",
			mnemonic: lowerMnemonic,
			operands,
			tokens: tokenizeInstruction(lowerMnemonic, operands, context),
			kind,
			...(target !== null && target > 0 ? { target: `0x${target.toString(16)}` } : {}),
			...(targetFunction ? { targetFunction } : {}),
			...(comment ? { comment } : {}),
			...(ref === null ? {} : { ref }),
		};
	});
	return { function: functionId, name, instructions };
}

/** Annotation de rz-ghidra → jeton C de l'ancien moteur (avenant 1, table obligatoire). */
const C_TOKENS: Record<string, CToken> = {
	// `syntax_highlight` de `pdgj`
	keyword: "c.keyword",
	datatype: "c.type",
	comment: "c.comment",
	// annotations typées de `pdgj`
	function_name: "c.function",
	function_parameter: "c.function_parameter",
	local_variable: "c.variable",
	global_variable: "c.variable",
	constant_variable: "c.constant",
};

/** Candidat de span, avec sa priorité de fusion. */
interface SpanCandidate {
	line: number;
	start: number;
	end: number;
	token: CToken;
	target?: string;
	/** Plus grand = plus fort : annoté par rz-ghidra > `syntax_highlight` > littéral. */
	priority: number;
}

/**
 * Résout les spans d'une ligne en **spans disjoints et triés**.
 *
 * rz-ghidra émet deux fois la même plage : une annotation **typée**
 * (`type: "function_name"`, avec `offset` donc `target`) **et** un
 * `syntax_highlight` du même type. Sans fusion, chaque nom s'écrit deux fois
 * dans le C (`iVar9iVar9`).
 *
 * Règle de fusion, appliquée ligne par ligne :
 *  - tri par `start`, puis par `end` décroissant (le plus long d'abord), puis
 *    par priorité décroissante (typé > `syntax_highlight` > littéral) ;
 *  - **plage identique** : un seul span, celui de plus forte priorité ; le
 *    `target` de l'autre est reporté s'il manque ;
 *  - **chevauchement partiel** : le span déjà retenu gagne, le suivant est
 *    ignoré — il commence à l'intérieur d'un token déjà coloré ;
 *  - **span vide** (`start >= end`) : jeté.
 */
export function resolveSpans(candidates: SpanCandidate[]): NonNullable<RzDecompile["spans"]> {
	const sorted = [...candidates]
		.filter((candidate) => candidate.end > candidate.start && candidate.line >= 0)
		.sort(
			(left, right) =>
				left.line - right.line ||
				left.start - right.start ||
				right.end - left.end ||
				right.priority - left.priority,
		);
	const kept: SpanCandidate[] = [];
	let lastLine = -1;
	let lastEnd = 0;
	for (const candidate of sorted) {
		if (candidate.line !== lastLine) {
			kept.push(candidate);
			lastLine = candidate.line;
			lastEnd = candidate.end;
			continue;
		}
		const previous = kept[kept.length - 1]!;
		if (candidate.start >= lastEnd) {
			kept.push(candidate);
			lastEnd = candidate.end;
			continue;
		}
		// Même plage : doublon exact, on ne garde que le premier (priorité).
		if (candidate.start === previous.start && candidate.end === previous.end) {
			if (!previous.target && candidate.target) previous.target = candidate.target;
			continue;
		}
		// Chevauchement partiel : le span retenu gagne, celui-ci est ignoré.
	}
	return kept.map((candidate) => ({
		line: candidate.line,
		start: candidate.start,
		end: candidate.end,
		token: candidate.token,
		...(candidate.target ? { target: candidate.target } : {}),
	}));
}

/**
 * `pdgj` de Rizin → `RzDecompile` du contrat + avenant.
 *
 * Les annotations de rz-ghidra portent des **positions de caractère** dans
 * `code` (`start`/`end`), pas des numéros de ligne :
 *  - `offset` → l'adresse d'instruction liée à la ligne où tombe le caractère ;
 *  - `syntax_highlight` et les annotations typées → `spans` avec un `token` du
 *    vocabulaire de l'ancien moteur (`c.*`), `start`/`end` ramenés à la ligne ;
 *  - les littéraux `"…"` (hors commentaires) → `c.string_literal`, détecté ici.
 *
 * `code` **garde son indentation d'origine** : on ne touche qu'aux symboles.
 * `lines` a exactement autant d'entrées que `code.split("\n")`.
 */
export function formatDecompile(
	raw: Record<string, unknown>,
	functionId: string,
	context: RzNameContext,
): RzDecompile {
	const rawCode = typeof raw.code === "string" ? raw.code : "";
	const allLines = rawCode.split("\n");
	// Les avertissements de rz-ghidra occupent le **haut** du C : on les sort du
	// code (avec les lignes vides qui les séparent) et on les rend à part.
	const warnings: string[] = [];
	const WARNING = /^\s*\/\/\s*(?:WARNING|\[rz-ghidra\])/;
	let dropped = 0;
	if (allLines.some((line) => WARNING.test(line))) {
		let scan = 0;
		// Lignes vides de tête, puis le bloc d'avertissements (et ses blancs).
		while (scan < allLines.length && allLines[scan]!.trim() === "") scan += 1;
		while (scan < allLines.length) {
			const line = allLines[scan]!;
			if (WARNING.test(line)) {
				// Le texte des avertissements porte aussi des noms Rizin
				// (`sym.imp.__fprintf_chk`, `fcn.00…`) : même nettoyage.
				warnings.push(cleanRizinSymbols(line.trim(), context));
				scan += 1;
				continue;
			}
			if (line.trim() === "") {
				let look = scan;
				while (look < allLines.length && allLines[look]!.trim() === "") look += 1;
				if (look < allLines.length && WARNING.test(allLines[look]!)) {
					scan = look;
					continue;
				}
			}
			break;
		}
		dropped = scan;
	}
	const droppedChars = dropped === 0 ? 0 : allLines.slice(0, dropped).join("\n").length + 1;
	const rawLines = dropped === 0 ? allLines : allLines.slice(dropped);
	// Nettoyage **ligne par ligne**, avec la table de positions : rz-ghidra
	// donne des positions de caractère sur le texte brut, et un remplacement de
	// nom peut changer la longueur (`sym.imp.free` → `free`).
	const cleaned = rawLines.map((line) => cleanLineWithMap(line, context));
	const code = cleaned.map((entry) => entry.text).join("\n");
	const lines: Array<{ addresses: string[] }> = rawLines.map(() => ({ addresses: [] }));
	const lineStarts: number[] = [];
	let cursor = 0;
	for (const line of rawLines) {
		lineStarts.push(cursor);
		cursor += line.length + 1; // + le "\n" séparateur
	}
	const lineOf = (index: number): number => {
		let low = 0;
		let high = lineStarts.length - 1;
		while (low < high) {
			const middle = Math.ceil((low + high) / 2);
			if (lineStarts[middle]! <= index) low = middle;
			else high = middle - 1;
		}
		return low;
	};
	const seen = new Set<string>();
	const annotations = Array.isArray(raw.annotations) ? (raw.annotations as Array<Record<string, unknown>>) : [];
	const candidates: SpanCandidate[] = [];
	for (const annotation of annotations) {
		const type = typeof annotation.type === "string" ? annotation.type : "";
		const rawStart = typeof annotation.start === "number" ? annotation.start : null;
		const rawEnd = typeof annotation.end === "number" ? annotation.end : null;
		if (rawStart === null || rawEnd === null) continue;
		// Décalage dû aux avertissements retirés du haut du C.
		const start = rawStart - droppedChars;
		const end = rawEnd - droppedChars;
		if (start < 0 || end <= start) continue;
		const line = lineOf(start);
		// Position sur la ligne d'origine, puis projection sur la ligne nettoyée.
		const map = cleaned[line]?.map ?? [];
		const mappedStart = map[start - lineStarts[line]!] ?? start - lineStarts[line]!;
		const mappedEnd = map[end - lineStarts[line]!] ?? end - lineStarts[line]!;
		if (type === "offset") {
			const offset = typeof annotation.offset === "number" ? annotation.offset : null;
			if (offset === null) continue;
			const address = `0x${offset.toString(16)}`;
			const key = `${line}:${address}`;
			if (seen.has(key)) continue;
			seen.add(key);
			lines[line]!.addresses.push(address);
			continue;
		}
		const token =
			type === "syntax_highlight"
				? C_TOKENS[String(annotation.syntax_highlight ?? "")]
				: C_TOKENS[type];
		// Tout autre type est ignoré (avenant 1).
		if (!token) continue;
		const offset = typeof annotation.offset === "number" ? annotation.offset : null;
		let target = type === "function_name" && offset !== null ? context.functionAt(offset) : null;
		// Variable locale éditable : seulement si `afv` connaît ce nom côté Rizin.
		if (!target && token === "c.variable" && type === "local_variable" && context.varTarget) {
			const text = cleaned[line]?.text.slice(mappedStart, mappedEnd) ?? "";
			target = context.varTarget(text);
		}
		// Globale/donnée : cible dès que l'annotation porte une adresse exploitable.
		if (!target && type === "global_variable" && context.globalTarget) {
			const text = cleaned[line]?.text.slice(mappedStart, mappedEnd) ?? "";
			target = context.globalTarget(text, offset);
		}
		// Nom de type nommé : cible `/type/<nom>` (édition de la définition).
		if (!target && token === "c.type" && context.typeTarget) {
			const text = cleaned[line]?.text.slice(mappedStart, mappedEnd) ?? "";
			target = context.typeTarget(text);
		}
		candidates.push({
			line,
			start: mappedStart,
			end: mappedEnd,
			token,
			// Une annotation **typée** (elle porte `offset`, et donc souvent un
			// `target`) gagne sur le `syntax_highlight` de même plage.
			priority: type === "syntax_highlight" ? 2 : 3,
			...(target ? { target } : {}),
		});
	}
	// Littéraux de chaîne du C, hors commentaires : `c.string_literal`.
	const cleanStarts: number[] = [];
	let cleanCursor = 0;
	for (const entry of cleaned) {
		cleanStarts.push(cleanCursor);
		cleanCursor += entry.text.length + 1;
	}
	const lineOfClean = (index: number): number => {
		let low = 0;
		let high = cleanStarts.length - 1;
		while (low < high) {
			const middle = Math.ceil((low + high) / 2);
			if (cleanStarts[middle]! <= index) low = middle;
			else high = middle - 1;
		}
		return low;
	};
	const commentRanges: Array<[number, number]> = candidates
		.filter((candidate) => candidate.token === "c.comment")
		.map((span) => [cleanStarts[span.line]! + span.start, cleanStarts[span.line]! + span.end]);
	const literal = /"(?:[^"\\]|\\.)*"/g;
	for (const match of code.matchAll(literal)) {
		const start = match.index;
		const stop = start + match[0].length;
		if (commentRanges.some(([from, to]) => start >= from && start < to)) continue;
		const line = lineOfClean(start);
		candidates.push({
			line,
			start: start - cleanStarts[line]!,
			end: stop - cleanStarts[line]!,
			token: "c.string_literal",
			priority: 1,
		});
	}
	// Un seul span par plage, spans disjoints et triés sur chaque ligne.
	const spans = resolveSpans(candidates);
	for (const entry of lines) {
		entry.addresses.sort((left, right) => Number.parseInt(left, 16) - Number.parseInt(right, 16));
	}
	return {
		function: functionId,
		code,
		lines,
		...(spans.length > 0 ? { spans } : {}),
		...(warnings.length > 0 ? { warnings } : {}),
	};
}

/** `izj` de Rizin → `StringEntry[]` du contrat l'ancien moteur. */
export function formatStrings(
	entries: Array<Record<string, unknown>>,
	toCanonical: (address: number) => number,
	toFileOffset: (address: number) => number | null,
): Array<{ address: string; fileOffset: number; section?: string; encoding: "ascii" | "utf-16le"; value: string; length: number }> {
	const strings: Array<{
		address: string;
		fileOffset: number;
		section?: string;
		encoding: "ascii" | "utf-16le";
		value: string;
		length: number;
	}> = [];
	for (const entry of entries) {
		const vaddr = typeof entry.vaddr === "number" ? entry.vaddr : null;
		const value = typeof entry.string === "string" ? entry.string : null;
		if (vaddr === null || value === null) continue;
		const address = toCanonical(vaddr);
		const fileOffset = toFileOffset(address);
		if (fileOffset === null) continue;
		const encoding = entry.type === "utf16le" ? "utf-16le" : "ascii";
		strings.push({
			address: `0x${address.toString(16)}`,
			fileOffset,
			...(typeof entry.section === "string" ? { section: entry.section } : {}),
			encoding,
			value,
			length: typeof entry.size === "number" ? entry.size : value.length,
		});
	}
	return strings;
}

/** `axtj` de Rizin → appelants au format de `CONTRACT-read.md`. */
export function formatXrefs(
	entries: Array<Record<string, unknown>>,
	toCanonical: (address: number) => number,
	nameOf: (address: number) => string,
): Array<{ function: string; name: string; count: number; lines?: number[] }> {
	const byFunction = new Map<string, { function: string; name: string; count: number }>();
	for (const entry of entries) {
		const from = typeof entry.from === "number" ? entry.from : null;
		if (from === null) continue;
		const address = toCanonical(from);
		const functionAddress = typeof entry.fcn_addr === "number" ? toCanonical(entry.fcn_addr) : address;
		const key = `0x${functionAddress.toString(16)}`;
		const existing = byFunction.get(key);
		if (existing) {
			existing.count += 1;
			continue;
		}
		byFunction.set(key, { function: key, name: nameOf(functionAddress), count: 1 });
	}
	return [...byFunction.values()];
}
