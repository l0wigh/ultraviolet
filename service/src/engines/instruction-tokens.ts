/**
 * Découpe d'une instruction en jetons colorables (`asm.*`), utilisée par le listing Ghidra.
 *
 * Déplacé de l'ancien module de mise en forme du moteur retiré (G15) : même comportement.
 */
import type { RefResolver } from "./inline-refs";

export interface AsmNameContext {
	/** Nom courant d'une adresse (renommage compris), ou `null`. */
	nameAt: (address: number) => string | null;
	/** Identifiant `/function/…` si l'adresse est le début d'une fonction connue. */
	functionAt: (address: number) => string | null;
	/** Registres de l'architecture, lus dans le modèle (jamais une liste écrite à la main). */
	registers?: ReadonlySet<string>;
	/** Cible d'édition d'une variable du C ; l'asm n'en pose aucune. */
	varTarget?: (text: string) => string | null;
	/** Résolveur des références en ligne. */
	refAt?: RefResolver;
	/** Noms de symboles → adresse, pour les opérandes symbolisés. */
	refNames?: ReadonlyMap<string, number>;
}

/** Jeton d'assemblage (`asm.*`). */
export interface AsmToken {
	text: string;
	token: string;
	/**
	 * Cible d'édition de **type** de l'opérande mémoire que le jeton compose : `/function/0x…/param/N`,
	 * `/function/0x…/local/<nom>` (variable de pile) ou `/global/0x…` (donnée). Absent pour tout le reste.
	 */
	target?: string;
}

/**
 * Index d'opérande des jetons d'un opérande **mémoire** (`[esp + 0x20]`), `null` ailleurs (mnémonique,
 * séparateurs, registres nus, immédiats). Un opérande est séparé des autres par une virgule hors crochets.
 */
export function memoryOperandIndexes(tokens: readonly AsmToken[]): (number | null)[] {
	const result: (number | null)[] = [];
	let operand = 0;
	let depth = 0;
	let started = false;
	for (const token of tokens) {
		if (token.token === "") {
			for (const character of token.text) {
				if (character === "[") depth += 1;
				else if (character === "]") depth = Math.max(0, depth - 1);
				else if (character === "," && depth === 0 && started) operand += 1;
			}
			result.push(null); // séparateur : il ne porte jamais de cible
			continue;
		}
		if (token.token.startsWith("asm.mnemonic")) {
			result.push(null);
			continue;
		}
		started = true;
		result.push(token.token === "asm.memory-operand" || depth > 0 ? operand : null);
	}
	return result;
}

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
 * Les registres viennent du **profil du moteur**, passé dans le contexte :
 * une architecture sans `rax` n'aura pas `rax` reconnu, et inversement.
 */
export function tokenizeInstruction(mnemonic: string, operands: string, context: AsmNameContext): AsmToken[] {
	const text = operands.length > 0 ? `${mnemonic} ${operands}` : mnemonic;
	const registers = context.registers ?? new Set<string>();
	const tokens: AsmToken[] = [];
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
