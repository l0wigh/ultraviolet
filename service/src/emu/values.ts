/**
 * Valeurs des registres et des drapeaux (contrat `docs/CONTRACT-emu.md`).
 *
 * Un drapeau n'accepte que **0 ou 1**, sous toutes ses écritures ; un registre
 * accepte un entier, décimal ou hexadécimal. Toute autre valeur est une erreur
 * `emu_bad_value` : le service ne doit **jamais** laisser passer une valeur
 * qu'il n'a pas comprise (bug constaté : `"0x1"` sur `ZF` ne faisait rien).
 */

/** Drapeaux du contrat (mêmes noms que `EmuState.flags`). */
export const FLAGS = ["CF", "PF", "AF", "ZF", "SF", "TF", "IF", "DF", "OF"] as const;

const TRUE_WORDS = new Set(["true", "on", "yes"]);
const FALSE_WORDS = new Set(["false", "off", "no"]);

export type ValueResult = { ok: true; value: number } | { ok: false; message: string };

/** Vrai si `name` désigne un drapeau (casse indifférente). */
export function isFlag(name: string): boolean {
	return (FLAGS as readonly string[]).includes(name.toUpperCase());
}

/**
 * Convertit une valeur JSON en entier utilisable par le démon.
 * Accepte : nombre, `"1"`, `"0x1"`, `"true"`, `"false"` ; refuse le reste.
 */
export function parseValue(name: string, value: unknown): ValueResult {
	const flag = isFlag(name);
	let number: number;
	if (typeof value === "boolean") {
		number = value ? 1 : 0;
	} else if (typeof value === "number") {
		if (!Number.isFinite(value) || !Number.isInteger(value)) {
			return { ok: false, message: `"${String(value)}" is not a value for ${name}.` };
		}
		number = value;
	} else if (typeof value === "string") {
		const text = value.trim().toLowerCase();
		if (TRUE_WORDS.has(text)) number = 1;
		else if (FALSE_WORDS.has(text)) number = 0;
		else if (/^0x[0-9a-f]+$/.test(text)) number = Number.parseInt(text.slice(2), 16);
		else if (/^-?[0-9]+$/.test(text)) number = Number.parseInt(text, 10);
		else return { ok: false, message: `"${value}" is not a value for ${name}.` };
	} else {
		return { ok: false, message: `${JSON.stringify(value)} is not a value for ${name}.` };
	}
	if (flag && number !== 0 && number !== 1) {
		return { ok: false, message: `A flag takes 0 or 1, not "${String(value)}".` };
	}
	return { ok: true, value: number };
}
