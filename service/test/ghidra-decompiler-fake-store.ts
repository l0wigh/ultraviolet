/**
 * Magasin du décompilateur avancé simulé pour `fake-ghidra-session.ts` (opérations `decompiler.*`, bloc G8).
 * Il rend ce que dit `docs/CONTRACT-decompiler-advanced.md`, section 1, sans Ghidra. Règles simulées :
 * - une seule fonction connue (adresse Ghidra) : `0x106e80` (`FUN_00106e80`, taille 0x40) ; toute autre → `function-not-found` ;
 * - instructions de `0x106e80` : `0x106e84` opérande 1 = `16`, `0x106e88` opérande 0 = `1`, `0x106e8c` sans scalaire,
 *   `0x106e90` un appel ; toute autre adresse → `operand-not-found` (convert / equate) ou `not-a-call` (override) ;
 * - énumération `Color` : `{ GREEN = 1 }` (pas de 16) ; autre énumération → `enum-not-found` ;
 * - équate nommé `TAKEN` → `name-conflict` ;
 * - jetons du C : 2 et 5 = `local_10`, 8 = `iVar1`, 11 = `param_1`, 0, 1, 3, 4, 6, 7, 9, 10 = pas une variable, > 11 → `token-not-found` ;
 * - `before` / `after` : **textes opaques** (JSON propre au fake) ; `""` = rien ; `restore` rétablit `state` tel quel ;
 * - l'état (equates, overrides, variables) est persisté dans `<état>/decompiler.json` (la session est rouverte par chaque ré-export,
 *   comme le programme Ghidra) ; les **options** ne le sont pas : une session neuve repart des défauts.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export class DecompilerError extends Error {
	constructor(readonly code: string, message: string) {
		super(message);
	}
}

export const DEFAULT_OPTIONS = {
	simplification: "decompile",
	showCasts: true,
	eliminateUnreachable: true,
	respectReadonly: false,
	maxInstructions: 100000,
	commentStyle: "cpp",
};

interface State {
	options: Record<string, unknown>;
	/** `<adresse>/<opérande>` → état d'equate (texte opaque, `""` = rien). */
	equates: Record<string, string>;
	/** `<adresse d'appel>` → signature. */
	overrides: Record<string, string>;
	/** Variables obtenues par `splitVar`. */
	extraVariables: string[];
	/** Variables absorbées par `mergeVars`. */
	merged: string[];
}

const FUNCTION = "0x106e80";
const SCALARS: Record<string, { operandIndex: number; value: number }> = {
	"0x106e84": { operandIndex: 1, value: 16 },
	"0x106e88": { operandIndex: 0, value: 1 },
};
const CALL = "0x106e90";
const VARIABLE_TOKENS: Record<number, string> = { 2: "local_10", 5: "local_10", 8: "iVar1", 11: "param_1" };
const SLICES: Record<string, number[]> = { "forward:2": [8, 2, 5, 5], "forward:5": [5, 8], "backward:8": [8, 5, 2], "backward:2": [2] };
const TOKEN_COUNT = 12;
const ENUMS: Record<string, number[]> = { Color: [1] };
const FORMATS = /^(hex|dec|oct|bin|char|default|enum:\S+)$/;

const fresh = (): State => ({ options: { ...DEFAULT_OPTIONS }, equates: {}, overrides: {}, extraVariables: [], merged: [] });
export const decompilerFile = (stateDir: string): string => join(stateDir, "decompiler.json");

const norm = (address: unknown): string => `0x${Number.parseInt(String(address).replace(/^0x/, ""), 16).toString(16)}`;

export class FakeDecompilerStore {
	#state: State;
	constructor(private readonly file: string) {
		this.#state = existsSync(file) ? { ...fresh(), ...(JSON.parse(readFileSync(file, "utf8")) as State) } : fresh();
		// Les options vivent dans la **session** (en mémoire) : une session neuve repart des défauts, c'est au service de les rejouer.
		this.#state.options = { ...DEFAULT_OPTIONS };
	}

	#save(): void {
		writeFileSync(this.file, JSON.stringify(this.#state));
	}

	#function(request: Record<string, unknown>): void {
		if (norm(request.function) !== FUNCTION) throw new DecompilerError("function-not-found", `No function at ${String(request.function)}`);
	}

	#operand(request: Record<string, unknown>): { key: string; operandIndex: number; value: number } {
		this.#function(request);
		const address = norm(request.address);
		const scalar = SCALARS[address];
		const wanted = Number(request.operandIndex);
		if (!scalar) throw new DecompilerError("operand-not-found", `No scalar operand at ${address}`);
		if (wanted === -1) {
			const literal = request.constant === undefined ? null : String(request.constant);
			if (literal !== null && Number(literal) !== scalar.value) throw new DecompilerError("operand-not-found", `No operand ${literal} at ${address}`);
		} else if (wanted !== scalar.operandIndex) {
			throw new DecompilerError("operand-not-found", `No scalar operand ${wanted} at ${address}`);
		}
		return { key: `${address}/${scalar.operandIndex}`, operandIndex: scalar.operandIndex, value: scalar.value };
	}

	#variables(): string[] {
		return ["local_10", "iVar1", "param_1", ...this.#state.extraVariables].filter((name) => !this.#state.merged.includes(name));
	}

	handle(op: string, request: Record<string, unknown>): Record<string, unknown> {
		switch (op) {
			case "decompiler.options": {
				if (request.reset === true) this.#state.options = { ...DEFAULT_OPTIONS };
				const wanted = (request.options ?? {}) as Record<string, unknown>;
				for (const [key, value] of Object.entries(wanted)) {
					if (!(key in DEFAULT_OPTIONS)) throw new DecompilerError("invalid-option", `Unknown option ${key}`);
					if (key === "maxInstructions" && (typeof value !== "number" || value < 1 || value > 10_000_000)) {
						throw new DecompilerError("invalid-option", "maxInstructions out of range");
					}
					this.#state.options[key] = value;
				}
				this.#save();
				return { options: this.#state.options, defaults: DEFAULT_OPTIONS };
			}
			case "decompiler.convert":
			case "decompiler.equate": {
				const convert = op === "decompiler.convert";
				const target = this.#operand(request);
				let next: string;
				let name: string;
				if (convert) {
					const format = String(request.format);
					if (!FORMATS.test(format)) throw new DecompilerError("invalid-format", `Unknown format ${format}`);
					if (format.startsWith("enum:")) {
						const values = ENUMS[format.slice(5)];
						if (!values) throw new DecompilerError("enum-not-found", `No enum ${format.slice(5)}`);
						if (!values.includes(target.value)) throw new DecompilerError("enum-value-not-found", `${target.value} is not in ${format.slice(5)}`);
					}
					name = format === "default" ? "" : format;
					next = format === "default" ? "" : JSON.stringify({ kind: "convert", format });
				} else {
					name = String(request.name);
					if (name !== "" && !/^[A-Za-z_]\w*$/.test(name)) throw new DecompilerError("invalid-name", `"${name}" is not a valid equate name`);
					// Un nom déjà pris par une autre valeur (autre constante que celle de l'opérande) : `name-conflict`.
					if (name === "TAKEN") throw new DecompilerError("name-conflict", `The equate "TAKEN" already names another value`);
					next = name === "" ? "" : JSON.stringify({ kind: "equate", name });
				}
				const before = this.#state.equates[target.key] ?? "";
				if (next === "") delete this.#state.equates[target.key];
				else this.#state.equates[target.key] = next;
				this.#save();
				return { before, after: next, name, value: target.value, operandIndex: target.operandIndex };
			}
			case "decompiler.splitVar":
			case "decompiler.mergeVars": {
				this.#function(request);
				const token = Number(request.token);
				if (!Number.isInteger(token) || token < 0 || token >= TOKEN_COUNT) throw new DecompilerError("token-not-found", `No token ${String(request.token)}`);
				const variable = VARIABLE_TOKENS[token];
				if (!variable) throw new DecompilerError("not-a-variable", `Token ${token} is not a variable`);
				if (op === "decompiler.splitVar") {
					if (variable === "param_1") throw new DecompilerError("cannot-split", "A parameter cannot be split out");
					const created = `${variable}_${this.#state.extraVariables.length + 1}`;
					this.#state.extraVariables.push(created);
					this.#save();
					return { before: "", after: JSON.stringify({ split: variable, created }), variable: created };
				}
				const other = String(request.other);
				if (!this.#variables().includes(other)) throw new DecompilerError("variable-not-found", `No variable ${other}`);
				if (other === variable || other === "param_1") throw new DecompilerError("cannot-merge", `Cannot merge ${other} into ${variable}`);
				this.#state.merged.push(other);
				this.#save();
				return { before: JSON.stringify({ variables: this.#variables().length + 1 }), after: JSON.stringify({ merged: other, into: variable }), variable };
			}
			case "decompiler.callOverride": {
				this.#function(request);
				const address = norm(request.callAddress);
				if (address !== CALL) throw new DecompilerError("not-a-call", `${address} is not a call instruction`);
				const signature = String(request.signature);
				const bad = signature.indexOf(";");
				if (bad >= 0) throw new DecompilerError("invalid-signature", `unexpected token ';' at column ${bad + 1}`);
				const before = this.#state.overrides[address] ?? "";
				if (signature === "") delete this.#state.overrides[address];
				else this.#state.overrides[address] = signature;
				this.#save();
				return { before, after: signature, signature };
			}
			case "decompiler.restore": {
				this.#function(request);
				const state = String(request.state);
				const action = String(request.action);
				if (action === "convert" || action === "equate") {
					const key = `${norm(request.address)}/${Number(request.operandIndex)}`;
					const before = this.#state.equates[key] ?? "";
					if (state === "") delete this.#state.equates[key];
					else this.#state.equates[key] = state;
					this.#save();
					return { before, after: state };
				}
				if (action === "call-override") {
					const address = norm(request.callAddress);
					const before = this.#state.overrides[address] ?? "";
					if (state === "") delete this.#state.overrides[address];
					else this.#state.overrides[address] = state;
					this.#save();
					return { before, after: state };
				}
				if (action === "split-var" || action === "merge-vars") {
					this.#save();
					return { before: "", after: state };
				}
				throw new DecompilerError("invalid-request", `Unknown action ${action}`);
			}
			case "decompiler.slice": {
				this.#function(request);
				const token = Number(request.token);
				if (!Number.isInteger(token) || token < 0 || token >= TOKEN_COUNT) throw new DecompilerError("token-not-found", `No token ${String(request.token)}`);
				if (!VARIABLE_TOKENS[token]) throw new DecompilerError("not-a-variable", `Token ${token} is not a variable`);
				const direction = String(request.direction);
				return { tokens: SLICES[`${direction}:${token}`] ?? [token] };
			}
			default:
				throw new DecompilerError("invalid-request", `Unknown op ${op}`);
		}
	}
}
