/**
 * Magasin de fonctions simulé pour `fake-ghidra-session.ts` (opérations `function.*` et `types.targetType`, bloc G7).
 * Il rend ce que dit `docs/CONTRACT-function-attrs.md`, section 1, sans Ghidra. Règles simulées :
 * - deux fonctions connues (adresses Ghidra) : `0x106e80` (`FUN_00106e80`, `__cdecl`) et `0x106f00` (`helper`,
 *   convention `unknown`) ; toute autre → `function-not-found` ;
 * - conventions : `unknown`, `default`, `__cdecl`, `__stdcall`, `__fastcall` ; `function.set` d'une autre → `invalid-value`,
 *   d'un attribut inconnu → `unsupported-attribute`, d'un booléen mal formé → `invalid-value` ;
 * - frame de `0x106e80` : locales `-16 local_10 int`, `-8 local_8 long`, paramètre `8 param_1 char *` ; `parameterOffset` 8 ;
 * - `frameEdit` : `rename` (`invalid-name` hors `[A-Za-z_]\w*`, `name-conflict` si un autre porte le nom), `retype`
 *   (`invalid-type` si le type n'est pas `<base connue> *…`), `create` (`variable-exists` si l'intervalle chevauche),
 *   `delete`, `restore` (variable `null` = supprimer) ; `variable-not-found` si rien à l'offset ;
 * - `types.targetType` : `/local/ctx` → struct `/auto/astruct` (`Circle`-like, éditable), `/param/0` → `char` (non éditable),
 *   `/return` → `int` (non éditable), `/global/0x…` et `/address/0x…` → typedef `/dword_t` éditable,
 *   `/type/<nom>/field/N` → `/ctx_t` ; une cible `/local/<autre>` → `type-not-found`, toute autre forme → `unsupported-target`.
 * L'état est persisté dans `<état>/function.json` (la session est rouverte par chaque ré-export).
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface FakeVariable {
	offset: number;
	name: string;
	type: string;
	size: number;
	kind: "param" | "local";
	comment?: string;
}
interface FakeFunction {
	name: string;
	callingConvention: string;
	noReturn: boolean;
	inline: boolean;
	varArgs: boolean;
	variables: FakeVariable[];
}
interface State {
	functions: Record<string, FakeFunction>;
}

export class FunctionError extends Error {
	constructor(readonly code: string, message: string) {
		super(message);
	}
}

const CONVENTIONS = ["unknown", "default", "__cdecl", "__stdcall", "__fastcall"];
const SIZES: Record<string, number> = { int: 4, char: 1, long: 8, short: 2, uint8_t: 1, uint32_t: 4, undefined4: 4, Circle: 16, void: 1 };
const PARAMETER_OFFSET = 8;

function fresh(): State {
	return {
		functions: {
			"0x106e80": {
				name: "FUN_00106e80",
				callingConvention: "__cdecl",
				noReturn: false,
				inline: false,
				varArgs: false,
				variables: [
					{ offset: -16, name: "local_10", type: "int", size: 4, kind: "local" },
					{ offset: -8, name: "local_8", type: "long", size: 8, kind: "local" },
					{ offset: 8, name: "param_1", type: "char *", size: 8, kind: "param" },
				],
			},
			"0x106f00": { name: "helper", callingConvention: "unknown", noReturn: false, inline: false, varArgs: false, variables: [] },
		},
	};
}

/** Taille d'un type simulé : pointeur 8, base connue, sinon `null` (type inconnu). */
export function sizeOfType(text: string): number | null {
	const match = /^\s*([A-Za-z_]\w*)((?:\s*\*)*)\s*$/.exec(text);
	if (!match) return null;
	if (match[2]!.trim().length > 0) return SIZES[match[1]!] === undefined ? null : 8;
	return SIZES[match[1]!] ?? null;
}

const normalise = (text: string) => text.replace(/\s*\*/g, " *").replace(/\s+/g, " ").trim();
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

export class FakeFunctionStore {
	#state: State;
	constructor(private readonly file: string) {
		this.#state = existsSync(file) ? (JSON.parse(readFileSync(file, "utf8")) as State) : fresh();
	}

	#save() {
		writeFileSync(this.file, JSON.stringify(this.#state));
	}

	#function(address: unknown): FakeFunction {
		const found = this.#state.functions[String(address).toLowerCase()];
		if (!found) throw new FunctionError("function-not-found", `No function at ${String(address)}.`);
		return found;
	}

	#info(address: string, fn: FakeFunction) {
		return {
			address,
			name: fn.name,
			callingConvention: fn.callingConvention,
			callingConventions: CONVENTIONS,
			noReturn: fn.noReturn,
			inline: fn.inline,
			varArgs: fn.varArgs,
			isThunk: false,
			signature: `void ${fn.name}(void)`,
		};
	}

	#sorted(fn: FakeFunction): FakeVariable[] {
		return [...fn.variables].sort((a, b) => a.offset - b.offset);
	}

	info(request: { function: string }) {
		return this.#info(request.function, this.#function(request.function));
	}

	set(request: { function: string; attribute: string; value: unknown }) {
		const fn = this.#function(request.function);
		const { attribute, value } = request;
		let before: string | boolean;
		let after: string | boolean;
		if (attribute === "callingConvention") {
			if (typeof value !== "string" || !CONVENTIONS.includes(value)) {
				throw new FunctionError("invalid-value", `Unknown calling convention ${String(value)}.`);
			}
			before = fn.callingConvention;
			after = value;
			fn.callingConvention = value;
		} else if (attribute === "noReturn" || attribute === "inline" || attribute === "varArgs") {
			if (typeof value !== "boolean") throw new FunctionError("invalid-value", `${attribute} must be a boolean.`);
			before = fn[attribute];
			after = value;
			fn[attribute] = value;
		} else throw new FunctionError("unsupported-attribute", `Unsupported attribute ${String(attribute)}.`);
		if (before !== after) this.#save();
		return { attribute, before, after, info: this.#info(request.function, fn) };
	}

	frame(request: { function: string }) {
		const fn = this.#function(request.function);
		return {
			address: request.function,
			name: fn.name,
			frame: { localSize: 16, parameterSize: 8, parameterOffset: PARAMETER_OFFSET, returnAddressOffset: 0, growsNegative: true },
			variables: this.#sorted(fn),
		};
	}

	#at(fn: FakeFunction, offset: number): FakeVariable | null {
		return fn.variables.find((variable) => variable.offset === offset) ?? null;
	}

	#overlaps(fn: FakeFunction, offset: number, size: number, except?: number): boolean {
		return fn.variables.some((variable) => variable.offset !== except && variable.offset < offset + size && offset < variable.offset + variable.size);
	}

	frameEdit(request: { function: string; action: string; offset: number; name?: string; type?: string; variable?: FakeVariable | null }) {
		const fn = this.#function(request.function);
		const { action, offset } = request;
		if (!Number.isInteger(offset)) throw new FunctionError("invalid-offset", "The offset must be an integer.");
		const before = clone(this.#at(fn, offset));
		const checkName = (name: string | undefined) => {
			if (typeof name !== "string" || !/^[A-Za-z_]\w*$/.test(name)) throw new FunctionError("invalid-name", `Invalid name ${String(name)}.`);
			if (fn.variables.some((variable) => variable.offset !== offset && variable.name === name)) {
				throw new FunctionError("name-conflict", `A variable is already named ${name}.`);
			}
		};
		const checkType = (type: string | undefined): number => {
			const size = typeof type === "string" ? sizeOfType(type) : null;
			if (size === null) throw new FunctionError("invalid-type", `Unknown type ${String(type)}.`);
			return size;
		};
		const kindAt = (at: number): "param" | "local" => (at >= PARAMETER_OFFSET ? "param" : "local");
		if (action === "rename") {
			const variable = this.#at(fn, offset);
			if (!variable) throw new FunctionError("variable-not-found", `No variable at offset ${offset}.`);
			checkName(request.name);
			variable.name = request.name!;
		} else if (action === "retype") {
			const variable = this.#at(fn, offset);
			if (!variable) throw new FunctionError("variable-not-found", `No variable at offset ${offset}.`);
			const size = checkType(request.type);
			if (this.#overlaps(fn, offset, size, offset)) throw new FunctionError("variable-exists", "The new size overlaps another variable.");
			variable.type = normalise(request.type!);
			variable.size = size;
		} else if (action === "create") {
			checkName(request.name);
			const size = checkType(request.type);
			if (this.#overlaps(fn, offset, size)) throw new FunctionError("variable-exists", `A variable already occupies offset ${offset}.`);
			fn.variables.push({ offset, name: request.name!, type: normalise(request.type!), size, kind: kindAt(offset) });
		} else if (action === "delete") {
			if (!this.#at(fn, offset)) throw new FunctionError("variable-not-found", `No variable at offset ${offset}.`);
			fn.variables = fn.variables.filter((variable) => variable.offset !== offset);
		} else if (action === "restore") {
			const wanted = request.variable ?? null;
			fn.variables = fn.variables.filter((variable) => variable.offset !== offset);
			if (wanted) {
				if (this.#overlaps(fn, offset, wanted.size)) throw new FunctionError("variable-exists", `A variable already occupies offset ${offset}.`);
				fn.variables.push(clone({ ...wanted, offset }));
			}
		} else throw new FunctionError("invalid-request", `Unknown frame action ${String(action)}.`);
		const after = clone(this.#at(fn, offset));
		if (JSON.stringify(before) !== JSON.stringify(after)) this.#save();
		return { action, offset, before, after };
	}

	targetType(request: { target: string }) {
		const target = String(request.target);
		const type = (path: string, kind: string, text: string, editable: boolean) => ({ path, name: path.slice(path.lastIndexOf("/") + 1), kind, text, editable });
		const local = /^\/function\/0x[0-9a-f]+\/local\/(.+)$/i.exec(target);
		if (local) {
			if (local[1] === "ctx") return type("/auto/astruct", "struct", "astruct *", true);
			throw new FunctionError("type-not-found", `The variable ${local[1]} has no usable type.`);
		}
		if (/^\/function\/0x[0-9a-f]+\/param\/\d+$/i.test(target)) return type("/char", "primitive", "char *", false);
		if (/^\/function\/0x[0-9a-f]+\/return$/i.test(target)) return type("/int", "primitive", "int", false);
		if (/^\/(?:global|address)\/0x[0-9a-f]+$/i.test(target)) return type("/dword_t", "typedef", "dword_t", true);
		if (/^\/type\/.+\/field\/\d+$/.test(target)) return type("/ctx_t", "struct", "ctx_t", true);
		throw new FunctionError("unsupported-target", `The target ${target} is not supported.`);
	}

	handle(op: string, request: Record<string, unknown>): unknown {
		switch (op) {
			case "function.info": return this.info(request as { function: string });
			case "function.set": return this.set(request as { function: string; attribute: string; value: unknown });
			case "function.frame": return this.frame(request as { function: string });
			case "function.frameEdit": return this.frameEdit(request as Parameters<FakeFunctionStore["frameEdit"]>[0]);
			case "types.targetType": return this.targetType(request as { target: string });
			default: throw new FunctionError("unknown-op", op);
		}
	}
}

export const functionFile = (stateDir: string) => join(stateDir, "function.json");
