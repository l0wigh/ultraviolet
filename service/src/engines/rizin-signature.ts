/**
 * Edition de signature rizin (T7) : parsing/validation du prototype C.
 * rz-ghidra reconstruit le prototype depuis `fcn->cc` + `fcn->vars` ; seul
 * `afs` est applique (nom + arguments). Le type de retour est stocké dans
 * `afij` mais ignoré dans le C (voir l'étude T7) : l'UI le désactive.
 */
import { canonicalRzType } from "./rizin-journal";

export interface RzSignatureParam {
	name: string;
	type: string;
}

export interface RzSignature {
	returnType: string;
	name: string;
	params: RzSignatureParam[];
	prototype: string;
}

export type RzSignatureParse = { ok: true; signature: RzSignature } | { ok: false; code: string; message: string; status: number };

const C_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/;
const UNSAFE = /["\\`]|\$\(/;

export function parseRzSignature(input: string, typeIndex: ReadonlyMap<string, string>): RzSignatureParse {
	let text = input.replace(/\r?\n/g, " ").replace(/\s+/g, " ").trim();
	if (text.endsWith(";")) text = text.slice(0, -1).trim();
	if (text.length === 0) return { ok: false, code: "invalid-signature", message: "A signature is required.", status: 400 };
	if (text.length > 500) return { ok: false, code: "invalid-signature", message: "Signature is too long.", status: 400 };
	if (UNSAFE.test(text)) {
		return { ok: false, code: "invalid-signature", message: 'Signature cannot contain `"`, `\\`, backtick or `$(`.', status: 400 };
	}
	const match = /^(?:(.+?)\s+)?([A-Za-z0-9_]+)\s*\((.*)\)$/.exec(text);
	if (!match) {
		return {
			ok: false,
			code: "invalid-signature",
			message: "Expected a C prototype like `int name(char *arg, int n)`.",
			status: 400,
		};
	}
	// retour absent : rz-ghidra l'ignore de toute façon (étude T7), `int` n'est qu'un remplissage pour `afs`
	const returnType = match[1] === undefined ? "int" : canonicalRzType(match[1], typeIndex);
	if (returnType === null) {
		return { ok: false, code: "invalid-return", message: `Unknown return type "${match[1]}".`, status: 400 };
	}
	const name = match[2]!;
	if (!C_IDENTIFIER.test(name)) return { ok: false, code: "invalid-name", message: `"${name}" is not a C identifier.`, status: 400 };
	const rawParams = match[3]!.trim();
	const params: RzSignatureParam[] = [];
	if (rawParams.length > 0 && rawParams !== "void") {
		for (const part of rawParams.split(",")) {
			const param = /^(.+?)\s*([A-Za-z_][A-Za-z0-9_]*)$/.exec(part.trim());
			if (!param) {
				return {
					ok: false,
					code: "invalid-parameter",
					message: `Invalid parameter "${part.trim()}": expected a type and a C identifier.`,
					status: 400,
				};
			}
			const type = canonicalRzType(param[1]!, typeIndex);
			if (type === null) {
				return { ok: false, code: "invalid-type", message: `Unknown parameter type "${param[1]}".`, status: 400 };
			}
			const paramName = param[2]!;
			if (!C_IDENTIFIER.test(paramName)) {
				return { ok: false, code: "invalid-name", message: `"${paramName}" is not a C identifier.`, status: 400 };
			}
			params.push({ name: paramName, type });
		}
	}
	const paramsText = params.length === 0 ? "void" : params.map((param) => `${param.type} ${param.name}`).join(", ");
	return {
		ok: true,
		signature: {
			returnType,
			name,
			params,
			prototype: `${returnType} ${name}(${paramsText})`,
		},
	};
}

export interface RzSignatureState {
	name: string;
	cc: string | null;
	noreturn: boolean;
	params: string[];
}

/** Vérifie nom, arguments, convention et noreturn après `afs`. */
export function signatureMatches(before: RzSignatureState, after: RzSignatureState, wanted: RzSignature): boolean {
	if (after.name !== wanted.name) return false;
	if (after.cc !== before.cc) return false;
	if (after.noreturn !== before.noreturn) return false;
	if (after.params.length !== wanted.params.length) return false;
	return wanted.params.every((param, index) => after.params[index] === param.name);
}
