/**
 * Options du décompilateur rz-ghidra : allowlist stricte côté service.
 * Aucune clé ni valeur libre du client ; booléens et entiers bornés seulement.
 */
export interface RzOptionSpec {
	key: string;
	type: "boolean" | "integer";
	min?: number;
	max?: number;
	default: boolean | number;
	label: string;
}

export const RZ_OPTION_SPECS: RzOptionSpec[] = [
	{ key: "ghidra.cmt.cpp", type: "boolean", default: true, label: "C++ comments" },
	{ key: "ghidra.rawptr", type: "boolean", default: true, label: "Raw pointers" },
	{ key: "ghidra.verbose", type: "boolean", default: true, label: "rz-ghidra warnings" },
	{ key: "ghidra.ropropagate", type: "boolean", default: true, label: "Read-only propagation" },
	{ key: "ghidra.indent", type: "integer", min: 1, max: 16, default: 4, label: "Indentation" },
	{ key: "ghidra.linelen", type: "integer", min: 20, max: 400, default: 100, label: "Line length" },
	{ key: "ghidra.cmt.indent", type: "integer", min: 0, max: 16, default: 0, label: "Comment indentation" },
	{ key: "ghidra.maximplref", type: "integer", min: 0, max: 1000, default: 10, label: "Max implicit refs" },
	{ key: "ghidra.nl.brace.fcn", type: "boolean", default: false, label: "Newline before function brace" },
	{ key: "ghidra.nl.brace.ifelse", type: "boolean", default: false, label: "Newline before if/else brace" },
	{ key: "ghidra.nl.brace.loop", type: "boolean", default: false, label: "Newline before loop brace" },
	{ key: "ghidra.nl.brace.switch", type: "boolean", default: false, label: "Newline before switch brace" },
	{ key: "ghidra.nl.else", type: "boolean", default: false, label: "Newline before else" },
];

export type RzOptionValidation =
	| { ok: true; key: string; value: boolean | number; command: string }
	| { ok: false; code: string; message: string; status: number };

export function validateRzOption(key: unknown, value: unknown): RzOptionValidation {
	const spec = RZ_OPTION_SPECS.find((entry) => entry.key === key);
	if (!spec) {
		return { ok: false, code: "invalid-option", message: `Unknown decompiler option "${String(key)}".`, status: 400 };
	}
	if (spec.type === "boolean") {
		if (typeof value !== "boolean") {
			return { ok: false, code: "invalid-value", message: `${spec.key} expects a boolean.`, status: 400 };
		}
		return { ok: true, key: spec.key, value, command: `e ${spec.key}=${String(value)}` };
	}
	if (typeof value !== "number" || !Number.isInteger(value) || value < spec.min! || value > spec.max!) {
		return {
			ok: false,
			code: "invalid-value",
			message: `${spec.key} expects an integer in [${spec.min}, ${spec.max}].`,
			status: 400,
		};
	}
	return { ok: true, key: spec.key, value, command: `e ${spec.key}=${value}` };
}

/** Commandes à réappliquer au (re)démarrage du moteur, depuis le fichier du projet. */
export function optionCommands(stored: Record<string, unknown>): string[] {
	const commands: string[] = [];
	for (const spec of RZ_OPTION_SPECS) {
		const value = stored[spec.key];
		const validated = validateRzOption(spec.key, value);
		if (validated.ok) commands.push(validated.command);
	}
	return commands;
}
