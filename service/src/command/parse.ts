/**
 * Parseur de la barre de commandes (mode `uv`). Pur : aucune I/O, aucune
 * résolution de nom (le service s'en charge). Les adresses restent du texte.
 */
export type Command =
	| { kind: "help"; topic: string | null }
	| { kind: "goto"; target: string }
	| { kind: "create-function"; target: string; name: string }
	| { kind: "delete-function"; target: string }
	| { kind: "disassemble"; target: string }
	| { kind: "undefine"; target: string }
	| { kind: "define-data"; target: string; type: string }
	| { kind: "define-string"; target: string }
	| { kind: "rename"; target: string; value: string }
	| { kind: "comment"; target: string; value: string }
	| { kind: "signature"; target: string; value: string }
	| { kind: "xrefs"; target: string }
	| { kind: "hexdump"; target: string; length: number | null }
	| { kind: "reload" }
	| { kind: "undo" }
	| { kind: "redo" }
	| { kind: "native"; engine: "rizin"; line: string };

export type ParseResult = { ok: true; command: Command } | { ok: false; message: string };

export interface Spec {
	name: string;
	aliases: string[];
	usage: string;
	/** Nombre minimal d'arguments ; `rest` = le dernier argument prend toute la fin de ligne. */
	min: number;
	rest: boolean;
	build: (args: string[]) => Command;
}

export const SPECS: Spec[] = [
	{ name: "help", aliases: ["?"], usage: "help [command]", min: 0, rest: false, build: (a) => ({ kind: "help", topic: a[0] ?? null }) },
	{ name: "goto", aliases: ["g"], usage: "g <address|name>", min: 1, rest: false, build: (a) => ({ kind: "goto", target: a[0]! }) },
	{ name: "func", aliases: ["p"], usage: "p <address> [name]", min: 1, rest: false, build: (a) => ({ kind: "create-function", target: a[0]!, name: a[1] ?? "" }) },
	{ name: "delfunc", aliases: [], usage: "delfunc <address>", min: 1, rest: false, build: (a) => ({ kind: "delete-function", target: a[0]! }) },
	{ name: "code", aliases: ["c"], usage: "c <address>", min: 1, rest: false, build: (a) => ({ kind: "disassemble", target: a[0]! }) },
	{ name: "undef", aliases: ["u"], usage: "u <address>", min: 1, rest: false, build: (a) => ({ kind: "undefine", target: a[0]! }) },
	{ name: "data", aliases: ["d"], usage: "d <address> <type>", min: 2, rest: true, build: (a) => ({ kind: "define-data", target: a[0]!, type: a[1]! }) },
	{ name: "str", aliases: ["a"], usage: "a <address>", min: 1, rest: false, build: (a) => ({ kind: "define-string", target: a[0]! }) },
	{ name: "rename", aliases: ["n"], usage: "n <address|name> <new name>", min: 2, rest: false, build: (a) => ({ kind: "rename", target: a[0]!, value: a[1]! }) },
	{ name: "comment", aliases: [";"], usage: "; <address> <text>", min: 2, rest: true, build: (a) => ({ kind: "comment", target: a[0]!, value: a[1]! }) },
	{ name: "sig", aliases: [], usage: "sig <address|name> <C prototype>", min: 2, rest: true, build: (a) => ({ kind: "signature", target: a[0]!, value: a[1]! }) },
	{ name: "xrefs", aliases: [], usage: "xrefs <address|name>", min: 1, rest: false, build: (a) => ({ kind: "xrefs", target: a[0]! }) },
	// `x` est l'hexdump (`px`) : c'est le nom rizin, et c'est ce que Thomas tape.
	{ name: "x", aliases: [], usage: "x <address> [length]", min: 1, rest: false, build: (a) => ({ kind: "hexdump", target: a[0]!, length: a[1] ? Number.parseInt(a[1], 10) : null }) },
	{ name: "reload", aliases: [], usage: "reload", min: 0, rest: false, build: () => ({ kind: "reload" }) },
	{ name: "undo", aliases: [], usage: "undo", min: 0, rest: false, build: () => ({ kind: "undo" }) },
	{ name: "redo", aliases: [], usage: "redo", min: 0, rest: false, build: () => ({ kind: "redo" }) },
];

/** Normalise une adresse : `0x10017C0` / `10017c0` → `0x10017c0`. Un nom reste inchangé. */
export function normalizeTarget(token: string): string {
	if (/^0x[0-9a-f]+$/i.test(token)) return `0x${token.slice(2).toLowerCase()}`;
	if (/^[0-9a-f]+$/i.test(token) && /\d/.test(token)) return `0x${token.toLowerCase()}`;
	return token;
}

export function parseCommand(line: string, mode: "uv" | "rizin"): ParseResult {
	const trimmed = line.trim();
	if (trimmed === "") return { ok: false, message: "Empty command. Type `help`." };
	if (mode === "rizin") return { ok: true, command: { kind: "native", engine: "rizin", line: trimmed } };
	if (trimmed.startsWith("rz ")) return { ok: true, command: { kind: "native", engine: "rizin", line: trimmed.slice(3).trim() } };

	// `;` colle souvent au texte (`;0x10 hello`) : on l'isole.
	const head = trimmed.startsWith(";") ? ";" : trimmed.split(/\s+/, 1)[0]!;
	const tail = trimmed.slice(head.length).trim();
	const spec = SPECS.find((s) => s.name === head.toLowerCase() || s.aliases.includes(head.toLowerCase()));
	if (!spec) return { ok: false, message: `Unknown command "${head}". Type \`help\`.` };

	const args: string[] = [];
	let rest = tail;
	while (rest !== "") {
		const isLast = spec.rest && args.length === spec.min - 1;
		if (isLast) {
			args.push(rest);
			break;
		}
		const token = rest.split(/\s+/, 1)[0]!;
		args.push(token);
		rest = rest.slice(token.length).trim();
	}
	if (args.length < spec.min) return { ok: false, message: `Usage: ${spec.usage}` };
	if (args.length > 0 && spec.name !== "help") args[0] = normalizeTarget(args[0]!);
	return { ok: true, command: spec.build(args) };
}

/** Aide et autocomplétion : `GET /api/uv/command/help`. */
/** Description et exemple par commande (aide et autocomplétion). */
export const COMMAND_DOCS: Record<string, { description: string; example: string }> = {
	help: { description: "List commands, or show the usage of one", example: "help p" },
	goto: { description: "Go to an address or a function", example: "g 0x10017c0" },
	func: { description: "Create a function at an address", example: "p 0x10017c0 main" },
	delfunc: { description: "Delete the function at an address", example: "delfunc 0x10017c0" },
	code: { description: "Disassemble at an address", example: "c 0x10017c0" },
	undef: { description: "Undefine the unit at an address", example: "u 0x1000620" },
	data: { description: "Define data of a C type at an address", example: "d 0x1000620 uint32_t" },
	str: { description: "Define a string at an address", example: "a 0x1000620" },
	rename: { description: "Rename a function or a variable", example: "n main main_chk" },
	comment: { description: "Set a comment at an address", example: "; 0x10017c0 entry" },
	sig: { description: "Replace the full C signature (ghidra)", example: "sig main int main(int argc, char **argv)" },
	xrefs: { description: "List cross-references to an address or name", example: "xrefs main" },
	x: { description: "Hexdump at an address (default 64 bytes, max 4096)", example: "x 0x1000620 32" },
	undo: { description: "Undo the last edit", example: "undo" },
	redo: { description: "Redo the last undone edit", example: "redo" },
	reload: { description: "Refresh the views without changing anything", example: "reload" },
};

export function commandHelp(): Array<{ name: string; aliases: string[]; usage: string; engines: string[]; description: string; example: string }> {
	return [
		...SPECS.map((spec) => ({
			name: spec.name,
			aliases: spec.aliases,
			usage: spec.usage,
			engines: ["ghidra", "rizin", "revng"],
			description: COMMAND_DOCS[spec.name]?.description ?? "",
			example: COMMAND_DOCS[spec.name]?.example ?? "",
		})),
		{
			name: "rz",
			aliases: [],
			usage: "rz <rizin command>",
			engines: ["rizin"],
			description: "Run a raw rizin command (whitelist)",
			example: "rz af @ 0x10017c0",
		},
	];
}
