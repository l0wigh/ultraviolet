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
	| { kind: "patch"; target: string; bytes: string }
	| { kind: "asm"; target: string; asm: string }
	| { kind: "nop"; target: string; count: number }
	| { kind: "invert"; target: string }
	| { kind: "unpatch"; target: string }
	| { kind: "patches" }
	| { kind: "export"; format: "bin" | "dif" }
	| { kind: "reload" }
	| { kind: "undo" }
	| { kind: "redo" }
	| {
			kind: "emu";
			action: "start" | "step" | "cont" | "stop" | "regs" | "bp" | "bc" | "set" | "x";
			stdin?: string;
			count?: number;
			target?: string;
			condition?: string;
			register?: string;
			value?: string;
	  }
	// Scripts Ghidra (G12) : `args` reste le texte brut, découpé par le service.
	| { kind: "script"; name: string; args: string }
	| { kind: "native"; engine: "rizin"; line: string };

export type ParseResult = { ok: true; command: Command } | { ok: false; message: string };

export interface Spec {
	name: string;
	aliases: string[];
	usage: string;
	/** Nombre minimal d'arguments ; `rest` = le dernier argument prend toute la fin de ligne. */
	min: number;
	rest: boolean;
	/** Validation supplémentaire : message d'erreur, ou `null` si la forme est bonne. */
	validate?: (args: string[]) => string | null;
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
	{ name: "patch", aliases: [], usage: "patch <address|name> <hex bytes>", min: 2, rest: true, build: (a) => ({ kind: "patch", target: a[0]!, bytes: a[1]!.replace(/\s+/g, "") }) },
	{ name: "asm", aliases: [], usage: "asm <address|name> <instruction>", min: 2, rest: true, build: (a) => ({ kind: "asm", target: a[0]!, asm: a[1]! }) },
	{ name: "nop", aliases: [], usage: "nop <address|name> [count]", min: 1, rest: false, build: (a) => ({ kind: "nop", target: a[0]!, count: a[1] === undefined ? 1 : Number.parseInt(a[1], 10) }) },
	{ name: "invert", aliases: [], usage: "invert <address|name>", min: 1, rest: false, build: (a) => ({ kind: "invert", target: a[0]! }) },
	{ name: "unpatch", aliases: [], usage: "unpatch <address|name|all>", min: 1, rest: false, build: (a) => ({ kind: "unpatch", target: a[0]! }) },
	{ name: "patches", aliases: [], usage: "patches", min: 0, rest: false, build: () => ({ kind: "patches" }) },
	{
		name: "export",
		aliases: [],
		usage: "export [dif]",
		min: 0,
		rest: false,
		validate: (a) => (a[0] === undefined || a[0] === "dif" ? null : "Usage: export [dif]"),
		build: (a) => ({ kind: "export", format: a[0] === "dif" ? "dif" : "bin" }),
	},
	// Émulation : `emu <verbe> …`. Le verbe et ses arguments sont analysés par
	// `parseEmu` (une seule entrée dans l'aide, une ligne par verbe dedans).
	{
		name: "emu",
		aliases: [],
		usage: "emu start [stdin] | step [n] | cont | bp <addr> [condition] | bc <addr> | regs | set <reg> <value> | x <addr> [count] | stop",
		min: 1,
		rest: true,
		validate: (a) => (parseEmu(a[0] ?? "") === null ? "Usage: emu start|step|cont|bp|bc|regs|set|x|stop" : null),
		build: (a) => parseEmu(a[0] ?? "")!,
	},
	{ name: "script", aliases: [], usage: "script <name> [args]", min: 1, rest: false, build: (a) => ({ kind: "script", name: a[0]!, args: "" }) },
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

/**
 * `emu <verbe> [args]` → commande typée. `null` si le verbe est inconnu ou les
 * arguments manquants : le parseur rend alors un message d'usage.
 */
export function parseEmu(text: string): Extract<Command, { kind: "emu" }> | null {
	const parts = text.trim().split(/\s+/).filter((part) => part !== "");
	const verb = (parts.shift() ?? "").toLowerCase();
	const fail = (): null => null;
	const number = (token: string | undefined, fallback: number): number => {
		if (token === undefined) return fallback;
		const parsed = Number.parseInt(token, 10);
		return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
	};
	switch (verb) {
		case "start":
			return { kind: "emu", action: "start", ...(parts.length > 0 ? { stdin: parts.join(" ") } : {}) };
		case "step":
			return { kind: "emu", action: "step", count: number(parts[0], 1) };
		case "cont":
			return parts.length === 0 ? { kind: "emu", action: "cont" } : fail();
		case "stop":
			return parts.length === 0 ? { kind: "emu", action: "stop" } : fail();
		case "regs":
			return parts.length === 0 ? { kind: "emu", action: "regs" } : fail();
		case "bp":
			if (parts.length === 0) return fail();
			return {
				kind: "emu",
				action: "bp",
				target: normalizeTarget(parts[0]!),
				...(parts.length > 1 ? { condition: parts.slice(1).join(" ") } : {}),
			};
		case "bc":
			return parts.length === 1 ? { kind: "emu", action: "bc", target: normalizeTarget(parts[0]!) } : fail();
		case "set":
			return parts.length === 2
				? { kind: "emu", action: "set", register: parts[0]!, value: parts[1]! }
				: fail();
		case "x":
			if (parts.length === 0) return fail();
			return {
				kind: "emu",
				action: "x",
				target: normalizeTarget(parts[0]!),
				count: number(parts[1], 8),
			};
		default:
			return fail();
	}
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

	// `script <nom> [args]` : le nom est le premier mot, le reste (guillemets compris) part tel quel.
	if (spec.name === "script") {
		const match = /^(\S+)(?:\s+([\s\S]*))?$/.exec(tail);
		if (!match) return { ok: false, message: `Usage: ${spec.usage}` };
		return { ok: true, command: { kind: "script", name: match[1]!, args: (match[2] ?? "").trim() } };
	}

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
	const invalid = spec.validate?.(args) ?? null;
	if (invalid !== null) return { ok: false, message: invalid };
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
	patch: { description: "Patch bytes at an address", example: "patch 0x1001922 9090" },
	asm: { description: "Assemble instructions at an address and patch them in", example: "asm 0x10017c0 xor eax, eax; ret" },
	nop: { description: "Replace instructions with NOPs", example: "nop 0x1001922" },
	invert: { description: "Invert a conditional jump at an address", example: "invert 0x1001846" },
	unpatch: { description: "Remove the patch that covers an address, or all of them", example: "unpatch 0x1001846" },
	patches: { description: "List the patches of the project", example: "patches" },
	export: { description: "URL of the patched binary (or of its .dif)", example: "export dif" },
	script: { description: "Run a Ghidra or user script in the active session", example: "script RenameMain main entry_main" },
	emu: {
		description: "Emulation: start|step [n]|cont|bp <addr> [cond]|bc <addr>|regs|set <reg> <val>|x <addr> [n]|stop",
		example: "emu start AAAA",
	},
};

export function commandHelp(): Array<{ name: string; aliases: string[]; usage: string; engines: string[]; description: string; example: string }> {
	return [
		...SPECS.map((spec) => ({
			name: spec.name,
			aliases: spec.aliases,
			usage: spec.usage,
			engines: spec.name === "script" ? ["ghidra"] : ["ghidra", "rizin"],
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

/**
 * Une écriture rizin (`wx`, `wa`, `wao`) **n'est jamais exécutée brute** : elle
 * est réécrite en patch du store, pour que l'export, l'historique et la
 * resynchronisation voient la même chose que l'UI.
 *
 * `null` = ce n'est pas une écriture ; `{ error }` = forme invalide.
 */
export type RizinWrite =
	| { kind: "bytes"; address: string; bytes: string }
	| { kind: "asm"; address: string; asm: string }
	| { kind: "nop"; address: string; count: number }
	| { kind: "invert"; address: string };

const ADDRESS_AT_END = /@\s*(0x[0-9a-fA-F]+|0x[0-9a-fA-F]+|[A-Za-z_.][\w.]*)\s*$/;

export function rewriteRizinWrite(line: string): RizinWrite | { error: string } | null {
	const trimmed = line.trim();
	const head = trimmed.split(/\s+/, 1)[0] ?? "";
	if (head !== "wx" && head !== "wa" && head !== "wao") return null;
	const usage = head === "wao" ? "Usage: wao nop|recj @ <address>" : head === "wa" ? "Usage: wa <asm> @ <address>" : "Usage: wx <hex> @ <address>";
	const at = ADDRESS_AT_END.exec(trimmed);
	if (!at) return { error: usage };
	const address = at[1]!.toLowerCase().startsWith("0x") ? at[1]!.toLowerCase() : at[1]!;
	const body = trimmed.slice(head.length, at.index).trim();
	if (body === "") return { error: usage };
	if (head === "wx") {
		const compact = body.replace(/\s+/g, "");
		if (!/^[0-9a-fA-F]+$/.test(compact) || compact.length % 2 !== 0) return { error: usage };
		return { kind: "bytes", address, bytes: compact.toLowerCase() };
	}
	if (head === "wa") return { kind: "asm", address, asm: body };
	if (body === "nop") return { kind: "nop", address, count: 1 };
	if (body === "recj") return { kind: "invert", address };
	return { error: usage };
}
