/**
 * V5 — références en ligne dans l'ASM (`ref`).
 *
 * Contrat : `briefs/ultraviolet-asm-reverse-contract.md`, section V5.
 * Le champ est **facultatif** et **additif** : aucune instruction ne change de
 * forme quand il est absent.
 */
import { describe, expect, test } from "bun:test";
import type { AddressMap } from "../src/engines/address-map";
import { ghidraDisasm, parseGhidraModel } from "../src/engines/ghidra-model";
import {
	REF_TEXT_MAX,
	decodeRefText,
	escapeRefText,
	refOfOperands,
	stringRefResolver,
} from "../src/engines/inline-refs";
import { formatDisassembly } from "../src/engines/rizin-format";

const map: AddressMap = {
	delta: 0,
	base: 0x1000000,
	format: "elf",
	toCanonical: (address) => address,
	toEngine: (address) => address,
	toFileOffset: () => null,
	toCanonicalFromOffset: () => null,
};

const TABLES = {
	strings: new Map<number, string>([
		[0x1000636, "password: "],
		[0x10005f0, "line too long\n\t\"quoted\""],
		[0x1000700, "x".repeat(80)],
	]),
	names: new Map<number, string>([[0x1000620, "expected"]]),
	functions: new Map<number, string>([[0x1001780, "entry"]]),
};

describe("helpers", () => {
	test("échappe \\n, \\t et les guillemets", () => {
		expect(escapeRefText('a\nb\tc"d')).toBe('a\\nb\\tc\\"d');
	});

	test("tronque à 64 caractères avec un … final", () => {
		const long = "y".repeat(REF_TEXT_MAX + 5);
		const out = escapeRefText(long);
		expect(out.length).toBe(REF_TEXT_MAX + 1);
		expect(out.endsWith("…")).toBe(true);
		expect(escapeRefText("court")).toBe("court");
	});

	test("un texte déjà échappé par le moteur n'est échappé qu'une fois", () => {
		// Les moteurs rendent la forme échappée : UN antislash puis `n`
		// (`izj` et `ExportModel`). Avant correction, `escapeRefText` doublait cet
		// antislash et l'API renvoyait deux antislashs (mesuré sur `0x1001959`).
		const backslash = "\\";
		const fromEngine = `Correct! %s${backslash}n`;
		expect(decodeRefText(fromEngine)).toBe("Correct! %s\n");
		// Un seul niveau d'échappement en sortie, que la source soit échappée…
		expect(escapeRefText(decodeRefText(fromEngine))).toBe(fromEngine);
		// …ou qu'elle contienne un vrai retour à la ligne.
		expect(escapeRefText("Correct! %s\n")).toBe(fromEngine);
		// Tabulation et guillemet : même règle.
		expect(escapeRefText(decodeRefText(`a${backslash}tb${backslash}"c`))).toBe(`a${backslash}tb${backslash}"c`);
	});

	test("la table des chaînes passe avant les symboles", () => {
		const resolve = stringRefResolver(TABLES);
		expect(resolve(0x1000636)).toEqual({ kind: "string", address: "0x1000636", text: "password: " });
		expect(resolve(0x1000620)).toEqual({ kind: "data", address: "0x1000620", text: "expected" });
		expect(resolve(0x1001780)).toEqual({ kind: "function", address: "0x1001780", text: "entry" });
		expect(resolve(0x1009999)).toBeNull();
	});

	test("première opérande d'adresse résolue, une seule ref", () => {
		const resolve = stringRefResolver(TABLES);
		expect(refOfOperands("rdi, [0x1000636]", resolve)).toEqual({
			kind: "string",
			address: "0x1000636",
			text: "password: ",
		});
		// Le premier non résolu est sauté, le suivant résolu est pris.
		expect(refOfOperands("rax, 0x1234, [0x1000620]", resolve)).toEqual({
			kind: "data",
			address: "0x1000620",
			text: "expected",
		});
	});

	test("rizin : `ptr` résout même quand l'opérande est symbolisé", () => {
		const resolve = stringRefResolver(TABLES);
		const disasm = formatDisassembly(
			{
				ops: [
					{
						offset: 0x10017df,
						ptr: 0x1000636,
						type: "lea",
						disasm: "lea rdi, qword str.password:",
						opcode: "lea rdi, qword [rip-0x11b0]",
						bytes: "488d3d50eeffff",
					},
				],
			},
			"/function/0x10017c0:Code_x86_64",
			"main",
			context,
		);
		expect(disasm.instructions[0]!.ref).toEqual({ kind: "string", address: "0x1000636", text: "password: " });
	});

	test("pas de ref sur un saut direct : `target` suffit", () => {
		const disasm = formatDisassembly(
			{
				ops: [
					{ offset: 0x10017d7, jump: 0x10017df, type: "cjmp", disasm: "jl bb_0x10017df", opcode: "jl 0x10017df", bytes: "7c06" },
				],
			},
			"/function/0x10017c0:Code_x86_64",
			"main",
			context,
		);
		expect("ref" in disasm.instructions[0]!).toBe(false);
	});

	test("un flag symbolisé est résolu par son suffixe hexadécimal", () => {
		const resolve = stringRefResolver(TABLES);
		// `data_10017c0` / `sub_10017c0` : l'adresse est dans le nom du flag.
		expect(refOfOperands("rdi, qword data_10017c0", resolve)).toBeNull();
		const withFunction = stringRefResolver({
			...TABLES,
			functions: new Map([...TABLES.functions, [0x10017c0, "main"]]),
		});
		expect(refOfOperands("rdi, qword data_10017c0", withFunction)).toEqual({
			kind: "function",
			address: "0x10017c0",
			text: "main",
		});
	});

	test("un nom de reloc/import est résolu par la table des noms", () => {
		const resolve = stringRefResolver(TABLES);
		const names = new Map([["reloc.__libc_start_main", 0x1001780]]);
		expect(refOfOperands("qword [reloc.__libc_start_main]", resolve, names)).toEqual({
			kind: "function",
			address: "0x1001780",
			text: "entry",
		});
	});

	test("aucune ref sur une instruction sans opérande d'adresse", () => {
		const resolve = stringRefResolver(TABLES);
		expect(refOfOperands("", resolve)).toBeNull();
		expect(refOfOperands("eax, eax", resolve)).toBeNull();
		expect(refOfOperands("rbp", resolve)).toBeNull();
	});
});

/** `pdfj` minimal, à la forme réelle de revchall. */
const PDFJ = {
	ops: [
		{
			offset: 0x10017c0,
			type: "push",
			disasm: "push rbp",
			bytes: "55",
			opcode: "push rbp",
		},
		{
			offset: 0x10017f0,
			type: "lea",
			disasm: "lea rdi, [0x1000636]",
			bytes: "488d3d3feeffff",
			opcode: "lea rdi, [0x1000636]",
		},
		{
			offset: 0x1001800,
			type: "xor",
			disasm: "xor eax, eax",
			bytes: "31c0",
			opcode: "xor eax, eax",
		},
		{
			offset: 0x1001810,
			type: "mov",
			disasm: "mov dword [0x1000620], eax",
			bytes: "890520feffff",
			opcode: "mov dword [0x1000620], eax",
		},
	],
};

const context = {
	nameAt: () => null,
	functionAt: () => null,
	refAt: stringRefResolver(TABLES),
};

describe("rizin (formatDisassembly)", () => {
	test("une instruction qui pointe une chaîne porte ref.kind string", () => {
		const disasm = formatDisassembly(PDFJ, "/function/0x10017c0:Code_x86_64", "main", context);
		const lea = disasm.instructions.find((entry) => entry.mnemonic === "lea")!;
		expect(lea.ref).toEqual({ kind: "string", address: "0x1000636", text: "password: " });
	});

	test("un symbole de donnée porte ref.kind data", () => {
		const disasm = formatDisassembly(PDFJ, "/function/0x10017c0:Code_x86_64", "main", context);
		const mov = disasm.instructions.find((entry) => entry.mnemonic === "mov")!;
		expect(mov.ref).toEqual({ kind: "data", address: "0x1000620", text: "expected" });
	});

	test("aucune ref sur les instructions sans opérande d'adresse, et pas de champ vide", () => {
		const disasm = formatDisassembly(PDFJ, "/function/0x10017c0:Code_x86_64", "main", context);
		for (const mnemonic of ["push", "xor"]) {
			const instruction = disasm.instructions.find((entry) => entry.mnemonic === mnemonic)!;
			expect(instruction.ref).toBeUndefined();
			expect("ref" in instruction).toBe(false);
		}
	});

	test("sans résolveur, le champ reste absent (rétrocompatible)", () => {
		const disasm = formatDisassembly(PDFJ, "/function/0x10017c0:Code_x86_64", "main", {
			nameAt: () => null,
			functionAt: () => null,
		});
		expect(disasm.instructions.every((entry) => !("ref" in entry))).toBe(true);
	});

	test("le texte est échappé et tronqué", () => {
		const disasm = formatDisassembly(
			{
				ops: [
					{ offset: 0x10017f0, type: "lea", disasm: "lea rdi, [0x10005f0]", bytes: "48", opcode: "lea" },
					{ offset: 0x1001800, type: "lea", disasm: "lea rsi, [0x1000700]", bytes: "48", opcode: "lea" },
				],
			},
			"/function/0x10017c0:Code_x86_64",
			"main",
			context,
		);
		expect(disasm.instructions[0]!.ref!.text).toBe('line too long\\n\\t\\"quoted\\"');
		expect(disasm.instructions[1]!.ref!.text.length).toBe(REF_TEXT_MAX + 1);
		expect(disasm.instructions[1]!.ref!.text.endsWith("…")).toBe(true);
	});
});

/** Modèle Ghidra minimal : une chaîne, un symbole, deux instructions. */
const GHIDRA_MODEL = {
	program: "revchall",
	modelVersion: 10,
	imageBase: "0x1000000",
	functions: [
		{
			entry: "010017c0",
			name: "main",
			size: 0x40,
			signature: "undefined8 main(void)",
			c: "undefined8 main(void){}",
			tokens: [],
			params: [],
			locals: [],
			highvars: [],
		},
	],
	imports: [],
	exports: [],
	segments: [],
	strings: [
		{ address: "01000636", value: "password: ", length: 10, type: "TerminatedCString" },
		{ address: "010005f0", value: "line too long\n\t\"quoted\"", length: 24, type: "string-utf8" },
	],
	names: [{ address: "01000620", name: "expected", type: "Label" }],
	literals: [],
	calls: [],
	xrefs: [],
	disasm: [
		{
			entry: "010017c0",
			lines: [
				{ address: "010017c0", text: "LEA RDI,[0x01000636]", mnemonic: "LEA", operands: "[0x01000636]", bytes: "488d3d", length: 7, isCall: false },
				{ address: "010017d0", text: "XOR EAX,EAX", mnemonic: "XOR", operands: "EAX,EAX", bytes: "31c0", length: 2, isCall: false },
				{ address: "010017e0", text: "MOV dword ptr [0x01000620],EAX", mnemonic: "MOV", operands: "dword ptr [0x01000620],EAX", bytes: "8905", length: 6, isCall: false },
			],
		},
	],
};

describe("ghidra (ghidraDisasm)", () => {
	const model = parseGhidraModel(JSON.stringify(GHIDRA_MODEL))!;
	const disasm = ghidraDisasm(model, map, "/function/0x10017c0:Code_x86_64")!;

	test("la chaîne du modèle donne ref.kind string", () => {
		const lea = disasm.instructions.find((entry) => entry.mnemonic.toLowerCase() === "lea")!;
		expect(lea.ref).toEqual({ kind: "string", address: "0x1000636", text: "password: " });
		expect(lea.ref!.text).toContain("password");
	});

	test("le nom défini donne ref.kind data, et l'opérande est rebasé", () => {
		const mov = disasm.instructions.find((entry) => entry.mnemonic.toLowerCase() === "mov")!;
		expect(mov.operands).toContain("0x1000620");
		expect(mov.ref).toEqual({ kind: "data", address: "0x1000620", text: "expected" });
	});

	test("pas de ref sans opérande d'adresse", () => {
		const xor = disasm.instructions.find((entry) => entry.mnemonic.toLowerCase() === "xor")!;
		expect("ref" in xor).toBe(false);
	});
});
