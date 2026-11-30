/**
 * Partie A — tokenisation du désassemblage Ghidra (bloc `uv-ghidra-color-1`).
 *
 * L'interface réutilise `RizinWorkspace`, qui colore les opérandes à partir de
 * `instruction.tokens` (`asm.mnemonic`, `asm.register`, `asm.immediate-value`,
 * `asm.label`…). Le service Ghidra ne fournissait que `mnemonic` + `operands` :
 * ces tests verrouillent la tokenisation et l'invariant de reconstruction.
 */
import { describe, expect, test } from "bun:test";
import { ghidraDisasm, parseGhidraModel } from "../src/engines/ghidra-model";
import type { AddressMap } from "../src/engines/address-map";

/** Modèle minimal : une fonction avec un `MOV` immédiat et un `CALL` résolu. */
const MODEL = {
	program: "sample",
	modelVersion: 4,
	imageBase: "0x100000",
	functions: [
		{
			entry: "00100000",
			name: "fn_a",
			size: 64,
			signature: "void fn_a(void)",
			c: "void fn_a(void){}",
			tokens: [],
			params: [],
			locals: [],
			highvars: [],
		},
		{
			entry: "00100040",
			name: "fn_b",
			size: 32,
			signature: "void fn_b(void)",
			c: "void fn_b(void){}",
			tokens: [],
			params: [],
			locals: [],
			highvars: [],
		},
	],
	imports: [],
	exports: [],
	segments: [],
	strings: [],
	names: [],
	literals: [],
	calls: [],
	xrefs: [{ from: "00100007", to: "00100040", type: "UNCONDITIONAL_CALL", isCall: true }],
	disasm: [
		{
			entry: "00100000",
			lines: [
				{
					address: "00100000",
					text: "MOV RAX,0x1234",
					mnemonic: "MOV",
					operands: "RAX,0x1234",
					bytes: "48c7c034120000",
					length: 7,
					isCall: false,
				},
				{
					address: "00100007",
					text: "CALL 0x00100040",
					mnemonic: "CALL",
					operands: "0x00100040",
					bytes: "e834000000",
					length: 5,
					isCall: true,
				},
			],
		},
	],
};

const map: AddressMap = {
	delta: 0x300000,
	base: 0x400000,
	format: "elf",
	toRevng: (address) => address + 0x300000,
	toEngine: (address) => address - 0x300000,
	toFileOffset: () => null,
	toRevngFromOffset: () => null,
};

const model = parseGhidraModel(JSON.stringify(MODEL))!;
const disasm = ghidraDisasm(model, map, "/function/0x400000:Code_x86_64")!;

describe("tokenisation du désassemblage ghidra", () => {
	test("chaque instruction porte des tokens, et leur concaténation reconstruit le texte", () => {
		expect(disasm.instructions.length).toBe(2);
		for (const instruction of disasm.instructions) {
			expect(Array.isArray(instruction.tokens)).toBe(true);
			const rebuilt = instruction.tokens!.map((token) => token.text).join("");
			const expected = instruction.operands ? `${instruction.mnemonic} ${instruction.operands}` : instruction.mnemonic;
			expect(rebuilt).toBe(expected);
		}
	});

	test("`MOV RAX,0x1234` : mnémonique, registre et immédiat sont colorés", () => {
		const tokens = disasm.instructions[0]!.tokens!;
		const kinds = tokens.map((token) => token.token);
		expect(kinds).toContain("asm.mnemonic");
		expect(kinds).toContain("asm.register");
		expect(kinds).toContain("asm.immediate-value");
		const register = tokens.find((token) => token.text === "RAX");
		expect(register!.token).toBe("asm.register");
		const immediate = tokens.find((token) => token.text === "0x1234");
		expect(immediate!.token).toBe("asm.immediate-value");
	});

	test("un `CALL` résolu porte sa cible et sa fonction cible", () => {
		const call = disasm.instructions[1]!;
		// Ghidra imprime l'adresse : l'opérande est un immédiat coloré, la
		// navigation passe par `target`/`targetFunction` (pas par un label).
		const operand = call.tokens!.find((token) => token.text === "0x00100040");
		expect(operand).toBeDefined();
		expect(operand!.token).toBe("asm.immediate-value");
		expect(call.target).toBe("0x400040");
		expect(call.targetFunction).toBe("/function/0x400040:Code_x86_64");
	});

	test("les adresses restent dans l'espace du service", () => {
		expect(disasm.instructions[0]!.address).toBe("0x400000");
		expect(disasm.instructions[1]!.address).toBe("0x400007");
	});
});
