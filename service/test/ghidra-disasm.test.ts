/**
 * Partie A — tokenisation du désassemblage Ghidra (bloc `uv-ghidra-color-1`).
 *
 * L'interface réutilise `RizinWorkspace`, qui colore les opérandes à partir de
 * `instruction.tokens` (`asm.mnemonic`, `asm.register`, `asm.immediate-value`,
 * `asm.label`…). Le service Ghidra ne fournissait que `mnemonic` + `operands` :
 * ces tests verrouillent la tokenisation et l'invariant de reconstruction.
 */
import { describe, expect, test } from "bun:test";
import {
	ghidraAddressRefs,
	ghidraRefCounts,
	ghidraDisasm,
	parseGhidraModel,
} from "../src/engines/ghidra-model";
import type { AddressMap } from "../src/engines/address-map";

/** Modèle minimal : une fonction avec un `MOV` immédiat et un `CALL` résolu. */
const MODEL = {
	program: "sample",
	modelVersion: 10,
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
	toCanonical: (address) => address + 0x300000,
	toEngine: (address) => address - 0x300000,
	toFileOffset: () => null,
	toCanonicalFromOffset: () => null,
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

	test("`MOV RAX,0x1234` (Ghidra) : mnémonique, registre et immédiat sont colorés, en minuscules", () => {
		const tokens = disasm.instructions[0]!.tokens!;
		const kinds = tokens.map((token) => token.token);
		expect(kinds).toContain("asm.mnemonic");
		expect(kinds).toContain("asm.register");
		expect(kinds).toContain("asm.immediate-value");
		const register = tokens.find((token) => token.text === "rax");
		expect(register!.token).toBe("asm.register");
		const immediate = tokens.find((token) => token.text === "0x1234");
		expect(immediate!.token).toBe("asm.immediate-value");
	});

	test("un `CALL` résolu porte sa cible et sa fonction cible", () => {
		const call = disasm.instructions[1]!;
		// L'opérande est réécrit dans l'espace **service** (`0x400040`), comme la
		// cible : l'utilisateur ne voit plus l'adresse Ghidra brute.
		const operand = call.tokens!.find((token) => token.text === "0x400040");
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

// ---------------------------------------------------------------------------
// `uv-ghidra-operand-rebase` : les adresses d'opérandes doivent être dans
// l'espace service, comme celles des instructions. Sinon l'utilisateur lit des
// adresses Ghidra (`0x11d838`) qui n'existent nulle part ailleurs dans l'UI.
// ---------------------------------------------------------------------------
describe("réécriture des adresses d'opérandes", () => {
	const REBASE = {
		modelVersion: 10,
		program: "ls",
		imageBase: "0x100000",
		functions: [
			{ entry: "00104000", name: "main", size: 0x60, c: "", tokens: [], params: [], locals: [], highvars: [] },
			{ entry: "00104040", name: "callee", size: 0x20, c: "", tokens: [], params: [], locals: [], highvars: [] },
		],
		imports: [],
		exports: [],
		segments: [{ name: ".text", start: "00100000", end: "0013ffff", size: 0x40000, r: true, w: false, x: true, initialized: true }],
		strings: [],
		names: [],
		literals: [],
		calls: [],
		xrefs: [],
		disasm: [
			{
				entry: "00104000",
				lines: [
					{ address: "00104000", text: "LEA RSI,[0x11d838]", mnemonic: "LEA", operands: "RSI,[0x11d838]", bytes: "", length: 7, isCall: false },
					{ address: "00104007", text: "CALL 0x00104040", mnemonic: "CALL", operands: "0x00104040", bytes: "", length: 5, isCall: true },
					{ address: "0010400c", text: "AND EAX,0xffffff", mnemonic: "AND", operands: "EAX,0xffffff", bytes: "", length: 5, isCall: false },
					{ address: "00104011", text: "ADD RAX,0x28", mnemonic: "ADD", operands: "RAX,0x28", bytes: "", length: 4, isCall: false },
				],
			},
		],
	};
	const rebaseMap: AddressMap = {
		delta: 0x300000,
		base: 0x400000,
		format: "elf",
		toCanonical: (address) => address + 0x300000,
		toEngine: (address) => address - 0x300000,
		toFileOffset: () => null,
		toCanonicalFromOffset: () => null,
	};
	const parsed = parseGhidraModel(JSON.stringify(REBASE))!;
	const result = ghidraDisasm(parsed, rebaseMap, "/function/0x404000:Code_x86_64")!;

	test("une adresse dans `[0x…]` est réécrite dans l'espace service", () => {
		expect(result.instructions[0]!.operands).toBe("rsi,[0x41d838]");
	});

	test("une cible d'appel est réécrite et recentrée sans zéros de tête", () => {
		expect(result.instructions[1]!.operands).toBe("0x404040");
	});

	test("les immédiats qui ne sont pas des adresses de l'image ne bougent pas", () => {
		expect(result.instructions[2]!.operands).toBe("eax,0xffffff");
		expect(result.instructions[3]!.operands).toBe("rax,0x28");
	});

	test("l'invariant des jetons tient sur les opérandes réécrits", () => {
		for (const instruction of result.instructions) {
			expect(instruction.tokens!.map((token) => token.text).join("")).toBe(
				`${instruction.mnemonic} ${instruction.operands}`,
			);
		}
	});

	test("`ghidraAddressRefs` réécrit aussi le texte de l'instruction", () => {
		const refs = ghidraAddressRefs(parsed, rebaseMap, 0x41d838);
		expect(refs.length).toBe(0); // pas de xref dans cette fixture
		const withString = { ...REBASE, xrefs: [{ from: "00104000", to: "0011d838", type: "READ" }] };
		const parsedRefs = ghidraAddressRefs(parseGhidraModel(JSON.stringify(withString))!, rebaseMap, 0x41d838);
		expect(parsedRefs.length).toBe(1);
		expect(parsedRefs[0]!.text).toBe("lea rsi,[0x41d838]");
		expect(parsedRefs[0]!.function).toBe("/function/0x404000:Code_x86_64");
	});

	test("`ghidraRefCounts` compte les xrefs par adresse de service, en une passe", () => {
		const withRefs = {
			...REBASE,
			xrefs: [
				{ from: "00104000", to: "0011d838", type: "READ" },
				{ from: "0010400c", to: "0011d838", type: "READ" },
				{ from: "00104011", to: "0011d900", type: "READ" },
			],
		};
		const counts = ghidraRefCounts(parseGhidraModel(JSON.stringify(withRefs))!, rebaseMap);
		expect(counts.get(0x41d838)).toBe(2);
		expect(counts.get(0x41d900)).toBe(1);
		expect(counts.get(0x41d999)).toBeUndefined();
	});
});
