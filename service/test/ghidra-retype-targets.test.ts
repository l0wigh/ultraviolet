/**
 * Cibles de **type** de l'asm et du C (clic droit « Change type… ») : un opérande mémoire désigne la
 * variable de pile ou la donnée qu'il touche ; un paramètre que la base ne connaît pas encore reste ciblable.
 *
 * Données de test : modèle minimal à la main (aucun Ghidra) ; la preuve réelle est dans
 * `ghidra-retype-context.it.test.ts`.
 */
import { describe, expect, test } from "bun:test";
import type { AddressMap } from "../src/engines/address-map";
import { ghidraDecompile, ghidraDisasm, parseGhidraModel } from "../src/engines/ghidra-model";
import { memoryOperandIndexes, tokenizeInstruction } from "../src/engines/instruction-tokens";

const map: AddressMap = {
	delta: 0x300000,
	base: 0x400000,
	format: "elf",
	toCanonical: (address) => address + 0x300000,
	toEngine: (address) => address - 0x300000,
	toFileOffset: () => null,
	toCanonicalFromOffset: () => null,
};

const registers = new Set(["eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi"]);
const tokens = (mnemonic: string, operands: string) => tokenizeInstruction(mnemonic, operands, { nameAt: () => null, functionAt: () => null, registers });

describe("memoryOperandIndexes : quels jetons composent un opérande mémoire", () => {
	test("`mov esi,dword ptr [esp + 0x20]` : seul l'opérande 1 (entre crochets) est mémoire", () => {
		const list = tokens("mov", "esi,dword ptr [esp + 0x20]");
		const indexes = memoryOperandIndexes(list);
		const picked = list.map((token, position) => [token.text, indexes[position]] as const).filter(([, index]) => index !== null);
		expect(picked).toEqual([["[esp + 0x20]", 1]]);
	});

	test("`lea ecx,[ebx + 0x10]` : jetons éclatés, registre et immédiat entre crochets = opérande 1 ; le registre nu non", () => {
		const list = tokens("lea", "ecx,[ebx + 0x10]");
		const indexes = memoryOperandIndexes(list);
		const picked = list.filter((_, position) => indexes[position] !== null).map((token) => token.text);
		expect(picked).toEqual(["ebx", "0x10"]);
		expect(indexes[list.findIndex((token) => token.text === "ecx")]).toBeNull();
	});

	test("`mov eax,0x28`, `push ebp` et `ret` : aucun opérande mémoire", () => {
		for (const [mnemonic, operands] of [["mov", "eax,0x28"], ["push", "ebp"], ["ret", ""]] as const) {
			expect(memoryOperandIndexes(tokens(mnemonic, operands)).every((index) => index === null)).toBe(true);
		}
	});

	test("deux opérandes mémoire : `mov dword ptr [ebp + -0x8],eax` → opérande 0 ; le registre qui suit n'en est pas un", () => {
		const list = tokens("mov", "dword ptr [ebp + -0x8],eax");
		const indexes = memoryOperandIndexes(list);
		expect(list.map((token, position) => [token.text, indexes[position]] as const).filter(([, index]) => index !== null)).toEqual([["[ebp + -0x8]", 0]]);
	});
});

const line = (address: string, text: string, mnemonic: string, operands: string, operandRefs?: unknown[]) => ({
	address,
	text,
	mnemonic,
	operands,
	bytes: "90",
	length: 1,
	isCall: false,
	...(operandRefs ? { operandRefs } : {}),
});

const modelWith = (params: unknown[], locals: unknown[], lines: unknown[]) =>
	parseGhidraModel(
		JSON.stringify({
			program: "sample",
			modelVersion: 13,
			imageBase: "0x100000",
			functions: [
				{ entry: "00100000", name: "fn_a", size: 64, signature: "int fn_a(int)", c: "", tokens: [], params, locals, highvars: [] },
			],
			imports: [],
			exports: [],
			segments: [],
			strings: [],
			names: [],
			literals: [],
			calls: [],
			xrefs: [],
			disasm: [{ entry: "00100000", lines }],
		}),
	)!;

const LINES = [
	line("00100000", "MOV ECX,dword ptr [ESP + 0x4]", "MOV", "ECX,dword ptr [ESP + 0x4]", [{ op: 1, stack: 4 }]),
	line("00100004", "MOV EAX,dword ptr [EBP + -0x8]", "MOV", "EAX,dword ptr [EBP + -0x8]", [{ op: 1, stack: -8 }]),
	line("00100008", "MOV EDX,dword ptr [0x00104010]", "MOV", "EDX,dword ptr [0x00104010]", [{ op: 1, data: "00104010" }]),
	line("0010000c", "MOV EBX,0x5", "MOV", "EBX,0x5"),
	line("00100010", "MOV EAX,dword ptr [ESP + 0x40]", "MOV", "EAX,dword ptr [ESP + 0x40]", [{ op: 1, stack: 64 }]),
];

const PARAMS = [{ name: "n", type: "int", size: 4, stackOffset: 4 }];
const LOCALS = [{ name: "local_8", type: "int", size: 4, stackOffset: -8 }];

const targetsOf = (model: ReturnType<typeof modelWith>) =>
	ghidraDisasm(model, map, "/function/0x400000:ram")!.instructions.map((instruction) =>
		(instruction.tokens ?? []).filter((token) => token.target).map((token) => `${token.text}=${token.target}`),
	);

describe("ghidraDisasm : cibles de type des opérandes mémoire", () => {
	const result = targetsOf(modelWith(PARAMS, LOCALS, LINES));

	test("`[esp + 0x4]` → le paramètre 0 ; `[ebp + -0x8]` → la locale par son nom courant", () => {
		expect(result[0]).toEqual(["[esp + 0x4]=/function/0x400000/param/0"]);
		expect(result[1]).toEqual(["[ebp + -0x8]=/function/0x400000/local/local_8"]);
	});

	test("une donnée → /global/ dans l'espace du service (400000 + 4010)", () => {
		expect(result[2]).toEqual(["[0x00104010]=/global/0x404010"]);
	});

	test("un immédiat, un registre nu, ou un décalage hors de toute variable : aucune cible", () => {
		expect(result[3]).toEqual([]);
		expect(result[4]).toEqual([]);
	});

	test("renommer la locale change la cible lue, sans toucher aux lignes du modèle (pas de nom périmé)", () => {
		const renamed = targetsOf(modelWith(PARAMS, [{ ...LOCALS[0], name: "counter" }], LINES));
		expect(renamed[1]).toEqual(["[ebp + -0x8]=/function/0x400000/local/counter"]);
	});

	test("un modèle sans operandRefs ni stackOffset (version antérieure) : aucune cible, rien ne casse", () => {
		const old = targetsOf(modelWith([{ name: "n", type: "int" }], [], LINES.map(({ operandRefs: _ignored, ...rest }) => rest)));
		expect(old.every((targets) => targets.length === 0)).toBe(true);
	});

	test("la concaténation des jetons reste le texte de l'instruction (invariant)", () => {
		const disasm = ghidraDisasm(modelWith(PARAMS, LOCALS, LINES), map, "/function/0x400000:ram")!;
		for (const instruction of disasm.instructions) {
			const expected = instruction.operands ? `${instruction.mnemonic} ${instruction.operands}` : instruction.mnemonic;
			expect(instruction.tokens!.map((token) => token.text).join("")).toBe(expected);
		}
	});
});

describe("ghidraDecompile : paramètre du décompilateur inconnu de la base", () => {
	const CODE = ["int fn_a(int param_1)", "{", "  int iVar1;", "  iVar1 = param_1 + 2;", "  return iVar1;", "}"].join("\n");
	const TOKENS = [
		{ text: "int", line: 1, col: 0, address: "00100000" },
		{ text: "fn_a", line: 1, col: 4, address: "00100000" },
		{ text: "int", line: 1, col: 9, address: "00100000" },
		{ text: "param_1", line: 1, col: 13, address: "00100000" },
		{ text: "int", line: 3, col: 2, address: "00100002" },
		{ text: "iVar1", line: 3, col: 6, address: "00100002" },
		{ text: "iVar1", line: 4, col: 2, address: "00100003" },
		{ text: "param_1", line: 4, col: 13, address: "00100003" },
	];
	const modelOf = (params: unknown[]) =>
		parseGhidraModel(
			JSON.stringify({
				program: "sample",
				modelVersion: 13,
				imageBase: "0x100000",
				functions: [
					{
						entry: "00100000",
						name: "fn_a",
						size: 64,
						signature: "int fn_a(int)",
						c: CODE,
						tokens: TOKENS,
						params,
						locals: [],
						highvars: [
							{ name: "param_1", type: "int", size: 4, param: true },
							{ name: "iVar1", type: "int", size: 4 },
						],
					},
				],
				imports: [],
				exports: [],
				segments: [],
				strings: [],
				names: [],
				literals: [],
				calls: [],
				xrefs: [],
				disasm: [],
			}),
		)!;
	const targetOfParam = (params: unknown[]) => {
		const code = ghidraDecompile(modelOf(params), map, "/function/0x400000:ram")!;
		return code.spans.filter((span) => code.code.split("\n")[span.line]!.slice(span.start, span.end) === "param_1").map((span) => span.target);
	};

	test("base sans paramètre (fonction jamais typée) : param_1 porte /local/param_1, rename et retype passent par le décompilateur", () => {
		expect(targetOfParam([])).toEqual(["/function/0x400000/local/param_1", "/function/0x400000/local/param_1"]);
	});

	test("paramètre connu de la base : la cible par index reste prioritaire", () => {
		expect(targetOfParam([{ name: "param_1", type: "int" }])).toEqual(["/function/0x400000/param/0", "/function/0x400000/param/0"]);
	});
});
