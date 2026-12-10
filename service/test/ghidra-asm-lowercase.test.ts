/**
 * Casse du désassemblage Ghidra : Ghidra écrit `MOV RSI,0x4030e0`, l'interface
 * affiche `mov rsi,0x4030e0`. Seuls le mnémonique, les registres et les
 * qualificatifs de taille passent en minuscules ; symboles, labels, fonctions
 * (renommées ou non), références en ligne et littéraux gardent leur casse.
 */
import { describe, expect, test } from "bun:test";
import {
	ghidraAddressRefs,
	ghidraDisasm,
	lowerAsmInstruction,
	lowerAsmOperands,
	parseGhidraModel,
} from "../src/engines/ghidra-model";
import type { AddressMap } from "../src/engines/address-map";

/** Espace service = espace Ghidra : on teste la casse, pas le rebasage. */
const map: AddressMap = {
	delta: 0,
	base: 0x400000,
	format: "elf",
	toCanonical: (address) => address,
	toEngine: (address) => address,
	toFileOffset: () => null,
	toCanonicalFromOffset: () => null,
};

const fn = (entry: string, name: string, size: number) => ({
	entry,
	name,
	size,
	signature: `void ${name}(void)`,
	c: "",
	tokens: [],
	params: [],
	locals: [],
	highvars: [],
});

const line = (address: string, mnemonic: string, operands: string, isCall = false) => ({
	address,
	text: operands ? `${mnemonic} ${operands}` : mnemonic,
	mnemonic,
	operands,
	bytes: "00",
	length: 1,
	isCall,
});

const MODEL = {
	program: "sample",
	modelVersion: 10,
	imageBase: "0x400000",
	functions: [fn("00401000", "FUN_00401000", 0x40), fn("00401040", "MyRenamedFunc", 0x20)],
	imports: [],
	exports: [],
	segments: [{ name: ".text", start: "00400000", end: "0040ffff", size: 0x10000, r: true, w: false, x: true, initialized: true }],
	strings: [],
	names: [{ address: "004030e0", name: "__bss_start", type: "Label" }],
	globals: [],
	literals: [],
	calls: [],
	xrefs: [
		{ from: "00401000", to: "004030e0", type: "READ" },
		{ from: "0040100c", to: "00401040", type: "UNCONDITIONAL_CALL", isCall: true },
	],
	disasm: [
		{
			entry: "00401000",
			lines: [
				line("00401000", "MOV", "RDI,qword ptr [0x4030e0]"),
				line("00401007", "CALL", "FUN_00401000", true),
				line("0040100c", "CALL", "0x00401040", true),
				line("00401011", "MOV", "RAX,qword ptr [RBX + 0x8]"),
				line("00401015", "MOV", "EAX,dword ptr [RBP + local_c]"),
				line("00401018", "LEA", "RAX,[->__libc_start_main]"),
				line("0040101f", "MOV", "RAX,qword ptr FS:[0x28]"),
				line("00401028", "MOV", "AL,'A'"),
				line("0040102a", "JMP", "SHORT LAB_00401030"),
				line("0040102c", "MOVSB.REP", "ES:RDI,RSI"),
				line("0040102e", "VMOVDQA", "YMM9,ymmword ptr [RSP + 0x20]"),
				line("00401034", "RET", ""),
			],
		},
	],
};

const model = parseGhidraModel(JSON.stringify(MODEL))!;
const disasm = ghidraDisasm(model, map, "/function/0x401000:Code_x86_64")!;
const at = (address: string) => disasm.instructions.find((entry) => entry.address === address)!;
const text = (address: string) => {
	const instruction = at(address);
	return instruction.operands ? `${instruction.mnemonic} ${instruction.operands}` : instruction.mnemonic;
};

describe("casse du désassemblage Ghidra", () => {
	test("`MOV RDI,qword ptr [0x4030e0]` sort en minuscules, la ref `__bss_start` reste intacte", () => {
		const mov = at("0x401000");
		expect(mov.mnemonic).toBe("mov");
		expect(mov.operands).toBe("rdi,qword ptr [0x4030e0]");
		expect(text("0x401000")).toBe("mov rdi,qword ptr [0x4030e0]");
		expect(mov.ref).toEqual({ kind: "data", address: "0x4030e0", text: "__bss_start" });
	});

	test("le texte de l'instruction dans les références croisées est en minuscules, le symbole non", () => {
		const refs = ghidraAddressRefs(model, map, 0x4030e0);
		expect(refs.length).toBe(1);
		expect(refs[0]!.text).toBe("mov rdi,qword ptr [0x4030e0]");
	});

	test("un label `FUN_00401000` garde sa casse, et sa couleur", () => {
		const call = at("0x401007");
		expect(call.mnemonic).toBe("call");
		expect(call.operands).toBe("FUN_00401000");
		const label = call.tokens!.find((token) => token.text === "FUN_00401000");
		expect(label?.token).toBe("asm.label");
	});

	test("une fonction renommée garde sa casse ; la cible d'appel est inchangée", () => {
		const call = at("0x40100c");
		expect(call.mnemonic).toBe("call");
		expect(call.target).toBe("0x401040");
		expect(call.targetFunction).toBe("/function/0x401040:Code_x86_64");
		expect(call.kind).toBe("call");
	});

	test("les registres dans un opérande mémoire passent en minuscules, les noms non", () => {
		expect(at("0x401011").operands).toBe("rax,qword ptr [rbx + 0x8]");
		expect(at("0x401015").operands).toBe("eax,dword ptr [rbp + local_c]");
		expect(at("0x401018").operands).toBe("rax,[->__libc_start_main]");
		expect(at("0x40101f").operands).toBe("rax,qword ptr fs:[0x28]");
	});

	test("un littéral entre guillemets garde sa casse", () => {
		expect(at("0x401028").operands).toBe("al,'A'");
	});

	test("`SHORT`, un mnémonique à suffixe et les registres vectoriels passent en minuscules", () => {
		expect(at("0x40102a").operands).toBe("short LAB_00401030");
		expect(at("0x40102c").mnemonic).toBe("movsb.rep");
		expect(at("0x40102c").operands).toBe("es:rdi,rsi");
		expect(at("0x40102e").mnemonic).toBe("vmovdqa");
		expect(at("0x40102e").operands).toBe("ymm9,ymmword ptr [rsp + 0x20]");
		expect(at("0x401034").mnemonic).toBe("ret");
	});

	test("jetons : mnémonique, registre et qualificatif de taille en minuscules, kinds inchangés", () => {
		const tokens = at("0x401000").tokens!;
		expect(tokens.find((token) => token.token === "asm.mnemonic")?.text).toBe("mov");
		expect(tokens.find((token) => token.text === "rdi")?.token).toBe("asm.register");
		expect(tokens.filter((token) => token.token === "asm.helper").map((token) => token.text)).toEqual(["qword", "ptr"]);
		expect(tokens.find((token) => token.text === "[0x4030e0]")?.token).toBe("asm.memory-operand");
		for (const token of tokens) expect(token.text).toBe(token.token === "asm.label" ? token.text : token.text.toLowerCase());
	});

	test("invariant : tokens.join('') === mnemonic + ' ' + operands, sur toutes les lignes", () => {
		for (const instruction of disasm.instructions) {
			const expected = instruction.operands ? `${instruction.mnemonic} ${instruction.operands}` : instruction.mnemonic;
			expect(instruction.tokens!.map((token) => token.text).join("")).toBe(expected);
		}
	});

	test("aucun mnémonique ni registre ne reste en majuscules dans la sortie", () => {
		for (const instruction of disasm.instructions) {
			expect(instruction.mnemonic).toBe(instruction.mnemonic.toLowerCase());
			for (const token of instruction.tokens!) {
				if (token.token === "asm.mnemonic" || token.token === "asm.register" || token.token === "asm.helper") {
					expect(token.text).toBe(token.text.toLowerCase());
				}
			}
		}
	});
});

describe("lowerAsmOperands / lowerAsmInstruction", () => {
	test("les chiffres hexadécimaux ne sont jamais pris pour un mot", () => {
		expect(lowerAsmOperands("RAX,0xDEADBEEF")).toBe("rax,0xDEADBEEF");
		expect(lowerAsmOperands("EAX,0xAB")).toBe("eax,0xAB");
	});

	test("un identifiant qui contient un nom de registre n'est pas touché", () => {
		expect(lowerAsmOperands("RAX,[DAT_RAX_00404010]")).toBe("rax,[DAT_RAX_00404010]");
		expect(lowerAsmOperands("RAX,[PTR_puts_00404018]")).toBe("rax,[PTR_puts_00404018]");
	});

	test("préfixe seul dans le mnémonique : le mot suivant est le vrai mnémonique", () => {
		expect(lowerAsmInstruction("REP", "MOVSB ES:RDI,RSI")).toEqual({ mnemonic: "rep", operands: "movsb es:rdi,rsi" });
	});

	test("opérandes vides", () => {
		expect(lowerAsmInstruction("RET", "")).toEqual({ mnemonic: "ret", operands: "" });
	});
});
