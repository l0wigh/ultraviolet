/**
 * Avenant 1 (`briefs/ultraviolet-rizin-read-avenant-1.md`) : vocabulaire de
 * coloration de rev.ng (`c.*` et `asm.*`) et préchargement côté service.
 *
 * Les fixtures sont **réelles** : `pdfj` complet de `main` de `ls` (1 538
 * instructions), `pdgj` (140 premières lignes), `izj`, et le profil de registres
 * de Rizin (`drpj` + clés d'`arj`).
 */
import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import {
	formatDecompile,
	formatDisassembly,
	tokenizeInstruction,
	type RzNameContext,
} from "../src/engines/rizin-format";
import { makeHarness, uploadRequest, waitFor, fakeRizinStarter, fakeRizinWiring } from "./helpers";

const fixtures = `${import.meta.dir}/fixtures`;
const pdfjFull = (await Bun.file(`${fixtures}/pdfj-main-full.json`).json()) as Array<Record<string, unknown>>;
const pdgj = (await Bun.file(`${fixtures}/pdgj-main-ls.json`).json()) as Record<string, unknown>;
const registersFixture = (await Bun.file(`${fixtures}/registers-x86-64.json`).json()) as { names: string[] };

const MAIN = "/function/0x404d10:Code_x86_64";
const registers = new Set(registersFixture.names);
const context: RzNameContext = {
	nameAt: (address) => (address === 0x404d10 ? "main" : null),
	functionAt: (address) => (address === 0x404d10 ? MAIN : address === 0x404900 ? "/function/0x404900:Code_x86_64" : null),
	registers,
};

describe("assembleur : tokens (avenant 1)", () => {
	const disasm = formatDisassembly({ ops: pdfjFull }, MAIN, "main", context);

	test("l'invariant de concaténation tient sur les 1 538 instructions de main", () => {
		expect(disasm.instructions.length).toBe(1538);
		let checked = 0;
		for (const instruction of disasm.instructions) {
			const expected = instruction.operands.length > 0
				? `${instruction.mnemonic} ${instruction.operands}`
				: instruction.mnemonic;
			const joined = (instruction.tokens ?? []).map((token) => token.text).join("");
			if (joined !== expected) {
				throw new Error(
					`${instruction.address}: ${JSON.stringify(joined)} !== ${JSON.stringify(expected)}`,
				);
			}
			checked += 1;
		}
		expect(checked).toBe(1538);
	});

	test("les jetons couvrent le vocabulaire asm.* de rev.ng", () => {
		const kinds = new Map<string, number>();
		for (const instruction of disasm.instructions) {
			for (const token of instruction.tokens ?? []) {
				if (token.token === "") continue;
				kinds.set(token.token, (kinds.get(token.token) ?? 0) + 1);
			}
		}
		// Chaque catégorie de l'avenant est réellement produite sur `ls`.
		for (const kind of ["asm.mnemonic", "asm.register", "asm.immediate-value", "asm.memory-operand", "asm.label", "asm.helper"]) {
			expect(kinds.get(kind) ?? 0).toBeGreaterThan(0);
		}
		expect(kinds.get("asm.register")).toBeGreaterThan(1000);
	});

	test("un exemple complet : endbr64, registre, mémoire, cible d'appel", () => {
		const endbr = disasm.instructions[0]!;
		expect(endbr.tokens).toEqual([{ text: "endbr64", token: "asm.mnemonic" }]);
		const withRegister = disasm.instructions.find((instruction) =>
			(instruction.tokens ?? []).some((token) => token.token === "asm.register"),
		)!;
		expect(withRegister).toBeDefined();
		// Un appel à une fonction connue : opérande en `asm.label`, cliquable.
		const call = disasm.instructions.find((instruction) => instruction.kind === "call" && instruction.targetFunction)!;
		expect(call.tokens?.some((token) => token.token === "asm.label")).toBe(true);
		expect(call.tokens?.map((token) => token.text).join("")).toBe(`${call.mnemonic} ${call.operands}`);
	});

	test("les registres viennent du profil : sans profil, aucun n'est coloré", () => {
		const withoutRegisters = tokenizeInstruction("mov", "rax, qword [rbx + 0x10]", { ...context, registers: undefined });
		expect(withoutRegisters.some((token) => token.token === "asm.register")).toBe(false);
		const withProfile = tokenizeInstruction("mov", "rax, qword [rbx + 0x10]", context);
		expect(withProfile.filter((token) => token.token === "asm.register").map((token) => token.text)).toEqual(["rax"]);
		// `rbx` est dans l'opérande mémoire, rendu d'un seul tenant.
		expect(withProfile.some((token) => token.token === "asm.memory-operand")).toBe(true);
		expect(withProfile.some((token) => token.token === "asm.helper" && token.text === "qword")).toBe(true);
		// Le `0x10` interne à l'opérande mémoire reste dans son jeton ; une
		// constante d'instruction, elle, sort en `asm.immediate-value`.
		expect(withProfile.some((token) => token.token === "asm.memory-operand" && token.text === "[rbx + 0x10]")).toBe(true);
		const immediate = tokenizeInstruction("mov", "eax, 0x10", context);
		expect(immediate.some((token) => token.token === "asm.immediate-value" && token.text === "0x10")).toBe(true);
	});
});

describe("C : spans[].token et indentation (avenant 1)", () => {
	test("les jetons C suivent la table obligatoire, littéraux compris", () => {
		const decompile = formatDecompile(
			{
				code: 'int f(void) {\n    if (x == 0) { /* note */\n        return "literal";\n    }\n    return local_variable; // fin\n}',
				annotations: [
					{ type: "syntax_highlight", syntax_highlight: "keyword", start: 4, end: 7 },
					{ type: "syntax_highlight", syntax_highlight: "comment", start: 24, end: 32 },
					{ type: "local_variable", start: 76, end: 90 },
					{ type: "syntax_highlight", syntax_highlight: "comment", start: 92, end: 98 },
					{ type: "offset", offset: 0x404d10, start: 0, end: 1 },
				],
			},
			MAIN,
			context,
		);
		const tokens = (decompile.spans ?? []).map((span) => span.token);
		expect(tokens).toContain("c.keyword");
		expect(tokens).toContain("c.variable");
		expect(tokens).toContain("c.comment");
		expect(tokens).toContain("c.string_literal");
		// Le littéral est bien celui du code, pas le commentaire.
		const literal = (decompile.spans ?? []).find((span) => span.token === "c.string_literal")!;
		const line = decompile.code.split("\n")[literal.line]!;
		expect(line.slice(literal.start, literal.end)).toBe('"literal"');
	});

	test("l'indentation de code est conservée à l'octet près", () => {
		// Les `// WARNING …` de tête sont retirés par le service (rizin-p1) :
		// la comparaison porte sur le code qui reste.
		const full = (pdgj.code as string).split("\n");
		let start = 0;
		while (start < full.length && full[start]!.trim() === "") start += 1;
		while (start < full.length && /^\s*\/\/\s*(?:WARNING|\[rz-ghidra\])/.test(full[start]!)) start += 1;
		while (start < full.length && full[start]!.trim() === "") start += 1;
		const raw = full.slice(start).join("\n");
		const decompile = formatDecompile(pdgj, MAIN, context);
		const expectedIndent = raw.split("\n").filter((line) => line.startsWith("    ")).length;
		expect(expectedIndent).toBeGreaterThan(10);
		// `cleanRizinSymbols` ne touche qu'aux symboles : les lignes indentées
		// le restent, et le nombre de lignes ne bouge pas.
		// L'histogramme d'indentation doit être celui du code de rz-ghidra
		// (les lignes d'avertissement retirées sont toutes à la colonne 0).
		const histogram = (text: string): Array<[number, number]> => {
			const counts = new Map<number, number>();
			for (const line of text.split("\n")) {
				const indent = line.length - line.trimStart().length;
				counts.set(indent, (counts.get(indent) ?? 0) + 1);
			}
			return [...counts.entries()].sort((left, right) => left[0] - right[0]);
		};
		const rawIndent = histogram(raw).filter(([indent]) => indent > 0);
		const serviceIndent = histogram(decompile.code).filter(([indent]) => indent > 0);
		expect(serviceIndent).toEqual(rawIndent);
		const indented = decompile.code.split("\n").filter((line) => /^\s{4}/.test(line)).length;
		expect(indented).toBeGreaterThanOrEqual(expectedIndent - 0);
		expect(decompile.lines.length).toBe(decompile.code.split("\n").length);
	});

	test("sur les fixtures réelles, seuls les jetons de la table sortent", () => {
		const allowed = new Set([
			"c.keyword",
			"c.type",
			"c.function",
			"c.function_parameter",
			"c.variable",
			"c.constant",
			"c.comment",
			"c.string_literal",
		]);
		const decompile = formatDecompile(pdgj, MAIN, context);
		for (const span of decompile.spans ?? []) expect(allowed.has(span.token)).toBe(true);
	});
});

describe("noms de chaînes : str.X → str_X", () => {
	test("opérandes, jetons et C", () => {
		const op = { offset: 0x404d10, type: "lea", bytes: "488d", opcode: "lea rax, str.COLORTERM", disasm: "lea rax, str.COLORTERM" };
		const disasm = formatDisassembly({ ops: [op] }, MAIN, "main", context);
		expect(disasm.instructions[0]!.operands).toBe("rax, str_COLORTERM");
		expect(disasm.instructions[0]!.tokens!.map((token) => token.text).join("")).not.toContain("str.");
		// Une chaîne désignée par son adresse suit la même règle.
		const byAddress = formatDisassembly(
			{ ops: [{ offset: 0x404d10, type: "lea", disasm: "lea rdi, str.0004199a6" }] },
			MAIN,
			"main",
			context,
		);
		expect(byAddress.instructions[0]!.operands).toBe("rdi, str_4199a6");
		// Dans le C aussi.
		const decompile = formatDecompile({ code: 's = "x" + str.COLORTERM;\n', annotations: [] }, MAIN, context);
		expect(decompile.code).toContain("str_COLORTERM");
		expect(decompile.code).not.toContain("str.COLORTERM");
	});
});

describe("préchargement à l'import (avenant 1)", () => {
	test("queued → analyzing → ready, cache de lecture écrit, index servis sans moteur", async () => {
		const harness = makeHarness({ fake: "succeeding" });
		const fakeRizin = `${harness.dir}/rizin-preload`;
		const script = `#!/usr/bin/env bash
for dernier in "$@"; do :; done
printf "%s" "$$" > "\${dernier}.pid"
printf '\\0'
while IFS= read -r line; do
  case "$line" in
    ij) printf '%s\\0' '{"core":{"file":"b","size":32},"bin":{"baddr":4194304}}' ;;
    aa|aaa|Po*|Ps*|afn*|CC*) printf 'ok\\0' ;;
    drpj) printf '%s\\0' '{"alias_info":[],"reg_info":[{"name":"rax"}]}' ;;
    arj) printf '%s\\0' '{"rax":0,"rip":0}' ;;
    aflj) printf '%s\\0' '[{"offset":4195088,"name":"main","size":48}]' ;;
    izj) printf '%s\\0' '[{"vaddr":4195016,"string":"BONJOUR","size":7,"section":".dynstr","type":"ascii"}]' ;;
    axlj) printf '%s\\0' '[]' ;;
    *) printf '\\0' ;;
  esac
done
`;
		writeFileSync(fakeRizin, script);
		const { chmodSync } = await import("node:fs");
		chmodSync(fakeRizin, 0o755);
		process.env.UV_RIZIN_BINARY = fakeRizin;

		const { UltravioletService } = await import("../src/service");
		const service = new UltravioletService({
		...fakeRizinWiring(),
			revngBin: harness.engine.paths.succeeding,
			analysisTimeoutMs: 30_000,
			projectsDir: harness.projectsDir,
			cacheDir: harness.cacheDir,
			stateFile: harness.stateFile,
		});
		try {
			// ELF64 PIE minimal : la carte d'adresses doit être mesurable.
			const bytes = new Uint8Array(0x400);
			const view = new DataView(bytes.buffer);
			bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
			view.setUint16(16, 3, true);
			view.setBigUint64(0x20, 0x40n, true);
			view.setUint16(0x36, 56, true);
			view.setUint16(0x38, 1, true);
			view.setUint32(0x40, 1, true);
			view.setBigUint64(0x40 + 0x28, 0x400n, true);
			const created = (await (await service.create(uploadRequest(bytes, "p.bin", "rizin"))).json()) as {
				id: string;
				status: string;
			};
			expect(["queued", "analyzing"]).toContain(created.status);
			await waitFor(async () => {
				const body = (await (await service.get(created.id)).text()) as string;
				return ["ready", "failed"].includes((JSON.parse(body) as { status: string }).status);
			}, 30_000);
			const ready = (await (await service.get(created.id)).json()) as { status: string; engine: string };
			expect(ready.status).toBe("ready");
			expect(ready.engine).toBe("rizin");

			// Cache de lecture sur le volume.
			const cache = `${harness.projectsDir}/${created.id}/read-cache.json`;
			expect(existsSync(cache)).toBe(true);
			const parsed = (await Bun.file(cache).json()) as {
				functions: Array<{ address: string }>;
				strings: Array<{ value: string }>;
				registers: string[];
			};
			expect(parsed.functions).toHaveLength(1);
			expect(parsed.functions[0]!.address).toBe("0x400310");
			expect(parsed.strings[0]!.value).toBe("BONJOUR");
			expect(parsed.registers).toContain("rax");

			// Index servis depuis le cache : le processus est arrêté, ils répondent.
			await service.closeProjectEngine(created.id);
			await service.open(created.id);
			const functions = (await (await service.indexFunctions()).json()) as { functions: unknown[]; engine: string };
			expect(functions.engine).toBe("rizin");
			expect(functions.functions).toHaveLength(1);
			const strings = (await (await service.indexStrings()).json()) as { strings: Array<{ value: string }> };
			expect(strings.strings[0]!.value).toBe("BONJOUR");
		} finally {
			await service.shutdown().catch(() => undefined);
			rmSync(harness.dir, { recursive: true, force: true });
		}
	}, 60_000);
});
