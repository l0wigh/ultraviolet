/**
 * Parties B et C — coloration C complète et cibles d'édition param/local
 * (bloc `uv-ghidra-color-1`).
 *
 * L'interface colore les spans par `data-token` (`c.string_literal`,
 * `c.comment`, `c.function_parameter`, `c.operator`, `c.field`…) et déclenche
 * rename/retype sur un span qui porte une `target` : sans ces types ni ces
 * cibles, la vue C de Ghidra reste grise et non éditable.
 */
import { describe, expect, test } from "bun:test";
import { ghidraDecompile, parseGhidraModel } from "../src/engines/ghidra-model";
import type { AddressMap } from "../src/engines/address-map";

/** C réel : commentaire, chaîne, paramètres, locale, opérateurs, appel. */
const CODE = [
	"undefined4 fn_a(int param_1,char *param_2)",
	"{",
	"  /* note de decompilation */",
	"  int local_10;",
	'  puts("hello world");',
	"  local_10 = param_1 + 2;",
	"  return local_10;",
	"}",
].join("\n");

/** Chaque jeton porte une adresse d'instruction (sinon pas de span). */
const TOKENS = [
	// L'ordre suit celui du C : `ghidraDecompile` replace les jetons en avançant
	// dans le code (une colonne fausse ne peut pas produire un span).
	{ text: "undefined4", line: 1, col: 0, address: "00100000" },
	{ text: "fn_a", line: 1, col: 11, address: "00100000" },
	{ text: "int", line: 1, col: 16, address: "00100000" },
	{ text: "param_1", line: 1, col: 20, address: "00100000" },
	{ text: "char", line: 1, col: 29, address: "00100000" },
	{ text: "param_2", line: 1, col: 34, address: "00100000" },
	{ text: "/* note de decompilation */", line: 3, col: 2, address: "00100001" },
	{ text: "int", line: 4, col: 2, address: "00100002" },
	{ text: "local_10", line: 4, col: 6, address: "00100002" },
	{ text: "puts", line: 5, col: 2, address: "00100003" },
	{ text: '"hello world"', line: 5, col: 7, address: "00100003" },
	{ text: "local_10", line: 6, col: 2, address: "00100004" },
	{ text: "=", line: 6, col: 11, address: "00100004" },
	{ text: "param_1", line: 6, col: 13, address: "00100004" },
	{ text: "+", line: 6, col: 21, address: "00100004" },
	{ text: "2", line: 6, col: 23, address: "00100004" },
	{ text: "local_10", line: 7, col: 9, address: "00100005" },
];

const MODEL = {
	program: "sample",
	modelVersion: 2,
	imageBase: "0x100000",
	functions: [
		{
			entry: "00100000",
			name: "fn_a",
			size: 64,
			signature: "undefined4 fn_a(int, char *)",
			c: CODE,
			tokens: TOKENS,
			params: [
				{ name: "param_1", type: "int" },
				{ name: "param_2", type: "char *" },
			],
			locals: [
				{ name: "local_10", type: "int", size: 4 },
				{ name: "local_20", type: "undefined8", size: 8 },
			],
		},
		{
			entry: "00100040",
			name: "puts",
			size: 16,
			signature: "int puts(char *)",
			c: "int puts(char *s){}",
			tokens: [],
			params: [],
			locals: [],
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
const decompile = ghidraDecompile(model, map, "/function/0x400000:Code_x86_64")!;

/**
 * Texte réel du span, découpé dans le C. **`spans[].line` est 0-based** (contrat
 * `RzDecompile` : l'UI compare `span.line === index` sur `code.split("\n")`),
 * alors que le script Ghidra fournit des lignes 1-based — d'où le bug corrigé ici.
 */
const CODE_LINES = CODE.split("\n");
const textOf = (span: { line: number; start: number; end: number }): string =>
	CODE_LINES[span.line]!.slice(span.start, span.end);

describe("coloration C ghidra (partie B)", () => {
	test("invariant : `spans[].line` est 0-based, chaque span découpe un texte non vide", () => {
		expect(decompile.spans.length).toBeGreaterThan(10);
		for (const span of decompile.spans) {
			expect(span.line).toBeGreaterThanOrEqual(0);
			expect(span.line).toBeLessThan(CODE_LINES.length);
			const text = CODE_LINES[span.line]!.slice(span.start, span.end);
			expect(text).not.toBe("");
			// Le span ne doit pas chevaucher la fin de la ligne (décalage +1).
			expect(text.length).toBe(span.end - span.start);
		}
	});

	test("chaque span découpe bien le texte annoncé", () => {
		expect(decompile.spans.length).toBeGreaterThan(10);
		for (const span of decompile.spans) {
			expect(textOf(span).length).toBe(span.end - span.start);
		}
	});

	test("littéral chaîne classé `c.string_literal`", () => {
		const span = decompile.spans.find((entry) => textOf(entry) === '"hello world"');
		expect(span).toBeDefined();
		expect(span!.token).toBe("c.string_literal");
	});

	test("commentaire classé `c.comment`", () => {
		const span = decompile.spans.find((entry) => textOf(entry).startsWith("/*"));
		expect(span).toBeDefined();
		expect(span!.token).toBe("c.comment");
	});

	test("paramètre classé `c.function_parameter`", () => {
		const spans = decompile.spans.filter((entry) => textOf(entry) === "param_1");
		expect(spans.length).toBeGreaterThan(0);
		for (const span of spans) expect(span.token).toBe("c.function_parameter");
	});

	test("opérateur classé `c.operator`", () => {
		const span = decompile.spans.find((entry) => textOf(entry) === "=");
		expect(span).toBeDefined();
		expect(span!.token).toBe("c.operator");
	});

	test("constante numérique classée `c.constant`", () => {
		const span = decompile.spans.find((entry) => textOf(entry) === "2");
		expect(span).toBeDefined();
		expect(span!.token).toBe("c.constant");
	});

	test("appel classé `c.function`", () => {
		const span = decompile.spans.find((entry) => textOf(entry) === "puts");
		expect(span).toBeDefined();
		expect(span!.token).toBe("c.function");
	});
});

describe("cibles d'édition param/local (partie C)", () => {
	test("un paramètre porte `/function/…/param/<index>`", () => {
		const span = decompile.spans.find((entry) => textOf(entry) === "param_2");
		expect(span).toBeDefined();
		expect(span!.target).toBe("/function/0x400000/param/1");
	});

	test("le premier paramètre porte l'index 0", () => {
		const span = decompile.spans.find((entry) => textOf(entry) === "param_1" && entry.token === "c.function_parameter");
		expect(span).toBeDefined();
		expect(span!.target).toBe("/function/0x400000/param/0");
	});

	test("une variable locale porte `/function/…/local/<nom>`", () => {
		const spans = decompile.spans.filter((entry) => textOf(entry) === "local_10");
		expect(spans.length).toBeGreaterThan(0);
		for (const span of spans) expect(span!.target).toBe("/function/0x400000/local/local_10");
	});

	test("aucune cible inventée sur un type ou un opérateur", () => {
		for (const span of decompile.spans) {
			const text = textOf(span);
			if (["int", "char", "undefined4", "=", "+"].includes(text)) {
				expect(span.target).toBeUndefined();
			}
		}
	});
});
