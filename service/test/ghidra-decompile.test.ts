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
import {
	appliedMemberValue,
	ghidraDecompile,
	ghidraEditState,
	ghidraTypeEntries,
	mergeFunctionSnapshot,
	parseGhidraModel,
} from "../src/engines/ghidra-model";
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
	modelVersion: 10,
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
	xrefs: [],
	disasm: [],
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

// ---------------------------------------------------------------------------
// `uv-ghidra-color-full-1` : la nature d'un jeton vient de **Ghidra**
// (`getSyntaxType`), plus d'une heuristique textuelle. Les jetons sans adresse
// (signature, déclarations) sont désormais conservés : ce sont eux qu'on colore
// et qu'on cible pour Change type.
// ---------------------------------------------------------------------------
describe("nature Ghidra des jetons (`syntax`)", () => {
	/** C minimal : signature + déclarations, jetons **sans adresse**. */
	const SYNTAX_CODE = [
		"void FUN_00106e80(void)",
		"{",
		"  char cVar1;",
		"  undefined *puVar2;",
		"  cVar1 = '\\0';",
		"  puVar2 = (undefined *)0x30U;",
		"}",
	].join("\n");
	const SYNTAX_MODEL = {
		modelVersion: 10,
		program: "ls",
		imageBase: "0x100000",
		format: "Executable and Linking Format (ELF)",
		functions: [
			{
				entry: "00106e80",
				name: "FUN_00106e80",
				size: 32,
				c: SYNTAX_CODE,
				params: [{ name: "param_1", type: "int" }],
				locals: [{ name: "cVar1", type: "char", size: 1 }],
				// `char` en déclaration : **aucune adresse**, nature Ghidra `type`.
				tokens: [
					{ text: "void", line: 1, syntax: "type" },
					{ text: "FUN_00106e80", line: 1, syntax: "function" },
					{ text: "(", line: 1, syntax: "punctuation" },
					{ text: "void", line: 1, syntax: "type" },
					{ text: "char", line: 3, syntax: "type" },
					{ text: "cVar1", line: 3, syntax: "variable" },
					{ text: ";", line: 3, syntax: "punctuation" },
					{ text: "undefined", line: 4, syntax: "type" },
					{ text: "*", line: 4, syntax: "operator" },
					{ text: "cVar1", line: 5, syntax: "variable" },
					{ text: "=", line: 5, syntax: "operator" },
					{ text: "'\\0'", line: 5, syntax: "variable" },
					{ text: ";", line: 5, syntax: "punctuation" },
					{ text: "0x30U", line: 6, syntax: "variable" },
				],
			},
		],
		imports: [],
		exports: [],
		segments: [],
		names: [],
		strings: [],
	};
	const syntaxMap: AddressMap = {
		delta: 0x300000,
		base: 0x400000,
		format: "elf",
		toCanonical: (address) => address + 0x300000,
		toEngine: (address) => address - 0x300000,
		toFileOffset: () => null,
		toCanonicalFromOffset: () => null,
	};
	const syntaxModel = parseGhidraModel(JSON.stringify(SYNTAX_MODEL))!;
	const result = ghidraDecompile(syntaxModel, syntaxMap, "/function/0x406e80:Code_x86_64")!;
	const spanOf = (text: string) =>
		result.spans.find((span) => result.code.split("\n")[span.line]!.slice(span.start, span.end) === text);

	test("un jeton sans adresse est conservé et coloré `c.type`", () => {
		// `char` en déclaration : pas d'adresse, mais une nature Ghidra.
		const span = result.spans.find(
			(s) => result.code.split("\n")[s.line]!.slice(s.start, s.end) === "char" && s.line === 2,
		);
		expect(span).toBeDefined();
		expect(span!.token).toBe("c.type");
	});

	test("un littéral caractère sort en `c.constant`, jamais `c.variable`", () => {
		expect(spanOf("'\\0'")!.token).toBe("c.constant");
	});

	test("un littéral numérique sort aussi en `c.constant`", () => {
		expect(spanOf("0x30U")!.token).toBe("c.constant");
	});

	test("le nom d'une locale dans sa déclaration porte sa cible d'édition", () => {
		const span = result.spans.find(
			(s) => result.code.split("\n")[s.line]!.slice(s.start, s.end) === "cVar1" && s.line === 2,
		);
		expect(span).toBeDefined();
		expect(span!.target).toBe("/function/0x406e80/local/cVar1");
	});

	test("aucun span sans adresse n'alimente `lines[].addresses`", () => {
		// Aucun jeton de ce modèle n'a d'adresse : la liste reste vide partout.
		expect(result.lines.every((line) => line.addresses.length === 0)).toBe(true);
		expect(result.spans.length).toBeGreaterThan(10);
	});

	test("invariant : chaque span découpe exactement son texte, ligne 0-based", () => {
		const lines = result.code.split("\n");
		for (const span of result.spans) {
			expect(lines[span.line]!.slice(span.start, span.end)).not.toBe("");
		}
	});
});

// ---------------------------------------------------------------------------
// `uv-ghidra-highvars-1` : les variables du **décompilateur** (`cVar1`,
// `pcVar6`…) n'existent pas dans la base de la fonction ; sans cible, le clic
// droit ne propose ni Rename ni Change type. Elles prennent le même schéma
// `/function/0x…/local/<nom>` que les locales de pile, que l'interface accepte.
// ---------------------------------------------------------------------------
describe("cibles des variables du décompilateur", () => {
	const HV_CODE = [
		"undefined4 FUN_00106e80(void)",
		"{",
		"  char cVar1;",
		"  char *pcVar6;",
		"  cVar1 = '\\0';",
		"  pcVar6 = (char *)0x30U;",
		"  return 0;",
		"}",
	].join("\n");
	const HV_MODEL = {
		modelVersion: 10,
		program: "ls",
		imageBase: "0x100000",
		functions: [
			{
				entry: "00106e80",
				name: "FUN_00106e80",
				size: 64,
				c: HV_CODE,
				params: [],
				locals: [{ name: "local_40", type: "undefined4", size: 4 }],
				highvars: [
					{ name: "cVar1", type: "char", size: 1, param: false },
					{ name: "pcVar6", type: "char *", size: 8, param: false },
					{ name: "param_1", type: "int", size: 4, param: true },
				],
				tokens: [
					{ text: "undefined4", line: 1, syntax: "type" },
					{ text: "FUN_00106e80", line: 1, syntax: "function" },
					{ text: "char", line: 3, syntax: "type" },
					{ text: "cVar1", line: 3, syntax: "variable" },
					{ text: "char", line: 4, syntax: "type" },
					{ text: "pcVar6", line: 4, syntax: "variable" },
					{ text: "cVar1", line: 5, syntax: "variable" },
					{ text: "0x30U", line: 6, syntax: "variable" },
				],
			},
		],
		imports: [],
		exports: [],
		segments: [],
		names: [],
		strings: [],
	};
	const hvMap: AddressMap = {
		delta: 0x300000,
		base: 0x400000,
		format: "elf",
		toCanonical: (address) => address + 0x300000,
		toEngine: (address) => address - 0x300000,
		toFileOffset: () => null,
		toCanonicalFromOffset: () => null,
	};
	const hvModel = parseGhidraModel(JSON.stringify(HV_MODEL))!;
	const hv = ghidraDecompile(hvModel, hvMap, "/function/0x406e80:Code_x86_64")!;
	const at = (text: string, line: number) =>
		hv.spans.find((s) => hv.code.split("\n")[s.line]!.slice(s.start, s.end) === text && s.line === line);

	test("le nom d'une variable du décompilateur en déclaration porte sa cible", () => {
		expect(at("cVar1", 2)?.target).toBe("/function/0x406e80/local/cVar1");
	});

	test("elle porte aussi sa cible dans le corps de la fonction", () => {
		expect(at("pcVar6", 3)?.target).toBe("/function/0x406e80/local/pcVar6");
		expect(at("cVar1", 4)?.target).toBe("/function/0x406e80/local/cVar1");
	});

	test("un type ou un littéral ne reçoit jamais de cible", () => {
		expect(at("char", 2)?.target).toBeUndefined();
		expect(at("0x30U", 5)?.target).toBeUndefined();
	});

	test("aucune adresse inventée : `lines[].addresses` reste vide sans adresse", () => {
		expect(hv.lines.every((line) => line.addresses.length === 0)).toBe(true);
	});
});

// ---------------------------------------------------------------------------
// `uv-ghidra-edit-tokens-1` : l'instantané écrit par `ApplyEdit` doit remplacer
// **tous** les champs de la fonction, jetons compris. Sinon, après une édition,
// les anciens jetons ne se retrouvent plus dans le nouveau C : la fonction perd
// sa coloration et toutes ses cibles (régression de la PR #7).
// ---------------------------------------------------------------------------
describe("instantané d'édition (`mergeFunctionSnapshot`)", () => {
	const OLD_CODE = ["undefined4 fn(int cVar1)", "{", "  cVar1 = '\\0';", "  return 0;", "}"].join("\n");
	const NEW_CODE = ["undefined4 fn(int ch)", "{", "  ch = '\\0';", "  return 0;", "}"].join("\n");
	const baseModel = () => ({
		modelVersion: 10,
		program: "ls",
		imageBase: "0x100000",
		functions: [
			{
				entry: "00106e80",
				name: "fn",
				size: 32,
				c: OLD_CODE,
				params: [{ name: "cVar1", type: "int" }],
				locals: [],
				highvars: [],
				tokens: [
					{ text: "undefined4", line: 1, syntax: "type" },
					{ text: "fn", line: 1, syntax: "function" },
					{ text: "cVar1", line: 1, syntax: "parameter" },
					{ text: "cVar1", line: 3, syntax: "variable" },
					{ text: "'\\0'", line: 3, syntax: "variable" },
				],
			},
		],
		imports: [],
		exports: [],
		segments: [],
		names: [],
		strings: [],
	});
	const ovMap: AddressMap = {
		delta: 0x300000,
		base: 0x400000,
		format: "elf",
		toCanonical: (address) => address + 0x300000,
		toEngine: (address) => address - 0x300000,
		toFileOffset: () => null,
		toCanonicalFromOffset: () => null,
	};
	const snapshot = {
		name: "fn",
		signature: "undefined4 fn(int ch)",
		params: [{ name: "ch", type: "int" }],
		locals: [],
		highvars: [{ name: "ch", type: "int", size: 4, param: true }],
		tokens: [
			{ text: "undefined4", line: 1, syntax: "type" },
			{ text: "fn", line: 1, syntax: "function" },
			{ text: "ch", line: 1, syntax: "parameter" },
			{ text: "ch", line: 3, syntax: "variable" },
			{ text: "'\\0'", line: 3, syntax: "variable" },
		],
		warnings: [],
		c: NEW_CODE,
	};

	test("après fusion, la fonction garde tous ses spans et la nouvelle cible", () => {
		const raw = baseModel();
		expect(mergeFunctionSnapshot(raw.functions as unknown as Array<Record<string, unknown>>, "00106e80", snapshot)).toBe(true);
		const merged = parseGhidraModel(JSON.stringify(raw))!;
		const result = ghidraDecompile(merged, ovMap, "/function/0x406e80:Code_x86_64")!;
		expect(result.code).toBe(NEW_CODE);
		expect(result.spans.length).toBe(5);
		const lines = result.code.split("\n");
		const chSpans = result.spans.filter((s) => lines[s.line]!.slice(s.start, s.end) === "ch");
		expect(chSpans.length).toBe(2);
		// `ch` est un **paramètre** : ses deux occurrences (signature et corps)
		// portent la cible par index, plus précise que `/local/ch`.
		expect(chSpans.every((span) => span.target === "/function/0x406e80/param/0")).toBe(true);
	});

	test("sans jetons dans l'instantané, les spans s'effondrent : c'est la régression", () => {
		const raw = baseModel();
		// Ancien comportement : `c` et les noms changent, pas les jetons.
		mergeFunctionSnapshot(raw.functions as unknown as Array<Record<string, unknown>>, "00106e80", {
			...snapshot,
			tokens: [],
		});
		const merged = parseGhidraModel(JSON.stringify(raw))!;
		const result = ghidraDecompile(merged, ovMap, "/function/0x406e80:Code_x86_64")!;
		expect(result.spans.length).toBe(0);
	});
});

// ---------------------------------------------------------------------------
// Point 4 du bloc : la valeur **journalisée** doit être celle que Ghidra a
// réellement appliquée, sinon l'`undo` refuse (`const char *` → `char *`).
// ---------------------------------------------------------------------------
describe("valeur réellement appliquée (`appliedMemberValue`)", () => {
	const snapshot = {
		name: "fn",
		params: [{ name: "ch", type: "char" }],
		locals: [{ name: "local_40", type: "long", size: 8 }],
		highvars: [{ name: "pcVar7", type: "char *", size: 8, param: false }],
		tokens: [],
		c: "",
	};
	const target = "/function/0x406e80:Code_x86_64";

	test("le type renvoyé est celui de l'instantané, pas celui demandé", () => {
		expect(appliedMemberValue(snapshot, `${target}/local/pcVar7`, "retype")).toBe("char *");
	});

	test("un paramètre donne son nom après rename", () => {
		expect(appliedMemberValue(snapshot, `${target}/param/0`, "rename")).toBe("ch");
	});

	test("une locale de pile donne son type", () => {
		expect(appliedMemberValue(snapshot, `${target}/local/local_40`, "retype")).toBe("long");
	});

	test("une cible inconnue ne ment pas : null", () => {
		expect(appliedMemberValue(snapshot, `${target}/local/absent`, "retype")).toBeNull();
	});
});

// ---------------------------------------------------------------------------
// `uv-ghidra-contract-fix` : `/api/uv/types` doit rendre des `TypeEntry`
// (`{ name, kind }`), pas des chaînes — sinon l'éditeur de type plante
// (`name.toLowerCase` sur `undefined`).
// ---------------------------------------------------------------------------
describe("types et état d'édition ghidra", () => {
	test("`ghidraTypeEntries` rend des `TypeEntry` triés, primitifs reconnus", () => {
		const entries = ghidraTypeEntries(["size_t", "char", "_IO_FILE *", "char[1536]", "char"]);
		expect(entries.every((entry) => typeof entry.name === "string" && typeof entry.kind === "string")).toBe(true);
		// Trié comme rizin (`localeCompare`), sans doublon (`char` apparaissait deux fois).
		expect(entries).toHaveLength(4);
		const names = entries.map((entry) => entry.name);
		expect([...names].sort((left, right) => left.localeCompare(right))).toEqual(names);
		expect(entries.find((entry) => entry.name === "char")!.kind).toBe("primitive");
		expect(entries.find((entry) => entry.name === "size_t")!.kind).toBe("primitive");
		// Nom non primitif : `typedef` comme rizin, jamais un `struct` inventé.
		expect(entries.find((entry) => entry.name === "_IO_FILE *")!.kind).toBe("typedef");
		expect(entries.find((entry) => entry.name === "char[1536]")!.kind).toBe("typedef");
	});

	test("aucune taille inventée", () => {
		expect(ghidraTypeEntries(["char"]).every((entry) => entry.size === undefined)).toBe(true);
	});

	test("`ghidraEditState` expose canUndo/canRedo et l'ordre du contrat", () => {
		const entry = (id: string) => ({ id, action: "rename" as const, target: "/x", label: id, before: "a", after: "b", at: "" });
		const state = ghidraEditState({ undo: [entry("1"), entry("2")], redo: [entry("3"), entry("4")] });
		expect(state.canUndo).toBe(true);
		expect(state.canRedo).toBe(true);
		expect((state.undo as Array<{ id: string }>).map((item) => item.id)).toEqual(["1", "2"]);
		// `redo` : le prochain rétablissement en dernier.
		expect((state.redo as Array<{ id: string }>).map((item) => item.id)).toEqual(["4", "3"]);
	});

	test("journal vide : ni undo ni redo", () => {
		const state = ghidraEditState({ undo: [], redo: [] });
		expect(state.canUndo).toBe(false);
		expect(state.canRedo).toBe(false);
	});
});

// ---------------------------------------------------------------------------
// `uv-ghidra-edits-s2a` : type de retour (`/function/0x…/return`).
// ---------------------------------------------------------------------------
describe("type de retour", () => {
	const MODEL_RET = {
		modelVersion: 10,
		program: "ls",
		imageBase: "0x100000",
		functions: [
			{
				entry: "00106e80",
				name: "FUN_00106e80",
				size: 0x40,
				c: "void FUN_00106e80(void)\n{\n  return;\n}",
				signature: "void FUN_00106e80(void)",
				returnType: "void",
				params: [],
				locals: [],
				highvars: [],
				tokens: [
					{ text: "void", line: 1, syntax: "type" },
					{ text: "FUN_00106e80", line: 1, syntax: "function" },
				],
			},
		],
		imports: [],
		exports: [],
		segments: [],
		names: [],
		strings: [],
	};
	const retMap: AddressMap = {
		delta: 0x300000,
		base: 0x400000,
		format: "elf",
		toCanonical: (address) => address + 0x300000,
		toEngine: (address) => address - 0x300000,
		toFileOffset: () => null,
		toCanonicalFromOffset: () => null,
	};

	test("`returnType` est lu dans le modèle", () => {
		const parsed = parseGhidraModel(JSON.stringify(MODEL_RET))!;
		expect(parsed.functions[0]!.returnType).toBe("void");
	});

	test("l'instantané remplace le type de retour", () => {
		const raw = JSON.parse(JSON.stringify(MODEL_RET)) as { functions: Array<Record<string, unknown>> };
		const merged = mergeFunctionSnapshot(raw.functions, "00106e80", {
			name: "FUN_00106e80",
			params: [],
			locals: [],
			highvars: [],
			returnType: "int",
			tokens: [],
			c: "int FUN_00106e80(void)\n{\n  return 0;\n}",
		});
		expect(merged).toBe(true);
		const parsed = parseGhidraModel(JSON.stringify(raw))!;
		expect(parsed.functions[0]!.returnType).toBe("int");
	});

	test("`appliedMemberValue` lit le type de retour appliqué", () => {
		const snapshot = {
			name: "FUN_00106e80",
			params: [],
			locals: [],
			highvars: [],
			returnType: "char *",
			tokens: [],
			c: "",
		};
		expect(appliedMemberValue(snapshot, "/function/0x406e80:Code_x86_64/return", "retype")).toBe("char *");
	});

	test("un instantané sans type de retour ne prétend rien", () => {
		const snapshot = { name: "f", params: [], locals: [], highvars: [], tokens: [], c: "" };
		expect(appliedMemberValue(snapshot, "/function/0x406e80:Code_x86_64/return", "retype")).toBeNull();
	});
});

// ---------------------------------------------------------------------------
// `uv-ghidra-edits-s2b` (ajout) : le jeton du **type de retour** de la signature
// doit porter la cible `/function/0x…/return`, sinon le menu « Change return
// type… » ne peut pas s'ouvrir sur un vrai binaire.
// ---------------------------------------------------------------------------
describe("cible du type de retour dans la signature", () => {
	const MODEL_RET_TOKEN = {
		modelVersion: 10,
		program: "ls",
		imageBase: "0x100000",
		functions: [
			{
				entry: "00106e80",
				name: "FUN_00106e80",
				size: 0x40,
				c: "char *FUN_00106e80(void)\n{\n  return 0;\n}",
				returnType: "char *",
				params: [],
				locals: [],
				highvars: [],
				tokens: [
					{ text: "char", line: 1, syntax: "type", returnType: true },
					{ text: "*", line: 1, syntax: "operator", returnType: true },
					{ text: "FUN_00106e80", line: 1, syntax: "function" },
					{ text: "(", line: 1, syntax: "punctuation" },
				],
			},
		],
		imports: [],
		exports: [],
		segments: [],
		names: [],
		strings: [],
	};
	const retMap2: AddressMap = {
		delta: 0x300000,
		base: 0x400000,
		format: "elf",
		toCanonical: (address) => address + 0x300000,
		toEngine: (address) => address - 0x300000,
		toFileOffset: () => null,
		toCanonicalFromOffset: () => null,
	};
	const parsed = parseGhidraModel(JSON.stringify(MODEL_RET_TOKEN))!;
	const result = ghidraDecompile(parsed, retMap2, "/function/0x406e80:Code_x86_64")!;
	const onSignature = result.spans.filter((span) => span.line === 0);
	const textOf = (span: { line: number; start: number; end: number }) =>
		result.code.split("\n")[span.line]!.slice(span.start, span.end);

	test("le type de retour porte la cible /return, y compris un type composé", () => {
		const typeSpan = onSignature.find((span) => textOf(span) === "char")!;
		const starSpan = onSignature.find((span) => textOf(span) === "*")!;
		expect(typeSpan.target).toBe("/function/0x406e80/return");
		expect(starSpan.target).toBe("/function/0x406e80/return");
	});

	test("le nom de la fonction garde sa cible de fonction, pas /return", () => {
		const nameSpan = onSignature.find((span) => textOf(span) === "FUN_00106e80")!;
		expect(nameSpan.target).toBe("/function/0x406e80:Code_x86_64");
	});

	test("aucun span non aligné après l'ajout de la cible", () => {
		const lines = result.code.split("\n");
		expect(result.spans.every((span) => lines[span.line]!.slice(span.start, span.end).length > 0)).toBe(true);
	});
});

// ---------------------------------------------------------------------------
// `uv-ghidra-global-targets` : un jeton qui référence une donnée globale porte
// la cible `/global/0x<adresse service>`, sinon rename/retype livrés en S2b sont
// inatteignables depuis le C.
// ---------------------------------------------------------------------------
describe("cible des données globales dans le C", () => {
	const parsedGlobal = parseGhidraModel(
		JSON.stringify({
			modelVersion: 10,
			program: "ls",
			imageBase: "0x100000",
			functions: [
				{
					// `001044aa` (Ghidra) → `0x4044aa` (service) : delta +0x300000.
					entry: "001044aa",
					name: "usage",
					size: 0x40,
					c: "void usage(int status)\n{\n  fflush(stdout);\n}",
					returnType: "void",
					params: [{ index: 0, name: "status", type: "int" }],
					locals: [],
					highvars: [],
					tokens: [
						{ text: "void", line: 1, syntax: "type", returnType: true },
						{ text: "usage", line: 1, syntax: "function" },
						{ text: "fflush", line: 3, address: "00104220", syntax: "function" },
						{ text: "stdout", line: 3, address: "001044aa", syntax: "variable", global: "00127288" },
						{ text: "status", line: 3, syntax: "variable" },
					],
				},
			],
			imports: [],
			exports: [],
			segments: [],
			names: [],
			globals: [{ address: "00127288", name: "stdout", type: "FILE *", size: 8 }],
			strings: [],
		}),
	)!;
	const globalMap: AddressMap = {
		delta: 0x300000,
		base: 0x400000,
		format: "elf",
		toCanonical: (address) => address + 0x300000,
		toEngine: (address) => address - 0x300000,
		toFileOffset: () => null,
		toCanonicalFromOffset: () => null,
	};
	const result = ghidraDecompile(parsedGlobal, globalMap, "/function/0x4044aa:Code_x86_64")!;
	const codeLines = result.code.split("\n");
	const spanOf = (text: string) =>
		result.spans.find(
			(span) => codeLines[span.line]!.slice(span.start, span.end) === text,
		);

	test("`stdout` porte /global/0x427288 (adresse rebasée)", () => {
		expect(spanOf("stdout")?.target).toBe("/global/0x427288");
	});

	test("une locale et un paramètre gardent leur cible, pas /global", () => {
		expect(spanOf("status")?.target ?? null).not.toBe("/global/0x427288");
	});

	test("aucun span non aligné", () => {
		expect(
			result.spans.every((span) => codeLines[span.line]!.slice(span.start, span.end).length > 0),
		).toBe(true);
	});
});
