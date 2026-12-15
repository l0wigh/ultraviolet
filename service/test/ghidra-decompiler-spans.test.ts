/**
 * G8 — `spans[].id` (`t<index>` dans `tokens` de l'instantané, contrat §0) et logique pure de `ghidra-decompiler.ts`.
 */
import { describe, expect, test } from "bun:test";
import type { AddressMap } from "../src/engines/address-map";
import { buildEditPlan, parseOptionsRequest, parseSliceQuery, parseTokenId, replayPlan, restorePayload, sliceTokens } from "../src/engines/ghidra-decompiler";
import { ghidraDecompile, parseGhidraModel } from "../src/engines/ghidra-model";

const CODE = ["int fn_a(int param_1)", "{", "  int local_10;", "  local_10 = param_1 + 2;", "  return local_10;", "}"].join("\n");

/** Le jeton d'index 4 (`ghost`) n'est pas dans le C : il est écarté des spans mais garde son index. */
const TOKENS = [
	{ text: "int", line: 1, col: 0, address: "00100000" },
	{ text: "fn_a", line: 1, col: 4, address: "00100000" },
	{ text: "int", line: 1, col: 9, address: "00100000" },
	{ text: "param_1", line: 1, col: 13, address: "00100000" },
	{ text: "ghost_not_in_c", line: 3, col: 40, address: "00100001" },
	{ text: "int", line: 3, col: 2, address: "00100002" },
	{ text: "local_10", line: 3, col: 6, address: "00100002" },
	{ text: "local_10", line: 4, col: 2, address: "00100003" },
	{ text: "param_1", line: 4, col: 13, address: "00100003" },
];

const MODEL = {
	program: "sample",
	modelVersion: 12,
	imageBase: "0x100000",
	functions: [
		{
			entry: "00100000",
			name: "fn_a",
			size: 64,
			signature: "int fn_a(int)",
			c: CODE,
			tokens: TOKENS,
			params: [{ name: "param_1", type: "int" }],
			locals: [{ name: "local_10", type: "int", size: 4 }],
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

describe("spans[].id", () => {
	const decompile = ghidraDecompile(parseGhidraModel(JSON.stringify(MODEL))!, map, "/function/0x400000:ram")!;
	const lines = CODE.split("\n");

	test("chaque span porte `t<index>` de son jeton dans `fn.tokens`, index d'origine conservé quand un jeton est écarté", () => {
		const byId = new Map(decompile.spans.map((span) => [span.id, span]));
		expect(byId.has("t4")).toBe(false); // écarté : ne décale rien
		for (const span of decompile.spans) {
			expect(span.id).toMatch(/^t\d+$/);
			const token = TOKENS[Number.parseInt(span.id.slice(1), 10)]!;
			expect(lines[span.line]!.slice(span.start, span.end)).toBe(token.text);
		}
		expect(byId.get("t6")!.line).toBe(2);
		expect(byId.get("t7")!.line).toBe(3);
		expect(byId.get("t8")!.line).toBe(3);
	});

	test("ids uniques", () => {
		const ids = decompile.spans.map((span) => span.id);
		expect(new Set(ids).size).toBe(ids.length);
	});
});

describe("ghidra-decompiler (logique pure)", () => {
	test("parseTokenId : t0, t12 ; refus de tout le reste (pas de trim, pas de zéro de tête)", () => {
		expect([parseTokenId("t0"), parseTokenId("t12")]).toEqual([0, 12]);
		for (const bad of ["12", "t", "t-1", "t01", "T1", " t1", "t1 ", 12, null, undefined]) expect(parseTokenId(bad)).toBeNull();
	});

	test("sliceTokens : tri croissant, dédoublonné, entiers positifs seulement", () => {
		expect(sliceTokens([8, 2, 5, 5, -1, 1.5, "x"])).toEqual(["t2", "t5", "t8"]);
		expect(sliceTokens(undefined)).toEqual([]);
	});

	test("parseSliceQuery", () => {
		const ok = parseSliceQuery(new URLSearchParams({ function: "0x1", token: "t3", direction: "backward" }));
		expect(ok).toMatchObject({ ok: true, token: 3, tokenId: "t3", direction: "backward" });
		expect(parseSliceQuery(new URLSearchParams({ function: "0x1", token: "t3", direction: "up" })).ok).toBe(false);
	});

	test("parseOptionsRequest : options / reset exclusifs", () => {
		expect(parseOptionsRequest({ reset: true })).toMatchObject({ ok: true, reset: true });
		expect(parseOptionsRequest({ options: { showCasts: false } })).toMatchObject({ ok: true, options: { showCasts: false } });
		for (const bad of [{}, { options: {}, reset: true }, { reset: false }, { options: [] }, { options: { maxInstructions: 0 } }, null]) {
			expect(parseOptionsRequest(bad).ok).toBe(false);
		}
	});

	test("buildEditPlan : adresses du service → adresses Ghidra ; rien n'est construit pour une cible refusée", () => {
		const resolver = { toGhidra: (a: string) => `0x${(Number.parseInt(a, 16) - 0x300000).toString(16)}`, enclosing: () => "0x106e80", nameOf: () => null };
		const plan = buildEditPlan("convert", "/address/0x406e84/operand/1", "hex", {}, resolver);
		expect(plan).toMatchObject({ ok: true, op: "decompiler.convert", payload: { function: "0x106e80", address: "0x106e84", operandIndex: 1, format: "hex" } });
		expect(buildEditPlan("call-override", "/address/0x406e90", "int f(void)", {}, resolver)).toMatchObject({
			ok: true,
			payload: { callAddress: "0x106e90", signature: "int f(void)" },
		});
		expect(buildEditPlan("equate", "/function/0x406e80", "X", {}, resolver)).toMatchObject({ ok: false, code: "unsupported-target" });
	});

	test("replayPlan / restorePayload : undo → before, redo → after, renvoyés tels quels ; entrée illisible → null", () => {
		const entry = { action: "equate", target: "/address/0x406e88/operand/0", before: "AVANT", after: "APRES" };
		expect(replayPlan(entry, "undo")).toMatchObject({ state: "AVANT" });
		const plan = replayPlan(entry, "redo")!;
		expect(plan.state).toBe("APRES");
		expect(restorePayload(plan, { function: "0x106e80", address: "0x106e88" })).toEqual({
			function: "0x106e80",
			action: "equate",
			state: "APRES",
			address: "0x106e88",
			operandIndex: 0,
		});
		expect(replayPlan({ ...entry, before: null }, "undo")).toBeNull();
		expect(replayPlan({ ...entry, target: "/address/0x406e88/operand/-1" }, "undo")).toBeNull();
		expect(replayPlan({ ...entry, action: "rename" }, "undo")).toBeNull();
	});
});
