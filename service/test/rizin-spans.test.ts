/**
 * Spans du C : un seul par plage, disjoints et triés (bloc `rizin-9`).
 *
 * rz-ghidra émet **deux** annotations pour la même plage : une typée
 * (`type: "function_name"`, avec `offset` donc `target`) et un
 * `syntax_highlight` du même type. Converties chacune en span, elles
 * écrasaient le texte et l'interface écrivait `iVar9iVar9`.
 *
 * Fixtures réelles, deux fonctions de `ls` : `main` (1 318 lignes, 9 987
 * annotations) et `sub_404870` (42 lignes, 416 annotations).
 */
import { describe, expect, test } from "bun:test";
import { formatDecompile, resolveSpans, type RzNameContext } from "../src/engines/rizin-format";

type Packed = { code: string; annotations: Array<[string, number, number, unknown]> };

const unpack = (packed: Packed) => ({
	code: packed.code,
	annotations: packed.annotations.map(([type, start, end, extra]) =>
		type === "syntax_highlight"
			? { type, start, end, syntax_highlight: extra }
			: { type, start, end, offset: extra },
	),
});

const lsPacked = (await Bun.file(`${import.meta.dir}/fixtures/pdgj-main-full.json`).json()) as Packed;
const fnPacked = (await Bun.file(`${import.meta.dir}/fixtures/pdgj-ls-0x404870.json`).json()) as Packed;

const MAIN = "/function/0x404d10:Code_x86_64";
const context: RzNameContext = {
	nameAt: (address) => (address === 0x404d10 ? "main" : address === 0x404870 ? "sub_404870" : null),
	functionAt: (address) => (address === 0x404d10 ? MAIN : address === 0x404870 ? "/function/0x404870:Code_x86_64" : null),
};

/** Vérifie l'invariant sur un `RzDecompile` complet. */
function checkInvariant(code: string, spans: Array<{ line: number; start: number; end: number }>): {
	overlaps: number;
	empty: number;
	unsorted: number;
	duplicates: number;
	details: Array<{ line: number; previous: string; current: string }>;
} {
	const byLine = new Map<number, Array<{ start: number; end: number }>>();
	for (const span of spans) {
		const list = byLine.get(span.line) ?? [];
		list.push({ start: span.start, end: span.end });
		byLine.set(span.line, list);
	}
	const lines = code.split("\n");
	let overlaps = 0;
	let empty = 0;
	let unsorted = 0;
	let duplicates = 0;
	const details: Array<{ line: number; previous: string; current: string }> = [];
	const seen = new Set<string>();
	for (const span of spans) {
		const key = `${span.line}:${span.start}:${span.end}`;
		if (seen.has(key)) duplicates += 1;
		seen.add(key);
		if (span.end <= span.start) empty += 1;
		if (span.end > (lines[span.line] ?? "").length) empty += 1;
	}
	for (const [line, list] of byLine) {
		for (let index = 1; index < list.length; index += 1) {
			const previous = list[index - 1]!;
			const current = list[index]!;
			if (current.start < previous.end) {
				overlaps += 1;
				details.push({
					line,
					previous: `${previous.start}..${previous.end}`,
					current: `${current.start}..${current.end}`,
				});
			}
			if (current.start < previous.start) unsorted += 1;
		}
	}
	return { overlaps, empty, unsorted, duplicates, details };
}

describe("resolveSpans : règle de fusion", () => {
	test("plage identique : un seul span, celui qui porte le target", () => {
		const spans = resolveSpans([
			{ line: 0, start: 4, end: 8, token: "c.function", priority: 2 },
			{ line: 0, start: 4, end: 8, token: "c.function", priority: 3, target: MAIN },
		]);
		expect(spans).toEqual([{ line: 0, start: 4, end: 8, token: "c.function", target: MAIN }]);
	});

	test("le target est reporté même s'il vient du doublon", () => {
		const spans = resolveSpans([
			{ line: 0, start: 4, end: 8, token: "c.function", priority: 3 },
			{ line: 0, start: 4, end: 8, token: "c.function", priority: 2, target: MAIN },
		]);
		expect(spans[0]!.target).toBe(MAIN);
	});

	test("chevauchement partiel : le span déjà retenu gagne, l'autre est ignoré", () => {
		const spans = resolveSpans([
			{ line: 0, start: 0, end: 10, token: "c.comment", priority: 2 },
			{ line: 0, start: 5, end: 8, token: "c.keyword", priority: 3 },
			{ line: 0, start: 10, end: 12, token: "c.variable", priority: 3 },
		]);
		expect(spans.map((span) => `${span.start}..${span.end}`)).toEqual(["0..10", "10..12"]);
	});

	test("span vide ou hors ligne : jeté", () => {
		const spans = resolveSpans([
			{ line: 0, start: 4, end: 4, token: "c.keyword", priority: 3 },
			{ line: -1, start: 0, end: 4, token: "c.keyword", priority: 3 },
			{ line: 0, start: 1, end: 3, token: "c.keyword", priority: 3 },
		]);
		expect(spans).toHaveLength(1);
	});
});

describe("main de ls : spans disjoints et triés", () => {
	const decompile = formatDecompile(unpack(lsPacked), MAIN, context);
	const spans = decompile.spans ?? [];

	test("0 chevauchement, 0 doublon, 0 span vide", () => {
		const report = checkInvariant(decompile.code, spans);
		expect(report.details.slice(0, 5)).toEqual([]);
		expect(report).toMatchObject({ overlaps: 0, empty: 0, unsorted: 0, duplicates: 0 });
	});

	test("les doublons de rz-ghidra ont bien disparu (6 294 candidats → 3 330 spans)", () => {
		// rz-ghidra émet 9 987 annotations, dont 6 294 spans candidats : les
		// 1 565 doublons exacts sont fusionnés, et les spans des lignes
		// `// WARNING …` retirées du C (rizin-p1) disparaissent avec elles.
		expect(spans.length).toBe(3330);
		expect((decompile.warnings ?? []).length).toBeGreaterThan(100);
	});

	test("chaque span couvre un texte non vide, et les noms ne sont pas doublés", () => {
		const lines = decompile.code.split("\n");
		for (const span of spans) {
			const text = lines[span.line]!.slice(span.start, span.end);
			expect(text.length).toBeGreaterThan(0);
			expect(text.trim().length).toBeGreaterThan(0);
		}
		// Plus de `iVar9iVar9` : deux fois le même mot collé.
		const doubled = decompile.code.match(/\b(\w{2,})\1\b/g) ?? [];
		expect(doubled).toEqual([]);
	});

	test("les cibles cliquables sont conservées", () => {
		const withTarget = spans.filter((span) => span.target);
		expect(withTarget.length).toBeGreaterThan(0);
		for (const span of withTarget) expect(span.target).toMatch(/^\/function\/0x/);
	});
});

describe("sub_404870 de ls : spans disjoints et triés", () => {
	test("0 chevauchement, 0 doublon, 0 span vide", () => {
		const decompile = formatDecompile(unpack(fnPacked), "/function/0x404870:Code_x86_64", context);
		const report = checkInvariant(decompile.code, decompile.spans ?? []);
		expect(report.details.slice(0, 5)).toEqual([]);
		expect(report).toMatchObject({ overlaps: 0, empty: 0, unsorted: 0, duplicates: 0 });
		// 42 lignes de C : 74 spans après fusion, valeur réelle de la capture.
		expect((decompile.spans ?? []).length).toBe(74);
		// Aucun nom doublé dans le texte rendu.
		expect(decompile.code.match(/\b(\w{2,})\1\b/g) ?? []).toEqual([]);
	});
});
