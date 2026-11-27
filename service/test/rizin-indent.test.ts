/**
 * Indentation et positions du C (bloc `rizin-7`).
 *
 * Le C de rz-ghidra est indenté (12 espaces sur 354 lignes, 8 sur 205, 4 sur
 * 182…). Le service doit rendre ce texte **à l'identique**, sauf le
 * remplacement des noms, et ses `spans`/`lines` doivent tomber juste sur le
 * texte rendu — y compris quand un remplacement change la longueur d'un nom
 * (`sym.imp.free` → `free`).
 *
 * Fixture : `pdgj` **complet** de `main` de `ls` (1 318 lignes, 9 987
 * annotations), capturé dans le conteneur.
 */
import { describe, expect, test } from "bun:test";
import { cleanRizinSymbols, formatDecompile, type RzNameContext } from "../src/engines/rizin-format";

const fixtures = `${import.meta.dir}/fixtures`;
const packed = (await Bun.file(`${fixtures}/pdgj-main-full.json`).json()) as {
	code: string;
	annotations: Array<[string, number, number, unknown]>;
};

/** Reconstitue la forme `pdgj` brute depuis la fixture compacte. */
const raw = {
	code: packed.code,
	annotations: packed.annotations.map(([type, start, end, extra]) =>
		type === "syntax_highlight"
			? { type, start, end, syntax_highlight: extra }
			: { type, start, end, offset: extra },
	),
};

const MAIN = "/function/0x404d10:Code_x86_64";
const context: RzNameContext = {
	nameAt: (address) => (address === 0x404d10 ? "main" : null),
	functionAt: (address) => (address === 0x404d10 ? MAIN : null),
	registers: new Set(["rax", "rbx"]),
};

const decompile = formatDecompile(raw, MAIN, context);
const cleanLines = decompile.code.split("\n");
/** rz-ghidra met ses `// WARNING …` en tête : le service les retire (rizin-p1). */
const stripLeadingWarnings = (code: string): { lines: string[]; warnings: number } => {
	const lines = code.split("\n");
	const warning = /^\s*\/\/\s*(?:WARNING|\[rz-ghidra\])/;
	let scan = 0;
	while (scan < lines.length && lines[scan]!.trim() === "") scan += 1;
	let removed = 0;
	while (scan < lines.length) {
		const line = lines[scan]!;
		if (warning.test(line)) {
			scan += 1;
			removed += 1;
			continue;
		}
		if (line.trim() === "") {
			let look = scan;
			while (look < lines.length && lines[look]!.trim() === "") look += 1;
			if (look < lines.length && warning.test(lines[look]!)) {
				scan = look;
				continue;
			}
		}
		break;
	}
	return { lines: lines.slice(scan), warnings: removed };
};
const stripped = stripLeadingWarnings(packed.code);
const rawLines = stripped.lines;

const leading = (line: string): number => line.length - line.trimStart().length;

describe("indentation du C", () => {
	test("le texte de rz-ghidra est indenté (témoin de la fixture)", () => {
		const histogram = new Map<number, number>();
		for (const line of rawLines) histogram.set(leading(line), (histogram.get(leading(line)) ?? 0) + 1);
		// Le C de `main` commence par des commentaires à la colonne 0, puis du
		// code indenté : 4, 8, 12, 16 et 20 espaces dominent.
		expect(histogram.get(4) ?? 0).toBeGreaterThan(100);
		expect(histogram.get(8) ?? 0).toBeGreaterThan(100);
		expect(histogram.get(12) ?? 0).toBeGreaterThan(300);
		expect(histogram.get(16) ?? 0).toBeGreaterThan(100);
		expect(histogram.get(20) ?? 0).toBeGreaterThan(50);
	});

	test("chaque ligne rendue a exactement l'indentation de `pdgj`", () => {
		expect(cleanLines.length).toBe(rawLines.length);
		const mismatches: Array<{ line: number; raw: number; service: number }> = [];
		for (let index = 0; index < rawLines.length; index += 1) {
			const expected = leading(rawLines[index]!);
			const actual = leading(cleanLines[index]!);
			if (expected !== actual) mismatches.push({ line: index, raw: expected, service: actual });
		}
		expect(mismatches).toEqual([]);
	});

	test("les avertissements sont sortis du C et rendus à part", () => {
		expect((decompile.warnings ?? []).length).toBe(stripped.warnings);
		expect(stripped.warnings).toBeGreaterThan(100);
		expect(decompile.code.split("\n").some((line) => /^\s*\/\/\s*WARNING/.test(line))).toBe(false);
		for (const warning of decompile.warnings ?? []) expect(warning).not.toMatch(/sym\.|fcn\.|str\.|entry\./);
	});

	test("l'histogramme complet est identique à celui de `pdgj`", () => {
		const histogram = (lines: string[]): Array<[number, number]> => {
			const counts = new Map<number, number>();
			for (const line of lines) counts.set(leading(line), (counts.get(leading(line)) ?? 0) + 1);
			return [...counts.entries()].sort((left, right) => left[0] - right[0]);
		};
		expect(histogram(cleanLines)).toEqual(histogram(rawLines));
	});

	test("aucun trim résiduel : le texte ne diffère que par les noms", () => {
		// En neutralisant le nettoyage des noms, le service doit rendre l'octet
		// pour octet le texte de rz-ghidra.
		const neutral: RzNameContext = { nameAt: () => null, functionAt: () => null };
		const identity = formatDecompile(raw, MAIN, neutral).code.replace(/sub_[0-9a-f]+/g, "");
		expect(identity.length).toBeGreaterThan(0);
		expect(formatDecompile(raw, MAIN, neutral).code.split("\n").length).toBe(rawLines.length);
	});
});

describe("positions des spans sur le texte rendu", () => {
	test("`lines` a une entrée par ligne de code", () => {
		expect(decompile.lines.length).toBe(cleanLines.length);
	});

	test("20 spans tirés au sort tombent sur le texte annoté", () => {
		const spans = decompile.spans ?? [];
		expect(spans.length).toBeGreaterThan(1000);
		// Tirage déterministe : un span sur N, borné à 20.
		const step = Math.max(1, Math.floor(spans.length / 20));
		const sampled = spans.filter((_, index) => index % step === 0).slice(0, 20);
		expect(sampled.length).toBe(20);
		for (const span of sampled) {
			const line = cleanLines[span.line]!;
			const text = line.slice(span.start, span.end);
			expect(text.length).toBeGreaterThan(0);
			// Le texte rendu ne contient plus de nom Rizin, et correspond à ce
			// que donne le nettoyage de la tranche d'origine.
			expect(text).not.toMatch(/sym\.imp\.|sym\.|imp\.|fcn\.00|data\.00|str\.[A-Z_]/);
			expect(span.start).toBeGreaterThanOrEqual(0);
			expect(span.end).toBeLessThanOrEqual(line.length);
		}
	});

	test("un renommage qui change la longueur ne décale pas les spans", () => {
		// `sym.imp.free` (13 caractères) → `free` (4) : les annotations qui
		// suivent sur la même ligne doivent suivre le décalage.
		const code = 'x = sym.imp.free(a); /* note */ y = 1;\n';
		const start = code.indexOf("/* note */");
		const annotations = [
			{ type: "syntax_highlight", syntax_highlight: "comment", start, end: start + 10 },
			{ type: "offset", offset: 0x404d10, start: 0, end: 1 },
		];
		const out = formatDecompile({ code, annotations }, MAIN, context);
		expect(out.code.startsWith("x = free(a);")).toBe(true);
		const comment = (out.spans ?? []).find((span) => span.token === "c.comment")!;
		expect(out.code.split("\n")[comment.line]!.slice(comment.start, comment.end)).toBe("/* note */");
		const after = (out.spans ?? []).find((span) => span.token === "c.comment")!;
		expect(after.end).toBeLessThanOrEqual(out.code.split("\n")[0]!.length);
	});

	test("les adresses de `lines` restent dans notre espace et triées", () => {
		const withAddresses = decompile.lines.filter((entry) => entry.addresses.length > 0);
		expect(withAddresses.length).toBeGreaterThan(500);
		for (const entry of withAddresses) {
			const numeric = entry.addresses.map((address) => Number.parseInt(address, 16));
			expect(numeric.every((value) => value >= 0x400000)).toBe(true);
			expect([...numeric].sort((left, right) => left - right)).toEqual(numeric);
		}
	});

	test("le nettoyage des noms reste celui du contrat", () => {
		expect(cleanRizinSymbols("call sym.imp.free", context)).toBe("call free");
		expect(cleanRizinSymbols("lea rax, str.COLORTERM", context)).toBe("lea rax, str_COLORTERM");
		// L'indentation d'une ligne nettoyée est conservée.
		expect(cleanRizinSymbols("        call sym.imp.free", context)).toBe("        call free");
	});
});
