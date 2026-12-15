/**
 * P3 — commandes de patching dans la barre.
 *
 * Le parseur est pur : on vérifie la forme exacte des commandes que l'UI envoie
 * déjà (`nop <addr>`, `invert <addr>`, `unpatch <addr>` pour Shift+N/J/R).
 */
import { describe, expect, test } from "bun:test";
import { parseCommand, SPECS } from "../src/command/parse";

describe("commandes uv de patching", () => {
	test("patch prend une adresse et des octets", () => {
		const parsed = parseCommand("patch 0x1001922 90 90");
		expect(parsed).toEqual({ ok: true, command: { kind: "patch", target: "0x1001922", bytes: "9090" } });
	});

	test("asm accepte plusieurs instructions", () => {
		const parsed = parseCommand("asm 0x10017c0 xor eax,eax; ret");
		expect(parsed).toEqual({ ok: true, command: { kind: "asm", target: "0x10017c0", asm: "xor eax,eax; ret" } });
	});

	test("nop accepte un compte, et zéro compte aussi", () => {
		expect(parseCommand("nop 0x1001922")).toEqual({ ok: true, command: { kind: "nop", target: "0x1001922", count: 1 } });
		expect(parseCommand("nop 0x1001922 3")).toEqual({
			ok: true,
			command: { kind: "nop", target: "0x1001922", count: 3 },
		});
	});

	test("invert ne prend qu'une adresse", () => {
		expect(parseCommand("invert 0x1001846")).toEqual({
			ok: true,
			command: { kind: "invert", target: "0x1001846" },
		});
		expect(parseCommand("invert").ok).toBe(false);
	});

	test("unpatch accepte une adresse ou `all`", () => {
		expect(parseCommand("unpatch 0x1001846")).toEqual({
			ok: true,
			command: { kind: "unpatch", target: "0x1001846" },
		});
		expect(parseCommand("unpatch all")).toEqual({ ok: true, command: { kind: "unpatch", target: "all" } });
	});

	test("patches et export", () => {
		expect(parseCommand("patches")).toEqual({ ok: true, command: { kind: "patches" } });
		expect(parseCommand("export")).toEqual({ ok: true, command: { kind: "export", format: "bin" } });
		expect(parseCommand("export dif")).toEqual({ ok: true, command: { kind: "export", format: "dif" } });
		expect(parseCommand("export zip").ok).toBe(false);
	});

	test("un nom de fonction est accepté et laissé tel quel", () => {
		const parsed = parseCommand("nop main");
		expect(parsed).toEqual({ ok: true, command: { kind: "nop", target: "main", count: 1 } });
	});

	test("les 7 commandes sont dans la table d'aide", () => {
		const names = SPECS.map((spec) => spec.name);
		for (const name of ["patch", "asm", "nop", "invert", "unpatch", "patches", "export"]) {
			expect(names).toContain(name);
		}
	});
});
