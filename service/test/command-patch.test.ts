/**
 * P3 — commandes de patching dans la barre (mode `uv` et mode `rizin`).
 *
 * Le parseur est pur : on vérifie la forme exacte des commandes que l'UI envoie
 * déjà (`nop <addr>`, `invert <addr>`, `unpatch <addr>` pour Shift+N/J/R).
 * Les réécritures `wx`/`wa`/`wao` sont testées ici aussi : elles ne doivent
 * **jamais** laisser passer la ligne brute.
 */
import { describe, expect, test } from "bun:test";
import { parseCommand, SPECS } from "../src/command/parse";
import { guardRizin } from "../src/command/rizin-guard";
import { rewriteRizinWrite } from "../src/command/parse";

describe("commandes uv de patching", () => {
	test("patch prend une adresse et des octets", () => {
		const parsed = parseCommand("patch 0x1001922 90 90", "uv");
		expect(parsed).toEqual({ ok: true, command: { kind: "patch", target: "0x1001922", bytes: "9090" } });
	});

	test("asm accepte plusieurs instructions", () => {
		const parsed = parseCommand("asm 0x10017c0 xor eax,eax; ret", "uv");
		expect(parsed).toEqual({ ok: true, command: { kind: "asm", target: "0x10017c0", asm: "xor eax,eax; ret" } });
	});

	test("nop accepte un compte, et zéro compte aussi", () => {
		expect(parseCommand("nop 0x1001922", "uv")).toEqual({ ok: true, command: { kind: "nop", target: "0x1001922", count: 1 } });
		expect(parseCommand("nop 0x1001922 3", "uv")).toEqual({
			ok: true,
			command: { kind: "nop", target: "0x1001922", count: 3 },
		});
	});

	test("invert ne prend qu'une adresse", () => {
		expect(parseCommand("invert 0x1001846", "uv")).toEqual({
			ok: true,
			command: { kind: "invert", target: "0x1001846" },
		});
		expect(parseCommand("invert", "uv").ok).toBe(false);
	});

	test("unpatch accepte une adresse ou `all`", () => {
		expect(parseCommand("unpatch 0x1001846", "uv")).toEqual({
			ok: true,
			command: { kind: "unpatch", target: "0x1001846" },
		});
		expect(parseCommand("unpatch all", "uv")).toEqual({ ok: true, command: { kind: "unpatch", target: "all" } });
	});

	test("patches et export", () => {
		expect(parseCommand("patches", "uv")).toEqual({ ok: true, command: { kind: "patches" } });
		expect(parseCommand("export", "uv")).toEqual({ ok: true, command: { kind: "export", format: "bin" } });
		expect(parseCommand("export dif", "uv")).toEqual({ ok: true, command: { kind: "export", format: "dif" } });
		expect(parseCommand("export zip", "uv").ok).toBe(false);
	});

	test("un nom de fonction est accepté et laissé tel quel", () => {
		const parsed = parseCommand("nop main", "uv");
		expect(parsed).toEqual({ ok: true, command: { kind: "nop", target: "main", count: 1 } });
	});

	test("les 7 commandes sont dans la table d'aide", () => {
		const names = SPECS.map((spec) => spec.name);
		for (const name of ["patch", "asm", "nop", "invert", "unpatch", "patches", "export"]) {
			expect(names).toContain(name);
		}
	});
});

describe("réécriture des écritures rizin", () => {
	test("wx <hex> @ <addr> devient un patch d'octets", () => {
		expect(rewriteRizinWrite("wx 9090 @ 0x1001922")).toEqual({
			kind: "bytes",
			address: "0x1001922",
			bytes: "9090",
		});
	});

	test("wa <asm> @ <addr> devient un patch d'assemblage", () => {
		expect(rewriteRizinWrite("wa jmp 0x1001850 @ 0x1001846")).toEqual({
			kind: "asm",
			address: "0x1001846",
			asm: "jmp 0x1001850",
		});
	});

	test("wao nop et wao recj deviennent nop et invert", () => {
		expect(rewriteRizinWrite("wao nop @ 0x1001922")).toEqual({ kind: "nop", address: "0x1001922", count: 1 });
		expect(rewriteRizinWrite("wao recj @ 0x1001846")).toEqual({ kind: "invert", address: "0x1001846" });
	});

	test("une commande de lecture n'est pas réécrite", () => {
		expect(rewriteRizinWrite("pdg @ main")).toBeNull();
		expect(rewriteRizinWrite("af @ 0x10017c0")).toBeNull();
	});

	test("une forme invalide est refusée explicitement", () => {
		expect(rewriteRizinWrite("wx 909")).toEqual({ error: "Usage: wx <hex> @ <address>" });
		expect(rewriteRizinWrite("wao bogus @ 0x1001922")).toEqual({ error: "Usage: wao nop|recj @ <address>" });
		expect(rewriteRizinWrite("wx zz @ 0x1001922")).toEqual({ error: "Usage: wx <hex> @ <address>" });
	});

	test("la garde autorise wx/wa/wao avec @, refuse les autres w*", () => {
		expect(guardRizin("wx 9090 @ 0x1001922").ok).toBe(true);
		expect(guardRizin("wa nop @ 0x1001922").ok).toBe(true);
		expect(guardRizin("wao recj @ 0x1001846").ok).toBe(true);
		// `@` obligatoire.
		expect(guardRizin("wx 90")).toEqual({
			ok: false,
			code: "invalid-command",
			message: "Mutating commands need an explicit @ address.",
		});
		// Fichiers, configuration, écriture binaire : toujours refusés.
		// `waf <fichier>` et `wai` commencent par `wa` : le préfixe ne doit pas
		// suffire, sinon ils s'exécuteraient bruts.
		for (const line of ["wt /tmp/x", "wf /tmp/x", "w0 90", "wv 90 @ 0x1001922", "waf /tmp/x @ 0x1001922", "wai nop @ 0x1001922", "wxf @ 0x1001922"]) {
			const result = guardRizin(line);
			expect(result.ok).toBe(false);
		}
	});
});
