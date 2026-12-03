/**
 * Garde rizin : **liste blanche**. B0 a prouvé que `e cfg.sandbox` n'existe pas
 * dans ce rizin et que `!echo pwned` s'exécute — une liste noire serait toujours
 * en retard d'une famille. Ce qui n'est pas explicitement autorisé est refusé.
 */
import { describe, expect, test } from "bun:test";
import { guardRizin } from "../src/command/rizin-guard";

const forbidden = (line: string) => {
	const result = guardRizin(line);
	expect(result.ok).toBe(false);
	return result as { ok: false; code: string; message: string };
};

describe("refus", () => {
	test("shell, pipe, redirection, substitution", () => {
		for (const line of ["!ls", "pd 10 | grep x", "pdg > /tmp/a", "`cat /etc/passwd`", "pd; $(id)"]) {
			expect(forbidden(line).code).toBe("forbidden-command");
		}
	});

	// `wx`, `wa` et `wao` ont quitté cette liste en P3 : ils sont désormais
	// **réécrits** en patchs du store (`command-patch.test.ts`) au lieu d'être
	// exécutés bruts. Les autres `w*` restent refusés ici.
	test("familles hors périmètre : fichiers, projets, écriture binaire, config, débogage, scripts", () => {
		for (const line of [
			"o /etc/passwd",
			"Ps /tmp/x",
			"wt /tmp/x",
			"wf /tmp/x",
			"w0 90",
			"wv 90 @ 0x10017c0",
			"e cfg.sandbox=false",
			". /tmp/s.rz",
			"q",
			"dcu @ 0x10017c0",
			"db 0x10017c0",
			"to /tmp/types.rz",
			"R",
			"L",
		]) {
			expect(forbidden(line).code).toBe("forbidden-command");
		}
	});

	test("un refus dans une séquence suffit : `af @ 0x10; !id`", () => {
		expect(forbidden("af @ 0x10017c0; !id").code).toBe("forbidden-command");
	});

	test("ligne vide", () => {
		expect(forbidden("   ").code).toBe("invalid-command");
	});
});

describe("lecture", () => {
	test("pdg, afl, axt, iz, recherche et aide sont en lecture seule", () => {
		for (const line of ["pdg @ 0x10017c0", "afl", "axt @ main", "iz", "/ string", "? 1+1", "pdf", "iSj"]) {
			const result = guardRizin(line);
			expect(result.ok).toBe(true);
			if (result.ok) expect(result.mutating).toBe(false);
		}
	});

	test("les calculs `%` sont acceptés en lecture", () => {
		// `?v`/`?` n'existent pas dans ce rizin : le service traduit vers `%`.
		for (const line of ["% 0x10+1", "%vi 0x10+1", "% 0x10017c0"]) {
			const result = guardRizin(line);
			expect(result.ok).toBe(true);
			if (result.ok) expect(result.mutating).toBe(false);
		}
	});

	test("`echo` est accepté en lecture (c'est le seul echo de rizin 0.9.1)", () => {
		// Mesuré : `?e hello` -> « Error while parsing command » sur stderr, sortie
		// vide ; `echo hello` -> `hello` sur stdout.
		const result = guardRizin("echo hello");
		expect(result.ok).toBe(true);
		if (result.ok) {
			expect(result.mutating).toBe(false);
			expect(result.commands).toEqual(["echo hello"]);
		}
	});

	test("un nom de fonction n'a pas besoin d'adresse en lecture", () => {
		const result = guardRizin("pdg @ main_chk");
		expect(result.ok).toBe(true);
		if (result.ok) expect(result.mutating).toBe(false);
	});
});

describe("mutation", () => {
	test("af, afn, afv, C, Cd, Cs, CC et C- sont des mutations autorisées", () => {
		for (const line of [
			"af @ 0x10017c0",
			"afn main_chk @ 0x10017c0",
			"afvn argc @ 0x10017c0",
			"afvt var_1 int @ 0x10017c0",
			"Cd 4 @ 0x1000620",
			"Cs @ 0x1000620",
			"C- @ 0x1000620",
			"CCu hello @ 0x10017c0",
			"af- @ 0x10017c0",
		]) {
			const result = guardRizin(line);
			expect(result.ok).toBe(true);
			if (result.ok) expect(result.mutating).toBe(true);
		}
	});

	test("une séquence de trois commandes est rendue telle quelle", () => {
		const result = guardRizin("af @ 0x10017c0; afn main_chk @ 0x10017c0; pdg @ 0x10017c0");
		expect(result.ok).toBe(true);
		if (result.ok) {
			expect(result.mutating).toBe(true);
			expect(result.commands).toEqual(["af @ 0x10017c0", "afn main_chk @ 0x10017c0", "pdg @ 0x10017c0"]);
		}
	});

	test("une mutation sans @ explicite est refusée avec le message du contrat", () => {
		for (const line of ["af", "afn main_chk", "C-", "Cd 4"]) {
			const result = forbidden(line);
			expect(result.code).toBe("invalid-command");
			expect(result.message).toBe("Mutating commands need an explicit @ address.");
		}
	});

	test("une mutation avec `@ <nom>` est refusée : le rejeu à froid ne saurait pas où", () => {
		const result = forbidden("af @ main_chk");
		expect(result.code).toBe("invalid-command");
		expect(result.message).toBe("Mutating commands need an explicit @ address.");
	});

	test("la lecture n'a pas besoin d'@", () => {
		const result = guardRizin("afl");
		expect(result.ok).toBe(true);
		if (result.ok) expect(result.mutating).toBe(false);
	});

	test("`t…` est refusé (to charge un fichier de types)", () => {
		expect(forbidden("t struct foo { int a; };").code).toBe("forbidden-command");
		expect(forbidden("to /tmp/types.rz").code).toBe("forbidden-command");
	});
});
