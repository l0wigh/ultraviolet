/**
 * Garde-fou : le dépôt doit pouvoir se cloner sous Windows (NTFS). Échoue si un fichier suivi par git porte un
 * caractère interdit (`: * ? " < > | \`), un composant finissant par un point ou une espace, ou un nom réservé
 * (CON, PRN, AUX, NUL, COM1-9, LPT1-9, avec ou sans extension).
 */
import { describe, expect, test } from "bun:test";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const FORBIDDEN_CHAR = /[:*?"<>|\\]/;
const TRAILING = /[. ]$/;
const RESERVED = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$/i;

/** Raison pour laquelle `path` n'est pas valide sous Windows, ou `null`. */
export function windowsPathProblem(path: string): string | null {
	for (const part of path.split("/")) {
		if (FORBIDDEN_CHAR.test(part)) return `caractère interdit dans « ${part} »`;
		if (TRAILING.test(part)) return `« ${part} » finit par un point ou une espace`;
		if (RESERVED.test(part)) return `« ${part} » est un nom réservé Windows`;
	}
	return null;
}

function trackedFiles(cwd: string): string[] {
	const out = Bun.spawnSync(["git", "ls-files", "-z"], { cwd });
	if (out.exitCode !== 0) return [];
	return out.stdout.toString().split("\0").filter(Boolean);
}

describe("chemins compatibles Windows", () => {
	test("le détecteur reconnaît les motifs interdits", () => {
		expect(windowsPathProblem("a/function/0x404870:Code_x86_64")).not.toBeNull();
		for (const bad of ["a*b", "a?b", 'a"b', "a<b", "a>b", "a|b", "a\\b", "dir/nom.", "dir/nom ", "dir/aux.txt", "NUL", "com1", "x/LPT9.log"]) {
			expect(windowsPathProblem(bad)).not.toBeNull();
		}
		for (const ok of ["a/b.ts", "docs/0x404870_Code_x86_64", "console.ts", "auxiliary/nul_x", "a.b/c"]) {
			expect(windowsPathProblem(ok)).toBeNull();
		}
	});

	test("aucun fichier suivi par git n'a un chemin invalide sous Windows", () => {
		const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
		const files = trackedFiles(root);
		if (files.length === 0) return; // pas de dépôt git (image Docker, archive) : rien à contrôler
		const bad = files.map((f) => ({ f, why: windowsPathProblem(f) })).filter((x) => x.why);
		expect(bad.map((x) => `${x.f} : ${x.why}`)).toEqual([]);
	});
});
