/**
 * Table de capacités (G3) : `service/src/capabilities.ts` est **le seul endroit** qui dit ce que
 * chaque moteur sait faire. Ce fichier fige la table (c'est aussi celle de
 * `docs/CONTRACT-capabilities.md`), le helper `supports`, et garde-fou : chaque refus
 * `unsupported-for-engine` / `not-implemented-for-engine` de `service.ts` passe par `supports(...)`
 * ou figure dans la liste des exceptions justifiées ci-dessous.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CAPABILITIES, capabilitiesFor, supports } from "../src/capabilities";

const RIZIN = {
	function: ["rename", "comment", "signature", "create-function", "delete-function", "set-cc", "noreturn", "clear-noreturn", "info"],
	"local-variable": ["rename", "retype"],
	global: ["create-global", "convert-global", "rename-global", "retype-global", "delete-global", "rename-flag"],
	segment: [],
	address: ["comment", "undefine", "define-data", "define-string"],
	type: ["create-type", "edit-type", "delete-type", "info"],
	decompiler: ["options"],
	command: ["uv", "native", "rz"],
	symbols: [],
	search: [],
	analysis: [],
	scripts: [],
	interop: [],
	diff: [],
};

const GHIDRA = {
	function: ["rename", "comment", "signature", "create-function", "delete-function", "set-cc", "noreturn", "clear-noreturn", "inline", "varargs", "attributes", "frame", "edit-frame"],
	"local-variable": ["rename", "retype", "split-var", "merge-vars"],
	global: ["rename", "retype", "rename-global", "rename-flag"],
	segment: ["rename"],
	address: ["comment", "disassemble", "undefine", "define-data", "define-string", "convert", "equate", "call-override", "create-name", "delete-name", "rename-flag"],
	type: ["list", "get", "create-type", "edit-type", "delete-type", "apply-type", "auto-struct", "import-header", "archives", "target-type"],
	decompiler: ["options", "slice"],
	command: ["uv"],
	symbols: ["tree", "bookmarks", "bookmark-add", "bookmark-delete", "reference-add", "reference-delete", "comment-kinds"],
	search: ["bytes", "instruction", "scalar", "text", "strings"],
	analysis: ["options", "set-options", "run", "cancel", "fid", "fid-populate", "debug-info", "log"],
	scripts: ["list", "read", "write", "run", "stop"],
	interop: ["import-gzf", "export-gzf", "export-sarif", "import-sarif", "export-c"],
	diff: ["compare", "apply"],
};

describe("CAPABILITIES", () => {
	test("table rizin, exacte", () => {
		expect(CAPABILITIES.rizin).toEqual(RIZIN);
	});

	test("table ghidra, exacte", () => {
		expect(CAPABILITIES.ghidra).toEqual(GHIDRA);
	});

	test("les deux moteurs décrivent les mêmes familles, dans le même ordre", () => {
		expect(Object.keys(CAPABILITIES.rizin)).toEqual(Object.keys(CAPABILITIES.ghidra));
	});

	test("aucune action en double dans une famille", () => {
		for (const engine of ["rizin", "ghidra"] as const) {
			for (const [family, actions] of Object.entries(CAPABILITIES[engine])) {
				expect(new Set(actions).size, `${engine}/${family}`).toBe(actions.length);
			}
		}
	});
});

describe("supports(engine, family, action)", () => {
	test("vrai pour chaque couple de la table, faux pour tous les autres", () => {
		const families = Object.keys(RIZIN);
		const everyAction = new Set([...Object.values(RIZIN).flat(), ...Object.values(GHIDRA).flat()]);
		for (const engine of ["rizin", "ghidra"] as const) {
			for (const family of families) {
				for (const action of everyAction) {
					const expected = (CAPABILITIES[engine] as Record<string, readonly string[]>)[family]!.includes(action);
					expect(supports(engine, family, action), `${engine}/${family}/${action}`).toBe(expected);
				}
			}
		}
	});

	test("cas qui comptent pour les refus du service", () => {
		expect(supports("rizin", "address", "disassemble")).toBe(false);
		expect(supports("ghidra", "address", "disassemble")).toBe(true);
		// G7 : noreturn, set-cc, inline, varargs, attributs et frame passent côté ghidra ; inline / varargs restent absents de rizin.
		expect(supports("ghidra", "function", "noreturn")).toBe(true);
		expect(supports("rizin", "function", "noreturn")).toBe(true);
		expect(supports("ghidra", "function", "info")).toBe(false);
		expect(supports("rizin", "function", "inline")).toBe(false);
		expect(supports("rizin", "function", "edit-frame")).toBe(false);
		expect(supports("ghidra", "type", "target-type")).toBe(true);
		expect(supports("rizin", "type", "target-type")).toBe(false);
		expect(supports("ghidra", "type", "create-type")).toBe(true);
		expect(supports("ghidra", "type", "info")).toBe(false);
		expect(supports("rizin", "type", "apply-type")).toBe(false);
		expect(supports("rizin", "type", "create-type")).toBe(true);
		expect(supports("ghidra", "command", "rz")).toBe(false);
		expect(supports("ghidra", "command", "uv")).toBe(true);
		expect(supports("ghidra", "decompiler", "options")).toBe(true); // G8 : /decompiler/options
		expect(supports("ghidra", "decompiler", "slice")).toBe(true);
		expect(supports("rizin", "decompiler", "slice")).toBe(false);
	});

	test("famille ou action inconnue : faux, jamais d'exception", () => {
		expect(supports("rizin", "nope", "rename")).toBe(false);
		expect(supports("ghidra", "function", "nope")).toBe(false);
		expect(supports("nope" as never, "function", "rename")).toBe(false);
	});
});

describe("capabilitiesFor(engine)", () => {
	test("forme de la réponse de la route", () => {
		expect(capabilitiesFor("ghidra")).toEqual({ engine: "ghidra", actions: GHIDRA });
		expect(capabilitiesFor("rizin")).toEqual({ engine: "rizin", actions: RIZIN });
	});

	test("rend une copie : modifier la réponse ne change pas la table", () => {
		const copy = capabilitiesFor("ghidra");
		copy.actions.function!.push("nope");
		expect(supports("ghidra", "function", "nope")).toBe(false);
	});
});

describe("la table web de test reste celle du service", () => {
	test("web/src/test/capabilities.fixture.json = CAPABILITIES", () => {
		const fixture = JSON.parse(readFileSync(join(import.meta.dir, "..", "..", "web", "src", "test", "capabilities.fixture.json"), "utf8"));
		expect(fixture.rizin).toEqual({ engine: "rizin", actions: RIZIN });
		expect(fixture.ghidra).toEqual({ engine: "ghidra", actions: GHIDRA });
	});
});

describe("refus par moteur dans service.ts : tous passent par supports()", () => {
	const source = readFileSync(join(import.meta.dir, "..", "src", "service.ts"), "utf8").split("\n");

	/**
	 * Exceptions justifiées : ce ne sont pas des questions « ce moteur sait-il faire (famille, action) ? ».
	 * La clé est un extrait du message, la valeur la raison.
	 */
	const EXCEPTIONS: Record<string, string> = {
		"The assembler is not available.": "503 : dépend de l'implémentation de désassembleur injectée (binaire absent), pas du moteur",
		"The hexdump process is not available.": "503 : dépend du processus hexdump (binaire absent), pas du moteur",
		"there is no deferred index": "501 résiduel de `indexStatus` (aucun moteur ne l'atteint) : pas une action",
		"Not implemented for this engine.": "501 de repli en fin de `GET /types` et `GET /edits/current` : aucun projet actif, pas une action",
	};

	const refusals = source
		.map((text, index) => ({ text, index }))
		.filter(({ text }) => /"(unsupported-for-engine|not-implemented-for-engine)"/.test(text));

	test("il existe des refus à contrôler (le garde-fou ne passe pas à vide)", () => {
		expect(refusals.length).toBeGreaterThanOrEqual(12);
	});

	test("chaque refus est précédé d'un test supports(...) ou est une exception justifiée", () => {
		const offenders: string[] = [];
		for (const { text, index } of refusals) {
			const context = source.slice(Math.max(0, index - 4), index + 4).join("\n");
			const guarded = source.slice(Math.max(0, index - 3), index + 1).some((line) => line.includes("supports("));
			const excepted = Object.keys(EXCEPTIONS).some((needle) => context.includes(needle));
			if (!guarded && !excepted) offenders.push(`service.ts:${index + 1}: ${text.trim()}`);
		}
		expect(offenders).toEqual([]);
	});

	test("chaque exception est encore utilisée (pas de liste qui pourrit)", () => {
		const joined = source.join("\n");
		for (const needle of Object.keys(EXCEPTIONS)) expect(joined.includes(needle), needle).toBe(true);
	});
});
