/**
 * T7 — signatures rizin : prototype C validé (types via canonicalRzType),
 * conservation de cc/noreturn, commandes `afs` journalistées.
 */
import { describe, expect, test } from "bun:test";
import { parseRzSignature, signatureMatches } from "../src/engines/rizin-signature";
import { journalRecord, replayPlan, type RzJournal, type RzJournalEntry } from "../src/engines/rizin-journal";

const index = new Map<string, string>([
	["int", "atomic"],
	["char", "atomic"],
	["Pair", "struct"],
]);

describe("parsing des prototypes", () => {
	test("nom, paramètres et types canoniques", () => {
		const parsed = parseRzSignature("int toto(char *x, int y)", index);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) return;
		expect(parsed.signature.name).toBe("toto");
		expect(parsed.signature.params).toEqual([
			{ name: "x", type: "char*" },
			{ name: "y", type: "int" },
		]);
		expect(parsed.signature.prototype).toBe("int toto(char* x, int y)");
	});

	test("sans type de retour (afij n'en donne pas) : nom et paramètres acceptés", () => {
		const parsed = parseRzSignature("toto(char *x, int y)", index);
		expect(parsed.ok).toBe(true);
		if (!parsed.ok) return;
		expect(parsed.signature.name).toBe("toto");
		expect(parsed.signature.params.length).toBe(2);
		expect(parseRzSignature("toto(foo_t x)", index).ok).toBe(false);
	});

	test("type de paramètre inconnu refusé (aucune commande générée)", () => {
		const parsed = parseRzSignature("int toto(foo_t x)", index);
		expect(parsed.ok).toBe(false);
		if (!parsed.ok) expect(parsed.code).toBe("invalid-type");
	});

	test("nom invalide refusé", () => {
		const parsed = parseRzSignature("int 1bad(int x)", index);
		expect(parsed.ok).toBe(false);
		if (!parsed.ok) expect(parsed.code).toBe("invalid-name");
	});

	test("métacaractère refusé", () => {
		expect(parseRzSignature('int toto(int x); " ; wx 90', index).ok).toBe(false);
	});
});

describe("conservation cc / noreturn", () => {
	const before = { name: "compute", cc: "ms", noreturn: true, params: ["arg1"] };
	const wanted = {
		returnType: "int",
		name: "toto",
		params: [{ name: "x", type: "char*" }],
		prototype: "int toto(char* x)",
	};

	test("même cc/noreturn et paramètres -> OK", () => {
		expect(signatureMatches(before, { name: "toto", cc: "ms", noreturn: true, params: ["x"] }, wanted)).toBe(true);
	});

	test("cc ou noreturn perdu -> échec (rollback)", () => {
		expect(signatureMatches(before, { name: "toto", cc: "amd64", noreturn: true, params: ["x"] }, wanted)).toBe(false);
		expect(signatureMatches(before, { name: "toto", cc: "ms", noreturn: false, params: ["x"] }, wanted)).toBe(false);
	});
});

describe("journal signature", () => {
	test("afs + afc + tn rejoués, undo borné", () => {
		const entry: RzJournalEntry = {
			id: "s1",
			action: "signature",
			target: "/function/0x401136",
			label: "Edit signature toto",
			before: "sym.compute(int64_t arg1);",
			after: "int toto(char* x)",
			commands: ['afs "int toto(char* x)" @ 0x401136', "afc ms @ 0x401136", "tn 0x401136"],
			at: new Date(0).toISOString(),
		};
		const journal: RzJournal = { entries: [entry], cursor: 1 };
		expect(replayPlan(journal).map((step) => step.command)).toEqual(entry.commands!);
		expect(replayPlan(journal, 0)).toEqual([]);
		const recorded = journalRecord({ entries: [], cursor: 0 }, {
			action: "signature",
			target: entry.target,
			label: entry.label,
			before: entry.before,
			after: entry.after,
			commands: entry.commands,
		});
		expect(recorded.entries[0]?.action).toBe("signature");
		expect(recorded.cursor).toBe(1);
	});
});
