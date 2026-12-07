/**
 * Famille « types et structures » (T5) : déclarations `td`, remplacement
 * atomique (`t-` + `td`), suppression refusée si le type est utilisé, journal
 * et rejeu. Aucune déclaration piégée n'atteint le moteur.
 */
import { describe, expect, test } from "bun:test";
import { applyRzTypeEdit } from "../src/engines/rizin-type-edit";
import {
	enumDeclarationFromTej,
	journalRecord,
	parseRzTypeDeclaration,
	prepareRzTypeEdit,
	replayPlan,
	verifyRzTypeEdit,
	type RzJournal,
	type RzJournalEntry,
	type RzTypeState,
} from "../src/engines/rizin-journal";

const PAIR: RzTypeState = {
	name: "Pair",
	kind: "struct",
	declaration: "struct Pair { int a; int b; };",
	usages: [],
};
const NONE: RzTypeState = { name: "Pair2", kind: "struct", declaration: null, usages: [] };

function journal(entries: RzJournalEntry[]): RzJournal {
	return { entries, cursor: entries.length };
}

describe("déclarations de types", () => {
	test("struct, enum et typedef valides ; nom extrait", () => {
		const struct = parseRzTypeDeclaration("struct Pair {\n int a;\n int b;\n};");
		expect(struct.ok).toBe(true);
		if (struct.ok) {
			expect(struct.definition.name).toBe("Pair");
			expect(struct.definition.kind).toBe("struct");
			expect(struct.definition.declaration).toBe("struct Pair { int a; int b; };");
		}
		const enumType = parseRzTypeDeclaration("enum Mode { A, B };");
		expect(enumType.ok && enumType.definition.kind).toBe("enum");
		const typedef = parseRzTypeDeclaration("typedef unsigned int foo_t;");
		expect(typedef.ok && typedef.definition.name).toBe("foo_t");
	});

	test("enum : tej reconstruit la déclaration complète et l'édition est vérifiée", () => {
		const raw = '{"name":"E3","values":{"X1":0,"X2":1,"X3":2}}';
		const declaration = enumDeclarationFromTej("E3", raw);
		expect(declaration).toBe("enum E3 { X1 = 0, X2 = 1, X3 = 2 };");
		const before = { name: "E3", kind: "enum", declaration, usages: [] };
		const check = verifyRzTypeEdit(
			"edit-type",
			before,
			{ exists: true, kind: "enum", declaration: "enum E3 { X1 = 0, X2 = 1, X3 = 2, C = 7 };" },
			{
				name: "E3",
				kind: "enum",
				declaration: "enum E3 { X1 = 0, X2 = 1, X3 = 2, C = 7 };",
			},
		);
		expect(check.ok).toBe(true);
	});

	test("déclaration piégée refusée (guillemets, backtick, $(…), plusieurs types)", () => {
		expect(parseRzTypeDeclaration('struct X { int a; }; " ; wx 90 ; "').ok).toBe(false);
		expect(parseRzTypeDeclaration("struct X { int a; }; `wx 90`").ok).toBe(false);
		expect(parseRzTypeDeclaration("struct X { int a; }; $(wx 90)").ok).toBe(false);
		expect(parseRzTypeDeclaration("struct X { int a; }; struct Y { int b; };").ok).toBe(false);
		expect(parseRzTypeDeclaration("struct X { int a; }").ok).toBe(false);
	});

	test("create journalise la déclaration ; edit remplace (t- puis td)", () => {
		const create = prepareRzTypeEdit("create-type", NONE, "struct Pair2 { int x; int y; };");
		expect(create.ok).toBe(true);
		if (create.ok) {
			expect(create.commands).toEqual(['td "struct Pair2 { int x; int y; };"']);
			expect(create.after).toBe("type:Pair2:struct");
		}
		const edit = prepareRzTypeEdit("edit-type", PAIR, "struct Pair { int a; int b; int c; };");
		expect(edit.ok).toBe(true);
		if (edit.ok) {
			expect(edit.commands).toEqual([
				"t- Pair",
				'td "struct Pair { int a; int b; int c; };"',
			]);
		}
	});

	test("edit refuse un autre nom/kind", () => {
		const wrong = prepareRzTypeEdit("edit-type", PAIR, "struct Other { int a; };");
		expect(wrong.ok).toBe(false);
		if (!wrong.ok) expect(wrong.code).toBe("wrong-type");
	});

	test("delete refusé tant que le type est utilisé", () => {
		const used = prepareRzTypeEdit("delete-type", { ...PAIR, usages: ["function:main", "global:g_pair"] }, "");
		expect(used.ok).toBe(false);
		if (!used.ok) {
			expect(used.code).toBe("type-in-use");
			expect(used.message).toContain("main");
		}
		const free = prepareRzTypeEdit("delete-type", PAIR, "");
		expect(free.ok).toBe(true);
		if (free.ok) expect(free.commands).toEqual(["t- Pair"]);
	});
});

describe("application atomique des types", () => {
	test("déclaration piégée : aucune commande, aucun persist", async () => {
		const commands: string[] = [];
		let persisted = 0;
		const result = await applyRzTypeEdit(
			{
				command: async (command) => {
					commands.push(command);
				},
				readState: async () => ({ exists: false, kind: null, declaration: null }),
				invalidate: () => undefined,
				persist: async () => {
					persisted += 1;
				},
			},
			"create-type",
			NONE,
			'struct X { int a; }; " ; wx 90 ; "',
		);
		expect(result.ok).toBe(false);
		expect(commands).toEqual([]);
		expect(persisted).toBe(0);
	});

	test("échec de relecture : ancienne définition restaurée avant persist", async () => {
		const commands: string[] = [];
		let persisted = 0;
		const result = await applyRzTypeEdit(
			{
				command: async (command) => {
					commands.push(command);
				},
				// La relecture ne contient pas le nouveau champ c : vérification en échec.
				readState: async () => ({ exists: true, kind: "struct", declaration: "struct Pair { int a; int b; };" }),
				invalidate: () => undefined,
				persist: async () => {
					persisted += 1;
				},
			},
			"edit-type",
			PAIR,
			"struct Pair { int a; int b; int c; };",
		);
		expect(result.ok).toBe(false);
		expect(commands).toEqual([
			"t- Pair",
			'td "struct Pair { int a; int b; int c; };"',
			"t- Pair",
			'td "struct Pair { int a; int b; };"',
		]);
		expect(persisted).toBe(0);
	});

	test("vérification OK : persist une fois", async () => {
		let persisted = 0;
		const result = await applyRzTypeEdit(
			{
				command: async () => undefined,
				readState: async () => ({
					exists: true,
					kind: "struct",
					declaration: "struct Pair { int a; int b; int c; };",
				}),
				invalidate: () => undefined,
				persist: async () => {
					persisted += 1;
				},
			},
			"edit-type",
			PAIR,
			"struct Pair { int a; int b; int c; };",
		);
		expect(result.ok).toBe(true);
		expect(persisted).toBe(1);
	});
});

describe("journal des types et cas d'un type utilisé", () => {
	test("create type puis avga de ce type : rejeu ordonné, undo retire l'usage puis le type", () => {
		const create = prepareRzTypeEdit("create-type", NONE, "struct Pair2 { int x; int y; };");
		if (!create.ok) throw new Error("plan attendu");
		let current = journal([]);
		current = journalRecord(current, {
			action: "create-type",
			target: "/type/Pair2",
			label: create.label,
			before: create.before,
			after: create.after,
			commands: create.commands,
		});
		current = journalRecord(current, {
			action: "create-global",
			target: "/address/0x404050",
			label: "Create global p",
			before: "none",
			after: "global:p:struct Pair2",
			commands: ['avga p "struct Pair2" @ 0x404050'],
		});
		expect(replayPlan(current).map((step) => step.command)).toEqual([
			'td "struct Pair2 { int x; int y; };"',
			'avga p "struct Pair2" @ 0x404050',
		]);
		// Undo de create-global : le type est encore là.
		expect(replayPlan(current, 1).map((step) => step.command)).toEqual([
			'td "struct Pair2 { int x; int y; };"',
		]);
		// Undo de create-type APRÈS l'usage : l'usage sort d'abord du rejeu,
		// donc la suppression du type ne casse aucune référence.
		expect(replayPlan(current, 0)).toEqual([]);
	});

	test("verify delete : succès si absent ; inverse vide", () => {
		const check = verifyRzTypeEdit("delete-type", PAIR, { exists: false, kind: null, declaration: null }, {
			name: "Pair",
			kind: "struct",
			declaration: PAIR.declaration!,
		});
		expect(check.ok).toBe(true);
	});
});
