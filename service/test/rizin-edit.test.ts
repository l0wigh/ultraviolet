/**
 * Journal d'édition Rizin (`rizin-p4`) : journal et curseur, undo/redo,
 * migration de l'ancien `rizin-edits.json`, cibles `/rz-var/`, et les refus
 * honnêtes (`type-ignored`, `unsupported-target`).
 *
 * Les fixtures sont **réelles** : sortie `afvl` de `main` (ls), en-têtes de
 * `iSSj`, et les valeurs observées dans le conteneur `uv-p3-gen`.
 */
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	RZ_JOURNAL_FORMAT,
	hexAddress,
	replayPlan,
	editStatePayload,
	journalMigrate,
	journalRecord,
	journalStep,
	makeVarTarget,
	parseRzTarget,
	readJournalFile,
	rzVariablesFromAfvl,
	writeJournalFile,
	type RzJournal,
} from "../src/engines/rizin-journal";

const MAIN = "/function/0x404d10:Code_x86_64";
const VAR = "/rz-var/0x404d10/var_b8h";
const DATA = "/address/0x421000";

/** Sortie réelle de `afvl @ 0x404d10` (ls) dans le conteneur. */
const AFVL_LS = [
	"var unknown_t var_b8h @ stack - 0xb8",
	"var unknown_t var_b0h @ stack - 0xb0",
	"var unknown_t var_a8h @ stack - 0xa8",
	"var unknown_t var_99h @ stack - 0x99",
	"var unknown_t var_98h @ stack - 0x98",
].join("\n");

function emptyJournal(): RzJournal {
	return { entries: [], cursor: 0 };
}

describe("cibles d'édition", () => {
	test("fonction, adresse et variable Rizin sont reconnues", () => {
		expect(parseRzTarget(MAIN)).toEqual({ kind: "function", address: 0x404d10 });
		expect(parseRzTarget("/function/0x4010e0")).toEqual({ kind: "function", address: 0x4010e0 });
		expect(parseRzTarget(DATA)).toEqual({ kind: "address", address: 0x421000 });
		expect(parseRzTarget(VAR)).toEqual({ kind: "var", functionAddress: 0x404d10, name: "var_b8h" });
	});

	test("une cible /function/ d'un autre moteur ou un nom de variable inventé est refusé", () => {
		// Cible /function/ (autre moteur), instruction, et variable ghidra non Rizin.
		expect(parseRzTarget("/instruction/0x404d10:Code_x86_64")).toBeNull();
		expect(parseRzTarget("n'importe quoi")).toBeNull();
		// Une cible `/rz-var/` bien formée mais inconnue d'`afv` est acceptée par le
		// parseur puis refusée par le service (`422 unsupported-target`) : elle
		// n'est jamais proposée par les spans (voir `makeVarTarget`).
		expect(parseRzTarget("/rz-var/0x404d10/iVar7")).toEqual({
			kind: "var",
			functionAddress: 0x404d10,
			name: "iVar7",
		});
	});
});

describe("variables Rizin (`afvl`)", () => {
	test("les variables de pile sont reconnues, les arguments ne le sont pas", () => {
		const variables = rzVariablesFromAfvl(AFVL_LS);
		expect([...variables.keys()]).toEqual(["var_b8h", "var_b0h", "var_a8h", "var_99h", "var_98h"]);
		expect(variables.get("var_b8h")).toBe("unknown_t");
		// rz-ghidra nomme lui-même les paramètres et les temporaires.
		expect(variables.has("param_1")).toBe(false);
		expect(variables.has("iVar7")).toBe(false);
	});

	test("seules les variables connues de Rizin portent une cible `/rz-var/`", () => {
		const target = makeVarTarget(0x404d10, rzVariablesFromAfvl(AFVL_LS));
		expect(target("var_b8h")).toBe("/rz-var/0x404d10/var_b8h");
		expect(target("var_a8h")).toBe("/rz-var/0x404d10/var_a8h");
		expect(target("iVar7")).toBeNull();
		expect(target("param_1")).toBeNull();
	});

	test("un type à espace (`char *`) est lu sans avaler le nom", () => {
		const variables = rzVariablesFromAfvl(
			["var char *var_10h @ stack - 0x10", "var int64_t var_b8h @ stack - 0xb8"].join("\n"),
		);
		expect(variables.get("var_10h")).toBe("char *");
		expect(variables.get("var_b8h")).toBe("int64_t");
	});

	test("un `afvl` vide ne promet aucune édition", () => {
		const target = makeVarTarget(0x4010e0, rzVariablesFromAfvl(""));
		expect(target("var_b8h")).toBeNull();
	});
});

describe("journal et curseur", () => {
	test("une édition s'ajoute après le curseur et devient annulable", () => {
		const journal = journalRecord(emptyJournal(), {
			action: "rename",
			target: MAIN,
			label: "Rename main → sv_main_ls",
			before: "main",
			after: "sv_main_ls",
		});
		expect(journal.entries).toHaveLength(1);
		expect(journal.cursor).toBe(1);
		expect(journal.entries[0]!.action).toBe("rename");
		expect(journal.entries[0]!.before).toBe("main");
		expect(journal.entries[0]!.after).toBe("sv_main_ls");
		expect(typeof journal.entries[0]!.id).toBe("string");
		expect(Number.isNaN(Date.parse(journal.entries[0]!.at))).toBe(false);
	});

	test("éditer après un undo tronque le redo", () => {
		let journal = journalRecord(emptyJournal(), {
			action: "rename", target: MAIN, label: "a", before: "main", after: "sv_main_ls",
		});
		journal = journalRecord(journal, {
			action: "comment", target: DATA, label: "b", before: null, after: "note",
		});
		journal = { entries: journal.entries, cursor: 1 }; // deux undo
		journal = journalRecord(journal, {
			action: "comment", target: DATA, label: "c", before: "note", after: "autre note",
		});
		expect(journal.entries).toHaveLength(2);
		expect(journal.cursor).toBe(2);
		expect(journal.entries[1]!.after).toBe("autre note");
	});
});

describe("undo / redo", () => {
	test("les étapes rendent la valeur inverse puis la valeur rejouée", () => {
		let journal = journalRecord(emptyJournal(), {
			action: "rename", target: VAR, label: "r", before: "var_b8h", after: "ma_variable_c",
		});
		journal = journalRecord(journal, {
			action: "comment", target: DATA, label: "c", before: null, after: "note",
		});
		expect(journal.cursor).toBe(2);

		const first = journalStep(journal, "undo")!;
		expect(first.entry.action).toBe("comment");
		expect(first.value).toBe(""); // un commentaire créé s'annule en vidant
		journal = { entries: journal.entries, cursor: journal.cursor - 1 };

		const second = journalStep(journal, "undo")!;
		expect(second.entry.target).toBe(VAR);
		expect(second.value).toBe("var_b8h");
		journal = { entries: journal.entries, cursor: journal.cursor - 1 };

		expect(journalStep(journal, "undo")).toBeNull(); // nothing-to-undo
		expect(editStatePayload(journal, "rizin").canUndo).toBe(false);
		expect(editStatePayload(journal, "rizin").canRedo).toBe(true);

		const redo = journalStep(journal, "redo")!;
		expect(redo.value).toBe("ma_variable_c");
		journal = { entries: journal.entries, cursor: journal.cursor + 1 };
		const redo2 = journalStep(journal, "redo")!;
		expect(redo2.value).toBe("note");
		journal = { entries: journal.entries, cursor: journal.cursor + 1 };
		expect(journalStep(journal, "redo")).toBeNull(); // nothing-to-redo
	});

	test("l'état expose undo, redo (plus récent d'abord) et les deux drapeaux", () => {
		let journal = journalRecord(emptyJournal(), {
			action: "rename", target: MAIN, label: "1", before: "main", after: "sv_main_ls",
		});
		journal = journalRecord(journal, {
			action: "comment", target: DATA, label: "2", before: null, after: "note",
		});
		journal = { entries: journal.entries, cursor: 1 };

		const state = editStatePayload(journal, "rizin");
		expect(state.engine).toBe("rizin");
		expect((state.undo as unknown[]).length).toBe(1);
		expect((state.redo as Array<{ label: string }>).length).toBe(1);
		expect((state.redo as Array<{ label: string }>)[0]!.label).toBe("2");
		expect(state.canUndo).toBe(true);
		expect(state.canRedo).toBe(true);
	});
});

describe("persistance et migration", () => {
	test("le journal survit à un aller-retour disque (comme un restart)", () => {
		const dir = mkdtempSync(join(tmpdir(), "rz-journal-"));
		try {
			const path = join(dir, "rizin-journal.json");
			let journal = journalRecord(emptyJournal(), {
				action: "rename", target: MAIN, label: "1", before: "main", after: "sv_main_ls",
			});
			journal = journalRecord(journal, {
				action: "comment", target: DATA, label: "2", before: null, after: "note",
			});
			journal = { entries: journal.entries, cursor: 1 };
			writeJournalFile(path, journal);

			const reread = readJournalFile(path)!;
			expect(reread.cursor).toBe(1);
			expect(reread.entries).toHaveLength(2);
			expect(reread.entries[0]!.after).toBe("sv_main_ls");
			expect(editStatePayload(reread, "rizin").canRedo).toBe(true);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("un journal d'un format antérieur est ignoré (reconstruit)", () => {
		const dir = mkdtempSync(join(tmpdir(), "rz-journal-"));
		try {
			const path = join(dir, "rizin-journal.json");
			writeFileSync(path, JSON.stringify({ format: RZ_JOURNAL_FORMAT - 1, entries: [{ id: "x" }], cursor: 1 }));
			expect(readJournalFile(path)).toBeNull();
			writeFileSync(path, "{ pas du json");
			expect(readJournalFile(path)).toBeNull();
			expect(readJournalFile(join(dir, "absent.json"))).toBeNull();
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	test("l'ancien `rizin-edits.json` est migré en journal appliqué", () => {
		const journal = journalMigrate({
			renames: [{ address: "0x404d10", name: "sv_main_ls" }],
			comments: [{ address: "0x421000", text: "note de donnee" }],
		});
		expect(journal.entries).toHaveLength(2);
		expect(journal.cursor).toBe(2); // migré = déjà appliqué
		expect(journal.entries[0]!.target).toBe("/function/0x404d10:Code_x86_64");
		expect(journal.entries[1]!.target).toBe("/address/0x421000");
		expect(journal.entries[1]!.after).toBe("note de donnee");
		const state = editStatePayload(journal, "rizin");
		expect(state.canUndo).toBe(true);
		expect(state.canRedo).toBe(false);
	});
});

describe("grille complète : 4 éditions, 4 undo, 4 redo, restart", () => {
	test("le curseur suit 4 éditions puis 4 undo puis 4 redo, et survit au redémarrage", () => {
		const dir = mkdtempSync(join(tmpdir(), "rz-journal-"));
		try {
			const path = join(dir, "rizin-journal.json");
			let journal = emptyJournal();
			const edits = [
				{ action: "rename" as const, target: MAIN, label: "1", before: "main", after: "sv_main_ls" },
				{ action: "rename" as const, target: VAR, label: "2", before: "var_b8h", after: "ma_variable_c" },
				{ action: "comment" as const, target: DATA, label: "3", before: null, after: "note de donnee" },
				{ action: "comment" as const, target: "/address/0x4199a6", label: "4", before: null, after: "seconde note" },
			];
			for (const edit of edits) journal = journalRecord(journal, edit);
			writeJournalFile(path, journal);
			expect(journal.cursor).toBe(4);

			// 4 undo : curseur 4 → 0, valeurs inverses dans l'ordre inverse.
			const undone: string[] = [];
			for (let step = 0; step < 4; step += 1) {
				const current = readJournalFile(path)!;
				const move = journalStep(current, "undo")!;
				undone.push(move.value);
				writeJournalFile(path, { entries: current.entries, cursor: current.cursor - 1 });
			}
			// Un commentaire créé s'annule en le vidant (""), un rename revient à son nom d'origine.
			expect(undone).toEqual(["", "", "var_b8h", "main"]);
			let state = editStatePayload(readJournalFile(path)!, "rizin");
			expect(state.canUndo).toBe(false);
			expect(state.canRedo).toBe(true);
			expect(journalStep(readJournalFile(path)!, "undo")).toBeNull();

			// 4 redo : curseur 0 → 4.
			const redone: string[] = [];
			for (let step = 0; step < 4; step += 1) {
				const current = readJournalFile(path)!;
				const move = journalStep(current, "redo")!;
				redone.push(move.value);
				writeJournalFile(path, { entries: current.entries, cursor: current.cursor + 1 });
			}
			expect(redone).toEqual(["sv_main_ls", "ma_variable_c", "note de donnee", "seconde note"]);

			// « restart » : relecture disque, état identique.
			const restart = readJournalFile(path)!;
			expect(restart.cursor).toBe(4);
			state = editStatePayload(restart, "rizin");
			expect(state.canUndo).toBe(true);
			expect(state.canRedo).toBe(false);
			expect(journalStep(restart, "redo")).toBeNull();
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});

describe("plan de rejeu (état live == état rejoué)", () => {
	const journal: RzJournal = {
		entries: [
			{ id: "1", action: "rename", target: MAIN, label: "f", before: "main", after: "sv_main", at: "2026-01-01T00:00:00.000Z" },
			{ id: "2", action: "rename", target: VAR, label: "v", before: "var_b8h", after: "sv_var", at: "2026-01-01T00:00:01.000Z" },
			{ id: "3", action: "comment", target: "/address/0x41a000", label: "c1", before: null, after: "note data", at: "2026-01-01T00:00:02.000Z" },
			{ id: "4", action: "comment", target: "/address/0x404d1e", label: "c2", before: null, after: "instr superviseur", at: "2026-01-01T00:00:03.000Z" },
			{ id: "5", action: "retype", target: "/rz-var/0x404d10/sv_var", label: "t", before: "unknown_t", after: "double", at: "2026-01-01T00:00:04.000Z" },
		],
		cursor: 5,
	};

	test("les adresses sont toujours hexadécimales (défaut corrigé)", () => {
		// 0x404d1e vaut 4214046 en décimal : l'ancien code publiait « 0x4214046 »,
		// supprimait un commentaire inexistant et laissait l'ancien en place.
		expect(hexAddress(0x404d1e)).toBe("0x404d1e");
		const plan = replayPlan(journal, 4);
		expect(plan.map((step) => step.command)).toEqual([
			"afn sv_main @ 0x404d10",
			"afvn sv_var var_b8h @ 0x404d10",
			'CCu "note data" @ 0x41a000',
			'CCu "instr superviseur" @ 0x404d1e',
		]);
		expect(plan.every((step) => !/@ 0x4[0-9]{6}$/.test(step.command))).toBe(true);
	});

	test("un commentaire supprimé se rejoue en `CC-` à la bonne adresse", () => {
		const removed: RzJournal = {
			entries: [
				{ id: "r", action: "comment", target: "/address/0x404d1e", label: "del", before: "instr superviseur", after: "", at: "2026-01-01T00:00:00.000Z" },
			],
			cursor: 1,
		};
		expect(replayPlan(removed)).toEqual([{ kind: "comment-remove", command: "CC- @ 0x404d1e" }]);
	});

	test("le plan suit le curseur : à 0 aucune commande, à n les n premières", () => {
		expect(replayPlan(journal, 0)).toEqual([]);
		expect(replayPlan(journal, 1)).toHaveLength(1);
		expect(replayPlan(journal, 3)).toHaveLength(3);
		expect(replayPlan(journal, 5)).toHaveLength(5);
		expect(replayPlan(journal, 99)).toHaveLength(5);
		// Le retype est rejoué par `afvt`, jamais par `afvn`.
		expect(replayPlan(journal, 5)[4]).toEqual({
			kind: "retype-var",
			command: "afvt sv_var double @ 0x404d10",
		});
	});

	test("un undo puis un redo au même curseur donnent le même plan", () => {
		const afterUndo = replayPlan(journal, 4);
		const afterRedo = replayPlan(journal, 5);
		expect(afterRedo.slice(0, 4)).toEqual(afterUndo);
		expect(replayPlan(journal, 4)).toEqual(afterUndo);
	});
});
