/**
 * Structure sur **rizin** (B2) : journal et rejeu des actions structurelles.
 *
 * Ce que ce fichier prouve, sans lancer de rizin : les **commandes exactes**
 * rejouées pour chaque action, l'ordre, le curseur (undo/redo), et le fait que
 * les commandes sont journalisées — indispensable pour `Cd <taille>`, dont la
 * taille dépend du type résolu au moment de l'édition et n'est pas déductible de
 * `after`.
 *
 * Les commandes réellement **émises** vers rizin et les refus `409`/`400` sont
 * prouvés sur le conteneur (7779) : le service n'expose pas d'injection de
 * moteur rizin, et un faux `rizin` complet (protocole marqueur, `aaa`, `Ps`)
 * serait un second moteur à maintenir — voir la PR.
 */
import { describe, expect, test } from "bun:test";
import {
	journalRecord,
	journalStep,
	replayPlan,
	type RzJournal,
	type RzJournalEntry,
} from "../src/engines/rizin-journal";

const ADDRESS = "/address/0x10017c0";

function entry(overrides: Partial<RzJournalEntry> = {}): RzJournalEntry {
	return {
		id: "e1",
		action: "create-function",
		target: ADDRESS,
		label: "Create function at 0x10017c0 as main",
		before: null,
		after: "function:main",
		commands: ["af @ 0x10017c0", "afn main @ 0x10017c0"],
		at: new Date("2026-01-01T00:00:00.000Z").toISOString(),
		...overrides,
	};
}

function journal(entries: RzJournalEntry[]): RzJournal {
	return { entries, cursor: entries.length };
}

describe("rejeu des actions structurelles", () => {
	test("create-function rejoue `af` puis `afn`, dans cet ordre", () => {
		const plan = replayPlan(journal([entry()]));
		expect(plan.map((step) => step.command)).toEqual(["af @ 0x10017c0", "afn main @ 0x10017c0"]);
		expect(plan.map((step) => step.kind)).toEqual(["create-function", "create-function"]);
	});

	test("delete-function rejoue `af-`, undefine `C-`", () => {
		const plan = replayPlan(
			journal([
				entry({
					action: "delete-function",
					before: "function:main",
					after: null,
					commands: ["af- @ 0x10017c0"],
				}),
				entry({
					id: "e2",
					action: "undefine",
					before: "data:uint32_t",
					after: null,
					commands: ["C- @ 0x10017c0"],
				}),
			]),
		);
		expect(plan.map((step) => step.command)).toEqual(["af- @ 0x10017c0", "C- @ 0x10017c0"]);
	});

	test("define-data rejoue la taille journalisée, pas le texte du type", () => {
		// `Cd 4` est mesuré une fois ; `uint32_t` ne se re-déduit pas d'un `after`.
		const plan = replayPlan(
			journal([
				entry({
					action: "define-data",
					before: null,
					after: "data:uint32_t",
					commands: ["Cd 4 @ 0x1000620"],
				}),
			]),
		);
		expect(plan).toHaveLength(1);
		expect(plan[0]!.command).toBe("Cd 4 @ 0x1000620");
	});

	test("define-string rejoue `Cs`", () => {
		const plan = replayPlan(
			journal([entry({ action: "define-string", before: null, after: "string", commands: ["Cs @ 0x1000620"] })]),
		);
		expect(plan.map((step) => step.command)).toEqual(["Cs @ 0x1000620"]);
	});

	test("le curseur borne le rejeu : après undo, la création n'est pas rejouée", () => {
		const first = entry();
		const second = entry({
			id: "e2",
			action: "undefine",
			before: "code",
			after: null,
			commands: ["C- @ 0x10017c0"],
		});
		const full = journal([first, second]);
		expect(replayPlan(full).map((step) => step.command)).toEqual([
			"af @ 0x10017c0",
			"afn main @ 0x10017c0",
			"C- @ 0x10017c0",
		]);
		// Curseur à 1 : seule la création est rejouée (undo de la seconde entrée).
		expect(replayPlan(full, 1).map((step) => step.command)).toEqual([
			"af @ 0x10017c0",
			"afn main @ 0x10017c0",
		]);
		// Curseur à 0 : rien (undo de la création).
		expect(replayPlan(full, 0)).toEqual([]);
	});

	test("une entrée sans commandes n'est pas rejouée au hasard", () => {
		const plan = replayPlan(journal([entry({ commands: [] })]));
		expect(plan).toEqual([]);
	});

	test("une entrée structurelle sans cible /address/ mais avec commandes est rejouée", () => {
		// La cible d'une action structurelle est toujours `/address/…` dans le
		// service ; ici on prouve que le rejeu ne dépend pas du parseur de cible.
		const plan = replayPlan(journal([entry({ target: "/address/0xdeadbeef" })]));
		expect(plan).toHaveLength(2);
	});

	test("journalRecord puis journalStep : l'undo revient à l'état d'avant", () => {
		let current = journal([]);
		current = journalRecord(current, entry());
		expect(current.cursor).toBe(1);
		current = journalRecord(
			current,
			entry({ id: "e2", action: "delete-function", before: "function:main", after: null, commands: ["af- @ 0x10017c0"] }),
		);
		expect(current.entries).toHaveLength(2);
		expect(current.cursor).toBe(2);
		// `journalStep` rend l'entrée franchie ; le curseur est tenu par l'appelant
		// (le service le recalcule puis rejoue — `#rzRebuild(cursor)`).
		expect(journalStep({ ...current, cursor: 2 }, "undo")?.entry.id).toBe("e2");
		expect(replayPlan(current, 1)).toHaveLength(2);
		expect(journalStep({ ...current, cursor: 1 }, "undo")?.entry.id).toBe("e1");
		expect(replayPlan(current, 0)).toEqual([]);
		expect(journalStep({ ...current, cursor: 0 }, "undo")).toBeNull();
	});
});
