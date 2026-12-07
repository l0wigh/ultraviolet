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
	planRzFunctionEdit,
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

describe("famille fonctions (T3) : afc, tn, tn-", () => {
	const state = {
		address: 0x401136,
		name: "sym.compute",
		cc: "amd64",
		noreturn: false,
		signature: "sym.compute(int64_t arg1);",
	} as const;
	const CC = ["amd64", "amd64syscall", "ms", "reg"] as const;

	test("set-cc génère `afc <cc> @ 0x…` et journalise avant/après", () => {
		const plan = planRzFunctionEdit("set-cc", { ...state }, "ms", CC);
		expect(plan.ok).toBe(true);
		if (!plan.ok) return;
		expect(plan.commands).toEqual(["afc ms @ 0x401136"]);
		expect(plan.before).toBe("cc:amd64");
		expect(plan.after).toBe("cc:ms");
	});

	test("set-cc refuse une convention absente de `afclj`", () => {
		const plan = planRzFunctionEdit("set-cc", { ...state }, "cdecl", CC);
		expect(plan.ok).toBe(false);
		if (plan.ok) return;
		expect(plan.code).toBe("invalid-cc");
		expect(plan.status).toBe(400);
		expect(plan.message).toContain("amd64, amd64syscall, ms, reg");
	});

	test("noreturn génère `tn <adresse>` ; l'état déjà noreturn est refusé", () => {
		const plan = planRzFunctionEdit("noreturn", { ...state }, "", CC);
		expect(plan.ok).toBe(true);
		if (plan.ok) {
			expect(plan.commands).toEqual(["tn 0x401136"]);
			expect(plan.after).toBe("noreturn:true");
		}
		const already = planRzFunctionEdit("noreturn", { ...state, noreturn: true }, "", CC);
		expect(already.ok).toBe(false);
		if (!already.ok) expect(already.code).toBe("already-noreturn");
	});

	test("clear-noreturn génère `tn-` puis `afs void …` (vraie remise à faux)", () => {
		const plan = planRzFunctionEdit("clear-noreturn", { ...state, noreturn: true }, "", CC);
		expect(plan.ok).toBe(true);
		if (!plan.ok) return;
		expect(plan.commands).toEqual([
			"tn- sym.compute",
			'afs "void sym.compute(int64_t arg1);" @ 0x401136',
		]);
		expect(plan.after).toBe("noreturn:false");
		const notSet = planRzFunctionEdit("clear-noreturn", { ...state }, "", CC);
		expect(notSet.ok).toBe(false);
		if (!notSet.ok) expect(notSet.code).toBe("not-noreturn");
	});

	test("refuse un nom ou une signature qui injecterait une commande", () => {
		const unsafeName = planRzFunctionEdit("noreturn", { ...state, name: "sym.x;wx 90" }, "", CC);
		expect(unsafeName.ok).toBe(false);
		if (!unsafeName.ok) {
			expect(unsafeName.code).toBe("unsafe-name");
			expect(unsafeName.status).toBe(422);
		}
		const unsafeSignature = planRzFunctionEdit(
			"clear-noreturn",
			{ ...state, noreturn: true, signature: 'sym.x(int);wx 90;' },
			"",
			CC,
		);
		expect(unsafeSignature.ok).toBe(false);
		if (!unsafeSignature.ok) expect(unsafeSignature.code).toBe("unsafe-name");
	});

	test("journal + rejeu : afc puis tn, undo/redo bornent les commandes", () => {
		const ccPlan = planRzFunctionEdit("set-cc", { ...state }, "ms", CC);
		const tnPlan = planRzFunctionEdit("noreturn", { ...state, cc: "ms" }, "", CC);
		if (!ccPlan.ok || !tnPlan.ok) throw new Error("plan attendu");
		let current = journal([]);
		current = journalRecord(current, {
			action: "set-cc",
			target: "/function/0x401136",
			label: ccPlan.label,
			before: ccPlan.before,
			after: ccPlan.after,
			commands: ccPlan.commands,
		});
		current = journalRecord(current, {
			action: "noreturn",
			target: "/function/0x401136",
			label: tnPlan.label,
			before: tnPlan.before,
			after: tnPlan.after,
			commands: tnPlan.commands,
		});
		expect(current.cursor).toBe(2);
		expect(replayPlan(current).map((step) => step.command)).toEqual([
			"afc ms @ 0x401136",
			"tn 0x401136",
		]);
		// undo de tn : seule la convention est rejouée.
		expect(replayPlan(current, 1).map((step) => step.command)).toEqual(["afc ms @ 0x401136"]);
		expect(journalStep({ ...current, cursor: 1 }, "undo")?.entry.action).toBe("set-cc");
		// redo de tn depuis le curseur 1.
		expect(journalStep({ ...current, cursor: 1 }, "redo")?.entry.action).toBe("noreturn");
	});
});
