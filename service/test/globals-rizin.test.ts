/**
 * Famille « globales et données » (T4) : commandes `avga`/`avgn`/`avgt`/`avgm`
 * et `fr`, validations (nom C, type sans métacaractère, nom venu du binaire),
 * journal et rejeu. Aucune commande n'est construite depuis un texte client non
 * validé.
 */
import { describe, expect, test } from "bun:test";
import {
	journalRecord,
	journalStep,
	planRzGlobalEdit,
	replayPlan,
	type RzGlobalState,
	type RzJournal,
	type RzJournalEntry,
} from "../src/engines/rizin-journal";

const ADDRESS = 0x404050;
const at = "/address/0x404050";

const none: RzGlobalState = { address: ADDRESS, kind: "none", name: null, type: null, flagName: null };
const flag: RzGlobalState = {
	address: ADDRESS,
	kind: "flag",
	name: "g_count",
	type: null,
	flagName: "obj.g_count",
};
const global: RzGlobalState = { address: ADDRESS, kind: "global", name: "g_raw", type: "int", flagName: null };

function plan(action: Parameters<typeof planRzGlobalEdit>[0], state: RzGlobalState, value = "") {
	const result = planRzGlobalEdit(action, state, value);
	if (!result.ok) throw new Error(`${result.code}: ${result.message}`);
	return result;
}

function journal(entries: RzJournalEntry[]): RzJournal {
	return { entries, cursor: entries.length };
}

describe("commandes globales", () => {
	test("create-global : avga <nom> <type> @ adresse (type JSON)", () => {
		const result = plan("create-global", none, JSON.stringify({ name: "g_new", type: "int" }));
		expect(result.commands).toEqual(['avga g_new "int" @ 0x404050']);
		expect(result.before).toBe("none");
		expect(result.after).toBe("global:g_new:int");
	});

	test("convert-global : avga avec le nom court du flag", () => {
		const result = plan("convert-global", flag, "char[4]");
		expect(result.commands).toEqual(['avga g_count "char[4]" @ 0x404050']);
		expect(result.before).toBe("flag:obj.g_count");
	});

	test("rename-global, retype-global, delete-global", () => {
		expect(plan("rename-global", global, "g_renamed").commands).toEqual(["avgn g_raw g_renamed"]);
		expect(plan("retype-global", global, "char[4]").commands).toEqual(['avgt g_raw "char[4]"']);
		expect(plan("delete-global", global).commands).toEqual(["avgm g_raw"]);
	});

	test("rename-flag : fr avec le nom brut du flag", () => {
		const result = plan("rename-flag", flag, "compteur");
		expect(result.commands).toEqual(["fr obj.g_count compteur"]);
		expect(result.after).toBe("flag:compteur");
	});

	test("refus d'un nom C invalide et d'un type avec métacaractère", () => {
		const badName = planRzGlobalEdit("create-global", none, JSON.stringify({ name: "1bad", type: "int" }));
		expect(badName.ok).toBe(false);
		if (!badName.ok) expect(badName.code).toBe("invalid-name");
		const badType = planRzGlobalEdit("retype-global", global, "int;wx 90");
		expect(badType.ok).toBe(false);
		if (!badType.ok) expect(badType.code).toBe("invalid-type");
		const emptyType = planRzGlobalEdit("create-global", none, JSON.stringify({ name: "g", type: "  " }));
		expect(emptyType.ok).toBe(false);
	});

	test("refus d'un nom ou type venu du binaire avec métacaractère", () => {
		const unsafe = planRzGlobalEdit(
			"rename-flag",
			{ ...flag, flagName: "obj.g;wx 90" },
			"g",
		);
		expect(unsafe.ok).toBe(false);
		if (!unsafe.ok) expect(unsafe.code).toBe("unsafe-name");
		const unsafeType = planRzGlobalEdit("retype-global", { ...global, type: "int`" }, "int");
		expect(unsafeType.ok).toBe(false);
	});

	test("create/convert refusés sur une globale typée, rename sur une adresse sans globale", () => {
		const already = planRzGlobalEdit("create-global", global, JSON.stringify({ name: "g", type: "int" }));
		expect(already.ok).toBe(false);
		if (!already.ok) expect(already.code).toBe("already-global");
		const missing = planRzGlobalEdit("rename-global", none, "g");
		expect(missing.ok).toBe(false);
		if (!missing.ok) expect(missing.code).toBe("not-a-global");
	});
});

describe("journal et rejeu des globales", () => {
	test("avga, avgn, avgt : commandes rejouées, undo/redo bornés", () => {
		const create = plan("create-global", none, JSON.stringify({ name: "g", type: "int" }));
		const rename = plan("rename-global", { ...global, name: "g" }, "g2");
		const retype = plan("retype-global", { ...global, name: "g2" }, "char[4]");
		let current = journal([]);
		for (const [action, result] of [
			["create-global", create],
			["rename-global", rename],
			["retype-global", retype],
		] as const) {
			current = journalRecord(current, {
				action,
				target: at,
				label: result.label,
				before: result.before,
				after: result.after,
				commands: result.commands,
			});
		}
		expect(replayPlan(current).map((step) => step.command)).toEqual([
			'avga g "int" @ 0x404050',
			"avgn g g2",
			'avgt g2 "char[4]"',
		]);
		expect(replayPlan(current, 1).map((step) => step.command)).toEqual(['avga g "int" @ 0x404050']);
		expect(journalStep({ ...current, cursor: 1 }, "undo")?.entry.action).toBe("create-global");
		expect(journalStep({ ...current, cursor: 2 }, "redo")?.entry.action).toBe("retype-global");
	});
});
