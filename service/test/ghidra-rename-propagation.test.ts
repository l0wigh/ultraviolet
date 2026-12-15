/**
 * UV-001 : un renommage de fonction doit suivre dans toutes les copies du nom du modèle
 * (`names[]`, `calls[].callees[]`), sinon le listing ASM des appelants garde l'ancien nom.
 */
import { describe, expect, test } from "bun:test";
import { functionCallerEntries, ghidraNames, markFunctionsStale, parseGhidraModel, syncFunctionNameCopies } from "../src/engines/ghidra-model";

const fn = (entry: string, name: string) => ({ entry, name, size: 4, signature: "", c: "", tokens: [], warnings: [], decompiled: true });

const rawModel = (calleeName: string, namesName: string) =>
	JSON.stringify({
		modelVersion: 1,
		program: "t",
		imageBase: "00100000",
		functions: [fn("0010b3f0", "ren_ok"), fn("0010b7d0", "caller")],
		names: [
			{ address: "0010b3f0", name: namesName, type: "Function" },
			{ address: "0010b3f0", name: "FUN_0010b3f0", type: "Label" },
			{ address: "0010b7d0", name: "caller", type: "Function" },
		],
		calls: [
			{ entry: "0010b7d0", callees: [{ site: "0010b828", to: "0010b3f0", name: calleeName }, { site: "0010b900", to: "0010bbbb", name: "other" }] },
		],
	});

describe("syncFunctionNameCopies", () => {
	test("met à jour names[] (Function seulement) et les callees ciblant l'entrée", () => {
		const model = JSON.parse(rawModel("FUN_0010b3f0", "FUN_0010b3f0"));
		expect(syncFunctionNameCopies(model, "0010B3F0", "ren_ok")).toBe(2);
		expect(model.names[0].name).toBe("ren_ok");
		expect(model.names[1].name).toBe("FUN_0010b3f0"); // un Label n'est pas un nom de fonction
		expect(model.names[2].name).toBe("caller");
		expect(model.calls[0].callees[0].name).toBe("ren_ok");
		expect(model.calls[0].callees[1].name).toBe("other");
	});

	test("idempotent : second appel = 0 changement", () => {
		const model = JSON.parse(rawModel("FUN_0010b3f0", "FUN_0010b3f0"));
		syncFunctionNameCopies(model, "0010b3f0", "x");
		expect(syncFunctionNameCopies(model, "0010b3f0", "x")).toBe(0);
	});

	test("undo : rendre l'ancien nom propage aussi", () => {
		const model = JSON.parse(rawModel("ren_ok", "ren_ok"));
		expect(syncFunctionNameCopies(model, "0010b3f0", "FUN_0010b3f0")).toBe(2);
		expect(model.calls[0].callees[0].name).toBe("FUN_0010b3f0");
	});

	test("appel en fin de fonction (jmp) et via PLT : seul `to` compte", () => {
		const model = { names: [], calls: [{ callees: [{ to: "00104680", name: "free" }, { to: "00104680", name: "free" }] }] };
		expect(syncFunctionNameCopies(model, "00104680", "ren_free")).toBe(2);
	});
});

describe("réconciliation au chargement d'un modèle déjà périmé", () => {
	test("ghidraNames ne renvoie plus l'ancien nom pour une fonction renommée", () => {
		const model = parseGhidraModel(rawModel("FUN_0010b3f0", "FUN_0010b3f0"));
		expect(model).not.toBeNull();
		expect(model!.names.find((n) => n.address === "0010b3f0" && n.type === "Function")?.name).toBe("ren_ok");
		expect(model!.calls[0]!.callees![0]!.name).toBe("ren_ok");
		const names = ghidraNames(model!, { base: 0x400000 } as never).filter((n) => n.address === "0x40b3f0" && n.kind !== "label");
		expect(names.every((n) => n.name !== "FUN_0010b3f0")).toBe(true);
	});

	test("un modèle cohérent n'est pas modifié", () => {
		const text = rawModel("ren_ok", "ren_ok");
		const model = parseGhidraModel(text)!;
		expect(model.names[0]!.name).toBe("ren_ok");
		expect(model.calls[0]!.callees![1]!.name).toBe("other");
	});
});

describe("appelants d'une fonction renommée (C périmé)", () => {
	const model = () => ({
		decompileOnDemand: true,
		functions: [
			{ entry: "00104000", name: "a", size: 0x20, c: "a()", tokens: [{ text: "a" }], decompiled: true, attempted: true },
			{ entry: "00104100", name: "target", size: 0x10, c: "t()", tokens: [], decompiled: true, attempted: true },
			{ entry: "00104200", name: "b", size: 0x40, c: "b()", tokens: [{ text: "b" }], decompiled: true, attempted: true },
			{ entry: "00104300", name: "c", size: 0x10, c: "c()", tokens: [], decompiled: true, attempted: true },
		],
		xrefs: [
			{ from: "00104210", to: "00104100", isCall: true, targetFunction: "00104100" }, // dans b
			{ from: "0010400c", to: "0x00104100", isCall: false, targetFunction: null }, // pointeur, dans a
			{ from: "00104108", to: "00104100", isCall: true, targetFunction: "00104100" }, // récursion : exclue
			{ from: "00104310", to: "00104000", isCall: true, targetFunction: "00104000" }, // c appelle a, pas target
			{ from: "00104004", to: "Stack[0x4]", isCall: false, targetFunction: null },
			{ from: "00109999", to: "00104100", isCall: true, targetFunction: "00104100" }, // hors de toute fonction
		],
		calls: [{ entry: "00104200", callees: [{ to: "00104100" }] }, { entry: "00104300", callees: [{ to: "00104000" }] }],
	});

	test("functionCallerEntries : appels, pointeurs et calls[], sans doublon, sans elle-même ni les étrangers", () => {
		expect(functionCallerEntries(model(), "00104100")).toEqual(["00104000", "00104200"]);
		expect(functionCallerEntries(model(), "0x104100")).toEqual(["00104000", "00104200"]);
		expect(functionCallerEntries(model(), "00104300")).toEqual([]);
	});

	test("markFunctionsStale : vide le C des appelants d'un modèle allégé et rien d'autre", () => {
		const m = model();
		expect(markFunctionsStale(m, functionCallerEntries(m, "00104100"))).toBe(2);
		const [a, target, b, c] = m.functions as Array<Record<string, unknown>>;
		for (const stale of [a, b]) expect(stale).toMatchObject({ c: "", tokens: [], decompiled: false });
		expect("attempted" in a!).toBe(false);
		expect(target).toMatchObject({ c: "t()", decompiled: true });
		expect(c).toMatchObject({ c: "c()", decompiled: true });
	});

	test("un modèle à export complet n'est pas touché (le C n'y est pas redemandable)", () => {
		const m = { ...model(), decompileOnDemand: undefined };
		expect(markFunctionsStale(m, ["00104200"])).toBe(0);
		expect((m.functions[2] as { c: string }).c).toBe("b()");
	});
});
