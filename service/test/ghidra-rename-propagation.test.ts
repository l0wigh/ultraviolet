/**
 * UV-001 : un renommage de fonction doit suivre dans toutes les copies du nom du modèle
 * (`names[]`, `calls[].callees[]`), sinon le listing ASM des appelants garde l'ancien nom.
 */
import { describe, expect, test } from "bun:test";
import { ghidraNames, parseGhidraModel, syncFunctionNameCopies } from "../src/engines/ghidra-model";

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
