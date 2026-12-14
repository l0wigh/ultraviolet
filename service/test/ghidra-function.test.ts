/**
 * Logique pure des attributs de fonction et du frame (G7, `engines/ghidra-function.ts`) : cibles, requêtes de
 * session, adresses, validation du corps de `POST …/frame`, côtés de journal et requêtes de rejeu.
 */
import { describe, expect, test } from "bun:test";
import {
	FUNCTION_ERROR_STATUS,
	attributeLabel,
	attributeRequest,
	deserialiseVariable,
	frameJournalAction,
	frameLabel,
	frameTarget,
	frameToService,
	functionAddressFromId,
	functionAddressFromTarget,
	infoToService,
	isFunctionAction,
	parseFrameRequest,
	parseFrameTarget,
	replayRequest,
	sameVariable,
	serialiseVariable,
	type FrameVariable,
} from "../src/engines/ghidra-function";
import { RESERVED_SEGMENTS } from "../src/engines/ghidra-types";

const VAR: FrameVariable = { offset: -8, name: "local_8", type: "long", size: 8, kind: "local" };

describe("actions et statuts", () => {
	test("isFunctionAction reconnaît les 9 actions de journal G7 et rien d'autre", () => {
		for (const action of ["set-cc", "noreturn", "clear-noreturn", "inline", "varargs", "frame-rename", "frame-retype", "frame-create", "frame-delete"]) {
			expect(isFunctionAction(action)).toBe(true);
		}
		for (const action of ["rename", "create-type", "signature", "frame", "restore"]) expect(isFunctionAction(action)).toBe(false);
	});

	test("FUNCTION_ERROR_STATUS suit le contrat", () => {
		expect(FUNCTION_ERROR_STATUS).toMatchObject({
			"function-not-found": 404,
			"invalid-value": 400,
			"invalid-name": 400,
			"invalid-type": 400,
			"invalid-offset": 400,
			"variable-not-found": 404,
			"variable-exists": 409,
			"name-conflict": 409,
			"unsupported-attribute": 400,
			"already-noreturn": 409,
			"not-noreturn": 409,
		});
	});

	test("`target` est un segment réservé des routes de types", () => {
		expect(RESERVED_SEGMENTS).toContain("target");
	});
});

describe("cibles et identifiants", () => {
	test("functionAddressFromTarget : /function/0x…[:espace] et /address/0x…", () => {
		expect(functionAddressFromTarget("/function/0x406920")).toBe("0x406920");
		expect(functionAddressFromTarget("/function/0x406920:ram")).toBe("0x406920");
		expect(functionAddressFromTarget("/address/0x406920")).toBe("0x406920");
		expect(functionAddressFromTarget("/function/0x00406920")).toBe("0x406920");
		expect(functionAddressFromTarget("/function/0x406920/local/x")).toBeNull();
		expect(functionAddressFromTarget("/global/0x406920")).toBeNull();
		expect(functionAddressFromTarget("main")).toBeNull();
	});

	test("functionAddressFromId : `0x406920` nu ou cible décodée", () => {
		expect(functionAddressFromId("0x406920")).toBe("0x406920");
		expect(functionAddressFromId("/function/0x406920:ram")).toBe("0x406920");
		expect(functionAddressFromId("main")).toBeNull();
		expect(functionAddressFromId("")).toBeNull();
	});

	test("frameTarget / parseFrameTarget font l'aller-retour (offsets négatifs compris)", () => {
		expect(frameTarget("0x406920", -8)).toBe("/function/0x406920/frame/-8");
		expect(parseFrameTarget("/function/0x406920/frame/-8")).toEqual({ address: "0x406920", offset: -8 });
		expect(parseFrameTarget("/function/0x406920/frame/16")).toEqual({ address: "0x406920", offset: 16 });
		expect(parseFrameTarget("/function/0x406920/frame/x")).toBeNull();
		expect(parseFrameTarget("/function/0x406920")).toBeNull();
	});
});

describe("attributs", () => {
	test("attributeRequest : chaque action devient un attribut `function.set`", () => {
		expect(attributeRequest("set-cc", "__stdcall")).toEqual({ ok: true, attribute: "callingConvention", value: "__stdcall" });
		expect(attributeRequest("noreturn", "")).toEqual({ ok: true, attribute: "noReturn", value: true });
		expect(attributeRequest("clear-noreturn", "")).toEqual({ ok: true, attribute: "noReturn", value: false });
		expect(attributeRequest("inline", "true")).toEqual({ ok: true, attribute: "inline", value: true });
		expect(attributeRequest("inline", "false")).toEqual({ ok: true, attribute: "inline", value: false });
		expect(attributeRequest("varargs", "true")).toEqual({ ok: true, attribute: "varArgs", value: true });
	});

	test("attributeRequest : convention vide et booléen mal formé → invalid-value", () => {
		expect(attributeRequest("set-cc", "  ")).toMatchObject({ ok: false, code: "invalid-value" });
		expect(attributeRequest("inline", "yes")).toMatchObject({ ok: false, code: "invalid-value" });
		expect(attributeRequest("varargs", "")).toMatchObject({ ok: false, code: "invalid-value" });
	});

	test("attributeLabel : libellés lisibles", () => {
		expect(attributeLabel("set-cc", "main", "__cdecl")).toBe("Set calling convention of main to __cdecl");
		expect(attributeLabel("noreturn", "exit", "true")).toBe("Mark exit as noreturn");
		expect(attributeLabel("clear-noreturn", "exit", "false")).toBe("Clear noreturn on exit");
		expect(attributeLabel("inline", "f", "true")).toBe("Mark f as inline");
		expect(attributeLabel("varargs", "f", "false")).toBe("Clear varargs on f");
	});
});

describe("adresses", () => {
	test("infoToService / frameToService : adresse Ghidra → adresse du service, reste inchangé", () => {
		// imageBase 0x100000, base de la carte 0x400000 : 0x106e80 → 0x406e80
		const info = { address: "0x106e80", name: "f", callingConvention: "__cdecl", callingConventions: ["__cdecl"], noReturn: false, inline: false, varArgs: false, isThunk: false, signature: "void f(void)" };
		expect(infoToService(info, 0x100000, 0x400000)).toEqual({ ...info, address: "0x406e80" });
		const frame = { address: "0x106e80", name: "f", frame: { localSize: 16, parameterSize: 8, parameterOffset: 8, returnAddressOffset: 0, growsNegative: true }, variables: [VAR] };
		expect(frameToService(frame, 0x100000, 0x400000)).toEqual({ ...frame, address: "0x406e80" });
	});
});

describe("corps de POST …/frame", () => {
	test("parseFrameRequest : les 4 actions valides", () => {
		expect(parseFrameRequest({ action: "rename", offset: -8, name: "n" })).toEqual({ ok: true, action: "rename", offset: -8, name: "n" });
		expect(parseFrameRequest({ action: "retype", offset: -8, type: "int" })).toEqual({ ok: true, action: "retype", offset: -8, type: "int" });
		expect(parseFrameRequest({ action: "create", offset: -24, name: "n", type: "int" })).toEqual({ ok: true, action: "create", offset: -24, name: "n", type: "int" });
		expect(parseFrameRequest({ action: "delete", offset: -8 })).toEqual({ ok: true, action: "delete", offset: -8 });
	});

	test("parseFrameRequest : champs manquants ou mal typés → invalid-request", () => {
		for (const body of [{}, { action: "nope", offset: 0 }, { action: "delete" }, { action: "delete", offset: 1.5 }, { action: "rename", offset: 0 }, { action: "retype", offset: 0, type: " " }, { action: "create", offset: 0, name: "a" }]) {
			expect(parseFrameRequest(body as Record<string, unknown>)).toMatchObject({ ok: false, code: "invalid-request" });
		}
	});

	test("frameJournalAction préfixe `frame-`", () => {
		expect(frameJournalAction("rename")).toBe("frame-rename");
		expect(frameJournalAction("delete")).toBe("frame-delete");
	});
});

describe("côtés de journal du frame", () => {
	test("serialiseVariable / deserialiseVariable : aller-retour, `null` = absente", () => {
		expect(deserialiseVariable(serialiseVariable(VAR))).toEqual(VAR);
		expect(deserialiseVariable(serialiseVariable(null))).toBeNull();
		expect(deserialiseVariable("pas du json")).toBeUndefined();
		expect(deserialiseVariable("[1]")).toBeUndefined();
		expect(deserialiseVariable(null)).toBeUndefined();
	});

	test("sameVariable compare tous les champs", () => {
		expect(sameVariable(VAR, { ...VAR })).toBe(true);
		expect(sameVariable(VAR, { ...VAR, name: "x" })).toBe(false);
		expect(sameVariable(VAR, { ...VAR, comment: "c" })).toBe(false);
		expect(sameVariable(null, null)).toBe(true);
		expect(sameVariable(VAR, null)).toBe(false);
	});

	test("frameLabel", () => {
		expect(frameLabel("rename", -8, VAR, { ...VAR, name: "count" })).toBe("Rename frame variable local_8 to count");
		expect(frameLabel("retype", -8, VAR, { ...VAR, type: "int" })).toBe("Retype frame variable local_8 to int");
		expect(frameLabel("create", -8, null, VAR)).toBe("Create frame variable local_8");
		expect(frameLabel("delete", -8, VAR, null)).toBe("Delete frame variable local_8");
	});
});

describe("rejeu undo / redo", () => {
	test("attribut : function.set avec le côté voulu (before pour undo, after pour redo)", () => {
		const entry = { action: "set-cc", target: "/function/0x406920:ram", before: "__cdecl", after: "__stdcall" };
		expect(replayRequest(entry, "undo")).toEqual({ op: "function.set", address: "0x406920", payload: { attribute: "callingConvention", value: "__cdecl" } });
		expect(replayRequest(entry, "redo")).toEqual({ op: "function.set", address: "0x406920", payload: { attribute: "callingConvention", value: "__stdcall" } });
	});

	test("noreturn / clear-noreturn / inline / varargs : booléens", () => {
		const noreturn = { action: "noreturn", target: "/function/0x406920", before: "false", after: "true" };
		expect(replayRequest(noreturn, "undo")!.payload).toEqual({ attribute: "noReturn", value: false });
		expect(replayRequest(noreturn, "redo")!.payload).toEqual({ attribute: "noReturn", value: true });
		const clear = { action: "clear-noreturn", target: "/address/0x406920", before: "true", after: "false" };
		expect(replayRequest(clear, "undo")!.payload).toEqual({ attribute: "noReturn", value: true });
		expect(replayRequest({ action: "inline", target: "/function/0x406920", before: "false", after: "true" }, "redo")!.payload).toEqual({ attribute: "inline", value: true });
		expect(replayRequest({ action: "varargs", target: "/function/0x406920", before: "true", after: "false" }, "redo")!.payload).toEqual({ attribute: "varArgs", value: false });
	});

	test("frame : function.frameEdit restore avec la variable du côté voulu (null = supprimer)", () => {
		const entry = { action: "frame-create", target: "/function/0x406920/frame/-8", before: serialiseVariable(null), after: serialiseVariable(VAR) };
		expect(replayRequest(entry, "undo")).toEqual({ op: "function.frameEdit", address: "0x406920", payload: { action: "restore", offset: -8, variable: null } });
		expect(replayRequest(entry, "redo")).toEqual({ op: "function.frameEdit", address: "0x406920", payload: { action: "restore", offset: -8, variable: VAR } });
	});

	test("entrée inexploitable → null", () => {
		expect(replayRequest({ action: "set-cc", target: "/function/0x406920", before: "", after: "x" }, "undo")).toBeNull();
		expect(replayRequest({ action: "noreturn", target: "/local/x", before: "false", after: "true" }, "undo")).toBeNull();
		expect(replayRequest({ action: "frame-delete", target: "/function/0x406920/frame/-8", before: "xx", after: "null" }, "undo")).toBeNull();
		expect(replayRequest({ action: "frame-delete", target: "/function/0x406920", before: "null", after: "null" }, "undo")).toBeNull();
		expect(replayRequest({ action: "rename", target: "/function/0x406920", before: "a", after: "b" }, "undo")).toBeNull();
		expect(replayRequest({ action: "inline", target: "/function/0x406920", before: null, after: "true" }, "undo")).toBeNull();
	});
});
