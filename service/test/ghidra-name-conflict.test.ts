/**
 * `uv-ghidra-name-conflict` : Ghidra accepte un renommage vers un nom existant
 * **sans rien appliquer**. Le service répondait donc 200, journalisait une entrée
 * `before === after` et `canUndo` passait à `true` sans modification. Le contrat
 * (`docs/CONTRACT-edit.md`) attend `409 name-conflict`, comme rev.ng.
 */
import { describe, expect, test } from "bun:test";
import { ghidraNameConflict, noOpRenameError, parseGhidraModel } from "../src/engines/ghidra-model";

const MODEL = {
	modelVersion: 4,
	program: "ls",
	imageBase: "0x100000",
	functions: [
		{
			entry: "00106e80",
			name: "FUN_00106e80",
			size: 0x40,
			c: "",
			tokens: [],
			params: [{ name: "param_1", type: "int" }],
			locals: [
				{ name: "local_40", type: "long", size: 8 },
				{ name: "local_48", type: "char[8]", size: 8 },
			],
			highvars: [
				{ name: "cVar1", type: "char", size: 1, param: false },
				{ name: "pcVar6", type: "char *", size: 8, param: false },
			],
		},
		{
			entry: "00104000",
			name: "main",
			size: 0x20,
			c: "",
			tokens: [],
			params: [],
			locals: [],
			highvars: [],
		},
	],
	imports: [],
	exports: [],
	segments: [],
	strings: [],
	names: [],
	literals: [],
	calls: [],
	xrefs: [],
	disasm: [],
};
const model = parseGhidraModel(JSON.stringify(MODEL))!;
const IMAGE_BASE = 0x100000;
const BASE = 0x400000;
const FN = "/function/0x406e80:Code_x86_64";

describe("ghidraNameConflict", () => {
	test("une locale vers une autre locale existante", () => {
		expect(ghidraNameConflict(model, IMAGE_BASE, BASE, `${FN}/local/local_40`, "local_48")).toContain(
			"variable locale",
		);
	});

	test("une locale vers un paramètre existant", () => {
		expect(ghidraNameConflict(model, IMAGE_BASE, BASE, `${FN}/local/local_40`, "param_1")).toContain(
			"paramètre",
		);
	});

	test("un paramètre vers une variable du décompilateur existante", () => {
		expect(ghidraNameConflict(model, IMAGE_BASE, BASE, `${FN}/param/0`, "pcVar6")).toContain(
			"décompilateur",
		);
	});

	test("une variable du décompilateur vers une locale existante", () => {
		expect(ghidraNameConflict(model, IMAGE_BASE, BASE, `${FN}/local/cVar1`, "local_48")).not.toBeNull();
	});

	test("le nom d'une fonction vers une autre fonction du programme", () => {
		expect(ghidraNameConflict(model, IMAGE_BASE, BASE, FN, "main")).toContain("fonction");
	});

	test("garder son propre nom n'est pas un conflit", () => {
		expect(ghidraNameConflict(model, IMAGE_BASE, BASE, `${FN}/local/local_40`, "local_40")).toBeNull();
		expect(ghidraNameConflict(model, IMAGE_BASE, BASE, FN, "FUN_00106e80")).toBeNull();
	});

	test("un nom libre n'est pas un conflit", () => {
		expect(ghidraNameConflict(model, IMAGE_BASE, BASE, `${FN}/local/local_40`, "renamed")).toBeNull();
		expect(ghidraNameConflict(model, IMAGE_BASE, BASE, FN, "thomas_fn")).toBeNull();
	});

	test("une cible illisible ne prétend pas connaître la réponse", () => {
		// Une adresse inconnue du modèle : pas de conflit inventé.
		expect(ghidraNameConflict(model, IMAGE_BASE, BASE, "/function/0x999999", "local_48")).toBeNull();
	});
});

// ---------------------------------------------------------------------------
// Garde-fou (c) : valeur appliquée == ancienne alors que la demande différait.
// ---------------------------------------------------------------------------
describe("noOpRenameError", () => {
	test("moteur silencieux : erreur explicite", () => {
		const message = noOpRenameError("local_40", "local_48", "local_40");
		expect(message).not.toBeNull();
		expect(message).toContain("local_40");
	});

	test("renommage réellement appliqué : pas d'erreur", () => {
		expect(noOpRenameError("local_40", "local_48", "local_48")).toBeNull();
	});

	test("même valeur demandée : ce n'est pas une erreur (200 sans entrée)", () => {
		expect(noOpRenameError("local_40", "local_40", "local_40")).toBeNull();
	});
});
