/** Logique pure du Data Type Manager (G6) : chemins, adresses, journal, rejeu. Aucune session. */
import { describe, expect, test } from "bun:test";
import {
	categoryOf,
	deltaSides,
	ghidraToService,
	isEmptyDelta,
	isTypeAction,
	normaliseDelta,
	parseSide,
	replaySteps,
	serialiseSide,
	serviceToGhidra,
	typePathFromSegments,
	typePathFromTarget,
	typePathToUrl,
	usagesToService,
} from "../src/engines/ghidra-types";

describe("chemins de type", () => {
	test("segments → path, path → URL encodée", () => {
		expect(typePathFromSegments(["auto", "astruct"])).toBe("/auto/astruct");
		expect(typePathToUrl("/auto/a struct")).toBe("/api/uv/types/auto/a%20struct");
		expect(typePathToUrl("/")).toBe("/api/uv/types");
	});
	test("catégorie d'un path", () => {
		expect(categoryOf("/auto/astruct")).toBe("/auto");
		expect(categoryOf("/int")).toBe("/");
	});
	test("cible /type/<nom ou path> de POST /edits", () => {
		expect(typePathFromTarget("/type/ctx_t")).toBe("/ctx_t");
		expect(typePathFromTarget("/type/auto/ctx_t")).toBe("/auto/ctx_t");
		expect(typePathFromTarget("/type//auto/ctx_t")).toBe("/auto/ctx_t");
		expect(typePathFromTarget("/function/0x1")).toBeNull();
	});
	test("actions de type reconnues", () => {
		expect(isTypeAction("apply-archive")).toBe(true);
		expect(isTypeAction("rename")).toBe(false);
	});
});

describe("adresses service ↔ Ghidra", () => {
	test("décalage 0x300000 dans les deux sens", () => {
		expect(ghidraToService("0x106920", 0x100000, 0x400000)).toBe("0x406920");
		expect(ghidraToService("00106920", 0x100000, 0x400000)).toBe("0x406920");
		expect(serviceToGhidra("0x406920", 0x100000, 0x400000)).toBe("0x106920");
		expect(serviceToGhidra("pas une adresse", 0x100000, 0x400000)).toBeNull();
	});
	test("les usages convertissent leur adresse, pas les champs (adresse nulle)", () => {
		const usages = usagesToService(
			[
				{ address: "0x106920", function: null, kind: "global" },
				{ address: null, function: null, kind: "field", owner: "/s" },
			],
			0x100000,
			0x400000,
		);
		expect(usages[0]!.address).toBe("0x406920");
		expect(usages[1]!.address).toBeNull();
	});
});

describe("delta de journal et rejeu", () => {
	const create = normaliseDelta({ types: [{ path: "/auto/s", before: null, after: "struct s { int a; };" }], applies: [] });
	const auto = normaliseDelta({
		types: [{ path: "/auto/astruct", before: null, after: "struct astruct { int a; };" }],
		applies: [{ target: "/function/0x106e80/local/param_1", before: "undefined8", after: "astruct *" }],
	});
	const archive = normaliseDelta({ types: [], applies: [], archive: { name: "generic_clib", added: ["/generic_clib/size_t"] } });

	test("un delta sans changement est vide ; une création ne l'est pas", () => {
		expect(isEmptyDelta(normaliseDelta({ types: [{ path: "/a", before: "x", after: "x" }], applies: [] }))).toBe(true);
		expect(isEmptyDelta(create)).toBe(false);
		expect(isEmptyDelta(normaliseDelta({ archive: { name: "g", added: [] } }))).toBe(true);
		expect(isEmptyDelta(normaliseDelta(undefined))).toBe(true);
	});

	test("les deux côtés survivent à la sérialisation", () => {
		const { before, after } = deltaSides(auto);
		expect(parseSide(serialiseSide(before))).toEqual(before);
		expect(parseSide(serialiseSide(after))!.applies[0]!.type).toBe("astruct *");
		expect(parseSide("pas du json")).toBeNull();
		expect(parseSide(null)).toBeNull();
		expect(parseSide('{"x":1}')).toBeNull();
	});

	test("annuler une création = suppression forcée", () => {
		const steps = replaySteps(deltaSides(create).before, "undo");
		expect(steps).toEqual([{ op: "types.delete", payload: { paths: ["/auto/s"], force: true }, tolerateMissing: true }]);
	});

	test("rétablir une création = définition (replace) dans sa catégorie", () => {
		const steps = replaySteps(deltaSides(create).after, "redo");
		expect(steps).toEqual([{ op: "types.define", payload: { declaration: "struct s { int a; };", replace: true, category: "/auto" } }]);
	});

	test("annuler un auto-struct : retype de la variable AVANT la suppression de la struct", () => {
		const steps = replaySteps(deltaSides(auto).before, "undo");
		expect(steps.map((step) => step.op)).toEqual(["types.apply", "types.delete"]);
		expect(steps[0]!.payload).toEqual({ target: "/function/0x106e80/local/param_1", type: "undefined8" });
	});

	test("rétablir un auto-struct : la struct d'abord, puis le retype", () => {
		expect(replaySteps(deltaSides(auto).after, "redo").map((step) => step.op)).toEqual(["types.define", "types.apply"]);
	});

	test("archive : annuler retire les types ajoutés, rétablir la ré-applique", () => {
		const { before, after } = deltaSides(archive);
		expect(replaySteps(before, "undo")).toEqual([{ op: "types.delete", payload: { paths: ["/generic_clib/size_t"], force: true }, tolerateMissing: true }]);
		expect(replaySteps(after, "redo")).toEqual([{ op: "types.archive", payload: { action: "apply", name: "generic_clib" } }]);
	});

	test("des déclarations de même catégorie partent dans une seule transaction", () => {
		const delta = normaliseDelta({
			types: [
				{ path: "/a", before: "struct a {int x;};", after: null },
				{ path: "/b", before: "struct b {int y;};", after: null },
			],
		});
		const steps = replaySteps(deltaSides(delta).before, "undo");
		expect(steps).toHaveLength(1);
		expect((steps[0]!.payload.declaration as string).split("\n")).toHaveLength(2);
	});
});
