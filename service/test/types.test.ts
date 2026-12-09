/**
 * Bloc Types (docs/CONTRACT-types.md) : analyseur d'expression de type,
 * construction de l'objet `Type`, et traduction des cibles prouvées.
 *
 * Les chemins et formes assertés ici sont ceux qui ont été **appliqués pour de
 * vrai** sur le daemon (docs/TYPES-NOTES.md, tableau §1).
 */
import { describe, expect, test } from "bun:test";
import { buildTypeObject, formatTypeObject, parseTypeExpression, PRIMITIVES } from "../src/model-types";
import {
	indexModel,
	invertChanges,
	parseLocation,
	serializeDiff,
	translate,
	currentType,
	currentValue,
	type TranslationContext,
} from "../src/edits";

const definitions = new Map<string, string>([["struct_767", "/TypeDefinitions/767"]]);

const parse = (text: string) => parseTypeExpression(text);
const build = (text: string, allowVoid = false) => {
	const parsed = parse(text);
	if (!parsed.ok) throw new Error(parsed.message);
	return buildTypeObject(parsed.spelled, definitions, { allowVoid });
};

describe("analyseur d'expression de type", () => {
	test("formes valides", () => {
		expect(parse("int32_t")).toEqual({
			ok: true,
			spelled: { name: "int32_t", isConst: false, pointers: 0, arrayLength: null },
		});
		expect(parse("uint32_t *")).toMatchObject({ ok: true, spelled: { pointers: 1 } });
		expect(parse("int8_t **")).toMatchObject({ ok: true, spelled: { name: "int8_t", pointers: 2 } });
		expect(parse("const int8_t *")).toMatchObject({ ok: true, spelled: { name: "int8_t", isConst: true, pointers: 1 } });
		expect(parse("int8_t const *")).toMatchObject({ ok: true, spelled: { name: "int8_t", isConst: true } });
		// Le modèle n'a pas de primitif `char` : le nom est refusé en unknown-type.
		expect(build("char")).toMatchObject({ ok: false, code: "unknown-type" });
		expect(parse("uint8_t[16]")).toMatchObject({ ok: true, spelled: { name: "uint8_t", arrayLength: 16 } });
		expect(parse("  int32_t   *  ")).toMatchObject({ ok: true, spelled: { pointers: 1 } });
	});

	test("formes invalides", () => {
		for (const text of ["", "   ", "**int", "int32_t[0]", "int32_t[]", "struct x y", "int32_t * * x", "[4]"]) {
			const result = parse(text);
			expect(result.ok).toBe(false);
			if (!result.ok) expect(result.code).toBe("invalid-type");
		}
	});
});

describe("objet Type du modèle", () => {
	test("primitif, pointeur, const, tableau", () => {
		expect(build("int32_t")).toEqual({
			ok: true,
			type: { Kind: "PrimitiveType", PrimitiveKind: "Signed", Size: 4 },
		});
		expect(build("int32_t *")).toEqual({
			ok: true,
			type: {
				Kind: "PointerType",
				PointerSize: 8,
				PointeeType: { Kind: "PrimitiveType", PrimitiveKind: "Signed", Size: 4 },
			},
		});
		const constInt8 = build("const int8_t *");
		expect(constInt8).toMatchObject({ ok: true, type: { Kind: "PointerType", PointerSize: 8 } });
		expect(build("uint8_t[16]")).toEqual({
			ok: true,
			type: {
				Kind: "ArrayType",
				ElementCount: 16,
				ElementType: { Kind: "PrimitiveType", PrimitiveKind: "Unsigned", Size: 1 },
			},
		});
		expect(build("struct_767 *")).toEqual({
			ok: true,
			type: {
				Kind: "PointerType",
				PointerSize: 8,
				PointeeType: { Kind: "DefinedType", Definition: "/TypeDefinitions/767" },
			},
		});
	});

	test("unknown-type et void interdit hors retour", () => {
		expect(build("truc_inconnu")).toEqual({
			ok: false,
			code: "unknown-type",
			message: 'Unknown type "truc_inconnu".',
		});
		expect(build("void")).toMatchObject({ ok: false, code: "unknown-type" });
		expect(build("void", true)).toMatchObject({ ok: true, type: { PrimitiveKind: "Void", Size: 0 } });
	});

	test("liste des primitifs et écriture C", () => {
		expect(PRIMITIVES.map((entry) => entry.name)).toEqual([
			"void",
			"int8_t",
			"uint8_t",
			"int16_t",
			"uint16_t",
			"int32_t",
			"uint32_t",
			"int64_t",
			"uint64_t",
			"float",
			"double",
			"generic8_t",
			"generic16_t",
			"generic32_t",
			"generic64_t",
		]);
		const int32 = build("int32_t");
		if (!int32.ok) throw new Error("build");
		expect(formatTypeObject(int32.type, definitions)).toBe("int32_t");
		const pointer = build("int32_t *");
		if (!pointer.ok) throw new Error("build");
		expect(formatTypeObject(pointer.type, definitions)).toBe("int32_t *");
		expect(formatTypeObject({ Kind: "DefinedType", Definition: "/TypeDefinitions/767" }, definitions)).toBe(
			"struct_767",
		);
	});
});

const modelYaml = `Version: 15
Segments:
  - Binary: "/Binaries/0"
    StartAddress: "0x400000:Generic64"
    Name: data
    FileSize: 128
    VirtualSize: 128
  - Binary: "/Binaries/0"
    StartAddress: "0x402000:Generic64"
    FileSize: 64
    VirtualSize: 64
Functions:
  - Entry: "0x401000:Code_x86_64"
    Name: alpha
TypeDefinitions:
  - ID: 25
    Kind: CABIFunctionDefinition
    ABI: SystemV_x86_64
    ReturnType:
      Kind: PrimitiveType
      PrimitiveKind: Generic
      Size: 8
    Arguments:
      - Index: 0
        Name: s
        Type:
          Kind: PointerType
          PointerSize: 8
          PointeeType:
            Kind: PrimitiveType
            IsConst: true
            PrimitiveKind: Signed
            Size: 1
`;

const model = indexModel(modelYaml);

const diffOf = (changes: Parameters<typeof serializeDiff>[0]): string => serializeDiff(changes);

describe("traduction des cibles prouvées", () => {
	test("parseLocation reconnaît les nouvelles cibles", () => {
		expect(parseLocation("/local-variable/0x4000f0:Code_x86_64/3")).toEqual({
			kind: "localVariable",
			functionId: "0x4000f0:Code_x86_64",
			index: 3,
		});
		expect(parseLocation("/segment/1")).toEqual({ kind: "segment", index: 1 });
		expect(parseLocation("/stack-frame-variable/0x40/2")).toEqual({
			kind: "stackFrameVariable",
			functionId: "0x40",
			index: 2,
		});
		expect(parseLocation("/struct-field/12-StructDefinition/0")).toMatchObject({ kind: "structField" });
	});

	test("retype d'un argument : chemin et diff exacts", () => {
		const target = parseLocation("/cabi-argument/25-CABIFunctionDefinition/0")!;
		const result = translate("retype", target, "int32_t *", model);
		if (!result.ok) throw new Error(result.message);
		expect(result.translation.before).toBe("const int8_t *");
		expect(result.translation.after).toBe("int32_t *");
		expect(diffOf(result.translation.changes)).toBe(
			[
				"---",
				"Changes:",
				"  - Path: '/TypeDefinitions/25-CABIFunctionDefinition/CABIFunctionDefinition::Arguments/0/Type'",
				"    Remove:",
				'      Kind: "PointerType"',
				"      PointerSize: 8",
				"      PointeeType:",
				'        Kind: "PrimitiveType"',
				"        IsConst: true",
				'        PrimitiveKind: "Signed"',
				"        Size: 1",
				"    Add:",
				'      Kind: "PointerType"',
				"      PointerSize: 8",
				"      PointeeType:",
				'        Kind: "PrimitiveType"',
				'        PrimitiveKind: "Signed"',
				"        Size: 4",
				"...",
				"",
			].join("\n"),
		);
	});

	test("retype du type de retour", () => {
		const target = parseLocation("/return-value/25-CABIFunctionDefinition")!;
		const result = translate("retype", target, "uint64_t", model);
		if (!result.ok) throw new Error(result.message);
		expect(result.translation.before).toBe("generic64_t");
		expect(diffOf(result.translation.changes)).toContain(
			"Path: '/TypeDefinitions/25-CABIFunctionDefinition/CABIFunctionDefinition::ReturnType'",
		);
	});

	test("retype d'une variable locale : ajout seul, puis retrait quand l'entrée existe", () => {
		const context: TranslationContext = {
			locals: new Map([
				[
					"/local-variable/0x4000f0:Code_x86_64/3",
					{ name: "var_3", location: ["0x40010b:Code_x86_64"], type: null },
				],
			]),
		};
		const target = parseLocation("/local-variable/0x4000f0:Code_x86_64/3")!;
		const result = translate("retype", target, "int32_t *", model, context);
		if (!result.ok) throw new Error(result.message);
		// La variable n'a jamais été renommée : aucune entrée à retirer (le modèle
		// refuse un Remove sur une entrée absente).
		expect(result.translation.changes).toHaveLength(1);
		expect(diffOf(result.translation.changes)).toBe(
			[
				"---",
				"Changes:",
				"  - Path: '/Functions/0x4000f0:Code_x86_64/LocalVariables'",
				"    Add:",
				'      Name: "var_3"',
				"      Type:",
				'        Kind: "PointerType"',
				"        PointerSize: 8",
				"        PointeeType:",
				'          Kind: "PrimitiveType"',
				'          PrimitiveKind: "Signed"',
				"          Size: 4",
				"      Location:",
				'        - "0x40010b:Code_x86_64"',
				"...",
				"",
			].join("\n"),
		);
		// L'inverse d'un ajout est un retrait de la même entrée.
		const inverse = invertChanges(result.translation.changes);
		expect(inverse[0]).toMatchObject({ kind: "map-remove", name: "var_3" });

		// Quand l'entrée existe déjà dans le modèle, le diff la retire puis la réajoute
		// avec le nouveau type.
		const withEntry = indexModel(
			modelYaml.replace(
				'Functions:\n  - Entry: "0x401000:Code_x86_64"\n    Name: alpha',
				[
					"Functions:",
					'  - Entry: "0x4000f0:Code_x86_64"',
					"    Name: beta",
					"    LocalVariables:",
					"      - Name: var_3",
					"        Location:",
					'          - "0x40010b:Code_x86_64"',
				].join("\n"),
			),
		);
		const second = translate("retype", target, "int32_t *", withEntry, context);
		if (!second.ok) throw new Error(second.message);
		expect(second.translation.changes).toHaveLength(2);
		expect(second.translation.changes[0]).toMatchObject({ kind: "map-remove", name: "var_3" });
		expect(second.translation.changes[1]).toMatchObject({ kind: "map-add" });
	});

	test("retype d'un segment : chemin par StartAddress", () => {
		const target = parseLocation("/segment/1")!;
		const result = translate("retype", target, "uint32_t", model);
		if (!result.ok) throw new Error(result.message);
		expect(diffOf(result.translation.changes)).toContain("Path: '/Segments/0x402000/Type'");
	});

	test("rename d'une variable locale et d'un segment", () => {
		const context: TranslationContext = {
			locals: new Map([
				["/local-variable/0x4000f0:Code_x86_64/0", { name: "var_0", location: ["0x40010b"], type: null }],
			]),
		};
		const local = translate("rename", parseLocation("/local-variable/0x4000f0:Code_x86_64/0")!, "compteur", model, context);
		if (!local.ok) throw new Error(local.message);
		expect(local.translation.before).toBe("var_0");
		expect(local.translation.after).toBe("compteur");
		expect(diffOf(local.translation.changes)).toContain('Name: "compteur"');

		const segment = translate("rename", parseLocation("/segment/0")!, "g_data", model);
		if (!segment.ok) throw new Error(segment.message);
		expect(diffOf(segment.translation.changes)).toBe(
			[
				"---",
				"Changes:",
				"  - Path: '/Segments/0x400000/Name'",
				"    Remove: \"data\"",
				'    Add: "g_data"',
				"...",
				"",
			].join("\n"),
		);
	});

	test("un seul lecteur de valeur courante : undo/redo et edits/current concordent", () => {
		// Bug 1 : le contrôle d'undo lisait `null` là où /edits/current donnait le type.
		const ret = parseLocation("/return-value/25-CABIFunctionDefinition")!;
		expect(currentValue(ret, "retype", model)).toBe("generic64_t");
		expect(currentType(ret, model)).toBe("generic64_t");
		const arg = parseLocation("/cabi-argument/25-CABIFunctionDefinition/0")!;
		expect(currentValue(arg, "retype", model)).toBe("const int8_t *");
		expect(currentValue(arg, "rename", model)).toBe("s");
		// Une variable locale tire son type du contexte (le C), pas du modèle.
		const context: TranslationContext = {
			locals: new Map([
				["/local-variable/0x4000f0:Code_x86_64/3", { name: "var_3", location: ["0x40010b"], type: null }],
			]),
		};
		expect(currentValue(parseLocation("/local-variable/0x4000f0:Code_x86_64/3")!, "retype", model, context)).toBeNull();
		expect(currentValue(parseLocation("/local-variable/0x4000f0:Code_x86_64/3")!, "rename", model, context)).toBe("var_3");
		// Une cible non typée ne renvoie rien plutôt qu'une valeur inventée.
		expect(currentValue(parseLocation("/instruction/0x40/0x40/0x40")!, "retype", model)).toBeNull();
	});

	test("séquence complète : les diffs d'aller et d'inverse se répondent", () => {
		// Le contrôle d'undo compare `entry.after` à la valeur courante ; l'inverse
		// doit donc ramener exactement la valeur `before`.
		const steps = [
			{ target: parseLocation("/cabi-argument/25-CABIFunctionDefinition/0")!, value: "uint8_t *" },
			{ target: parseLocation("/return-value/25-CABIFunctionDefinition")!, value: "uint64_t" },
		];
		for (const step of steps) {
			const forward = translate("retype", step.target, step.value, model);
			if (!forward.ok) throw new Error(forward.message);
			const inverse = translate("retype", step.target, forward.translation.before ?? "", model);
			if (!inverse.ok) throw new Error(inverse.message);
			expect(inverse.translation.after).toBe(forward.translation.before);
			// L'aller part de la valeur courante lue par le même lecteur.
			expect(forward.translation.before).toBe(currentValue(step.target, "retype", model));
		}
	});

	test("cibles non prouvées : 422 unsupported-target avec un message précis", () => {
		const stack = translate("retype", parseLocation("/stack-frame-variable/0x4000f0/1")!, "int32_t", model);
		expect(stack).toMatchObject({ ok: false, code: "unsupported-target" });
		if (!stack.ok) expect(stack.message).toContain("Stack variables are not supported yet");
		const field = translate("rename", parseLocation("/struct-field/12-StructDefinition/0")!, "x", model);
		expect(field).toMatchObject({ ok: false, code: "unsupported-target" });
		if (!field.ok) expect(field.message).toContain("Struct fields cannot be renamed yet");
		const unknown = translate("retype", parseLocation("/cabi-argument/25-CABIFunctionDefinition/0")!, "inconnu_t", model);
		expect(unknown).toMatchObject({ ok: false, code: "unknown-type" });
		const invalid = translate("retype", parseLocation("/cabi-argument/25-CABIFunctionDefinition/0")!, "**", model);
		expect(invalid).toMatchObject({ ok: false, code: "invalid-type" });
	});
});

describe("canonisation des pointeurs", () => {
	test("* , ** et *** sont écrits sans espace interne", async () => {
		const { formatTypeObject, canonicalTypeSpacing } = await import("../src/model-types");
		const byte = { Kind: "PrimitiveType", PrimitiveKind: "Unsigned", Size: 1 } as never;
		const one = { Kind: "PointerType", PointeeType: byte } as never;
		const two = { Kind: "PointerType", PointeeType: one } as never;
		const three = { Kind: "PointerType", PointeeType: two } as never;
		expect(formatTypeObject(one, new Map())).toBe("uint8_t *");
		expect(formatTypeObject(two, new Map())).toBe("uint8_t **");
		expect(formatTypeObject(three, new Map())).toBe("uint8_t ***");
		// la comparaison d'undo doit accepter les deux écritures
		expect(canonicalTypeSpacing("uint8_t * *")).toBe("uint8_t **");
		expect(canonicalTypeSpacing("uint8_t **")).toBe("uint8_t **");
		expect(canonicalTypeSpacing("generic64_t *")).toBe("generic64_t *");
		expect(canonicalTypeSpacing("uint8_t * * *")).toBe("uint8_t ***");
	});
});
