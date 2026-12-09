/**
 * Variables locales : ce que `translate` propose, et ce que le service refuse.
 *
 * Mesuré sur `ls` (docs/LOCAL-VARIABLES-NOTES.md) : le modèle garde le type qu'il a
 * inféré pour un temporaire `var_N` ; le C ne suit pas, donc le service doit
 * refuser plutôt que d'accepter sur la seule avancée d'epoch.
 */
import { describe, expect, test } from "bun:test";
import { currentType, indexModel, translate, type ModelIndex } from "../src/edits";

const MODEL = `Functions:
  - Entry: "0x404c00:Code_x86_64"
    Name: "gethostname_2"
TypeDefinitions:
  - ID: 908
    Kind: StructDefinition
    Name: "struct_908"
`;

const model = (): ModelIndex => indexModel(MODEL);

const LOCALS = new Map([
	[
		"/local-variable/0x404c00:Code_x86_64/3",
		{
			name: "var_15",
			location: ["0x0:Number", "0x0:Number"],
			type: {
				Kind: "PrimitiveType",
				PrimitiveKind: "Unsigned",
				Size: 4,
			} as never,
		},
	],
]);

describe("variable locale", () => {
	test("le type courant vient du C, pas du modèle", () => {
		const type = currentType(
			{ kind: "localVariable", functionId: "0x404c00:Code_x86_64", index: 3 },
			model(),
			{ locals: LOCALS },
		);
		expect(type).toBe("uint32_t");
	});

	test("un retype écrit une entrée LocalVariables (nom, type, emplacement)", () => {
		const result = translate(
			"retype",
			{ kind: "localVariable", functionId: "0x404c00:Code_x86_64", index: 3 },
			"uint16_t",
			model(),
			{ locals: LOCALS },
		);
		expect(result.ok).toBe(true);
		if (!result.ok) return;
		const paths = result.translation.changes.map((change) => change.path);
		expect(paths.every((path) => path === "/Functions/0x404c00:Code_x86_64/LocalVariables")).toBe(true);
		const added = result.translation.changes.find((change) => change.kind === "map-add");
		expect(added && added.kind === "map-add" ? added.entry : null).toMatchObject({
			Name: "var_15",
			Location: ["0x0:Number", "0x0:Number"],
		});
	});

	test("une variable absente du C est refusée, pas inventée", () => {
		const result = translate(
			"retype",
			{ kind: "localVariable", functionId: "0x404c00:Code_x86_64", index: 99 },
			"uint16_t",
			model(),
			{ locals: LOCALS },
		);
		expect(result.ok).toBe(false);
		if (result.ok) return;
		expect(result.code).toBe("unsupported-target");
		expect(result.message).toContain("not in the current C");
	});
});
