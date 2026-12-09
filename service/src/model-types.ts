/**
 * Types du modèle l'ancien moteur v15 : liste des primitifs, analyse d'une expression de
 * type C et construction de l'objet `Type` attendu par `apply-diff`.
 *
 * Formes et valeurs prouvées par essais réels (docs/TYPES-NOTES.md) : le schéma
 * vient du modèle v15 (`PrimitiveType`, `PointerType`, `DefinedType`,
 * `ArrayType`, `IsConst`, `PointerSize`) et chaque forme a été appliquée puis
 * relue dans le modèle.
 */

export interface TypeObject {
	Kind: "PrimitiveType" | "PointerType" | "DefinedType" | "ArrayType";
	IsConst?: boolean;
	PrimitiveKind?: "Void" | "Signed" | "Unsigned" | "Float" | "Generic";
	Size?: number;
	PointerSize?: number;
	PointeeType?: TypeObject;
	ElementCount?: number;
	ElementType?: TypeObject;
	Definition?: string;
}

export interface TypeEntry {
	name: string;
	kind: "primitive" | "struct" | "union" | "enum" | "typedef" | "function";
	size?: number;
}

/** Primitifs l'ancien moteur tels que le C les écrit, avec leur objet `Type`. */
export const PRIMITIVES: Array<{ name: string; kind: TypeEntry["kind"]; size: number; type: TypeObject }> = [
	{ name: "void", kind: "primitive", size: 0, type: { Kind: "PrimitiveType", PrimitiveKind: "Void", Size: 0 } },
	{ name: "int8_t", kind: "primitive", size: 1, type: { Kind: "PrimitiveType", PrimitiveKind: "Signed", Size: 1 } },
	{ name: "uint8_t", kind: "primitive", size: 1, type: { Kind: "PrimitiveType", PrimitiveKind: "Unsigned", Size: 1 } },
	{ name: "int16_t", kind: "primitive", size: 2, type: { Kind: "PrimitiveType", PrimitiveKind: "Signed", Size: 2 } },
	{ name: "uint16_t", kind: "primitive", size: 2, type: { Kind: "PrimitiveType", PrimitiveKind: "Unsigned", Size: 2 } },
	{ name: "int32_t", kind: "primitive", size: 4, type: { Kind: "PrimitiveType", PrimitiveKind: "Signed", Size: 4 } },
	{ name: "uint32_t", kind: "primitive", size: 4, type: { Kind: "PrimitiveType", PrimitiveKind: "Unsigned", Size: 4 } },
	{ name: "int64_t", kind: "primitive", size: 8, type: { Kind: "PrimitiveType", PrimitiveKind: "Signed", Size: 8 } },
	{ name: "uint64_t", kind: "primitive", size: 8, type: { Kind: "PrimitiveType", PrimitiveKind: "Unsigned", Size: 8 } },
	{ name: "float", kind: "primitive", size: 4, type: { Kind: "PrimitiveType", PrimitiveKind: "Float", Size: 4 } },
	{ name: "double", kind: "primitive", size: 8, type: { Kind: "PrimitiveType", PrimitiveKind: "Float", Size: 8 } },
	{ name: "generic8_t", kind: "primitive", size: 1, type: { Kind: "PrimitiveType", PrimitiveKind: "Generic", Size: 1 } },
	{ name: "generic16_t", kind: "primitive", size: 2, type: { Kind: "PrimitiveType", PrimitiveKind: "Generic", Size: 2 } },
	{ name: "generic32_t", kind: "primitive", size: 4, type: { Kind: "PrimitiveType", PrimitiveKind: "Generic", Size: 4 } },
	{ name: "generic64_t", kind: "primitive", size: 8, type: { Kind: "PrimitiveType", PrimitiveKind: "Generic", Size: 8 } },
];

export interface SpelledType {
	name: string;
	isConst: boolean;
	pointers: number;
	arrayLength: number | null;
}

export type ParseResult =
	| { ok: true; spelled: SpelledType }
	| { ok: false; code: "invalid-type"; message: string };

/**
 * `<nom> [const] [*…] [ [N] ]` — les deux positions de `const` sont acceptées
 * (`const char *`, `char const *`).
 */
export function parseTypeExpression(input: string): ParseResult {
	const text = input.trim().replace(/\s+/g, " ");
	if (text.length === 0) return { ok: false, code: "invalid-type", message: "The type expression is empty." };
	const match = /^(?:(const) )?([A-Za-z_][A-Za-z0-9_]*)(?: const)?(\s*\*+)?(?:\s*\[\s*(\d+)\s*\])?$/i.exec(text);
	if (!match) {
		return {
			ok: false,
			code: "invalid-type",
			message: `Cannot parse "${input}": expected <type> [const] [*…] [[N]], for example "const char *".`,
		};
	}
	const pointers = match[3] ? (match[3].match(/\*/g) ?? []).length : 0;
	const arrayLength = match[4] ? Number.parseInt(match[4], 10) : null;
	if (arrayLength !== null && (!Number.isFinite(arrayLength) || arrayLength <= 0 || arrayLength > 1_048_576)) {
		return { ok: false, code: "invalid-type", message: `Invalid array length in "${input}".` };
	}
	return {
		ok: true,
		spelled: {
			name: match[2]!,
			isConst: Boolean(match[1]) || / const\b/.test(text),
			pointers,
			arrayLength,
		},
	};
}

export type BuildResult =
	| { ok: true; type: TypeObject }
	| { ok: false; code: "unknown-type"; message: string };

/**
 * Construit l'objet `Type` du modèle. `definitions` associe un nom de type nommé
 * (`struct_767`, `size_t`) à la référence `/TypeDefinitions/<id>-<Kind>`.
 */
export function buildTypeObject(
	spelled: SpelledType,
	definitions: Map<string, string>,
	options: { allowVoid: boolean },
): BuildResult {
	const primitive = PRIMITIVES.find((entry) => entry.name === spelled.name);
	const definition = definitions.get(spelled.name);
	if (!primitive && !definition) {
		return { ok: false, code: "unknown-type", message: `Unknown type "${spelled.name}".` };
	}
	if (spelled.name === "void" && !options.allowVoid) {
		return { ok: false, code: "unknown-type", message: '"void" is only allowed as a return type.' };
	}

	let type: TypeObject;
	if (primitive) {
		type = { ...primitive.type };
	} else {
		type = { Kind: "DefinedType", Definition: definition! };
	}
	for (let index = 0; index < spelled.pointers; index += 1) {
		type = { Kind: "PointerType", PointerSize: 8, PointeeType: type };
	}
	if (spelled.isConst) type = { ...type, IsConst: true };
	if (spelled.arrayLength !== null) {
		type = { Kind: "ArrayType", ElementCount: spelled.arrayLength, ElementType: type };
	}
	return { ok: true, type };
}

/** `IsConst` peut arriver en booléen ou en chaîne selon la façon dont le nœud a été lu. */
const isConst = (type: TypeObject): boolean => type.IsConst === true || (type.IsConst as unknown) === "true";

/** Écriture C d'un objet `Type`, pour `before`/`after` et `/edits/current`. */
/**
 * Espacement canonique d'un type : un seul espace avant le premier `*`, aucun
 * entre les `*` suivants. `uint8_t * *` → `uint8_t **`, `uint8_t *` inchangé.
 * C'est la forme que renvoient `edits/current`, le journal et la comparaison
 * d'undo : sans elle, l'undo refuse (`expected "uint8_t **", found "uint8_t * *"`).
 */
export function canonicalTypeSpacing(text: string): string {
	// Regroupe les étoiles séparées par des espaces : ` * * *` → ` ***`.
	return text.replace(/(?: \*)+/g, (match) => ` ${"*".repeat((match.match(/\*/g) ?? []).length)}`);
}

export function formatTypeObject(type: TypeObject, definitions: Map<string, string>): string {
	return canonicalTypeSpacing(formatTypeObjectRaw(type, definitions));
}

function formatTypeObjectRaw(type: TypeObject, definitions: Map<string, string>): string {
	switch (type.Kind) {
		case "PrimitiveType": {
			// Le YAML du modèle rend parfois les scalaires en chaînes ("8", "true") :
			// on compare les valeurs numériques, pas les types JS.
			const size = Number(type.Size ?? 0);
			const primitive = PRIMITIVES.find(
				(entry) => entry.type.PrimitiveKind === type.PrimitiveKind && Number(entry.type.Size) === size,
			);
			return `${isConst(type) ? "const " : ""}${primitive?.name ?? `generic${size * 8}_t`}`;
		}
		case "DefinedType": {
			const name = [...definitions.entries()].find(([, reference]) => reference === type.Definition)?.[0];
			return `${isConst(type) ? "const " : ""}${name ?? type.Definition ?? "?"}`;
		}
		case "PointerType":
			return `${formatTypeObjectRaw(type.PointeeType!, definitions)} *`;
		case "ArrayType":
			return `${formatTypeObjectRaw(type.ElementType!, definitions)}[${type.ElementCount ?? 0}]`;
		default:
			return "?";
	}
}
