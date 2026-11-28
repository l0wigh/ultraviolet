/**
 * Retype d'un argument par l'analyse `edit-c-type` de rev.ng.
 *
 * Pourquoi pas `apply-diff` : un diff qui change la **forme** d'un type
 * (`PrimitiveType` → `PointerType`) met le modèle à jour mais laisse le C
 * périmé (`docs/EDIT-C-TYPE-NOTES.md` §3). `edit-c-type` importe une définition
 * de type depuis du C et régénère ce qui en dépend.
 *
 * Le C fourni vient de l'artefact `emit-single-type-definition` : c'est la
 * définition éditable, ex. `typedef _ABI(SystemV_x86_64) void
 * cabifunction_1886(generic64_t, generic64_t *);`. On réécrit le type de
 * l'argument visé et on renomme le typedef : l'analyse compile le source **en
 * plus** de l'entête existant, garder le nom lève « typedef redefinition ».
 */

/** Un changement lu dans le diff renvoyé par `edit-c-type`. */
export interface DiffChange {
	path: string;
	remove: string | null;
	add: string | null;
}

const TYPEDEF = /^(\s*typedef\s+)([^;]*?)\b(cabifunction_\d+\w*)\s*\(([^)]*)\)\s*;/m;

/**
 * Renomme le typedef de la définition (`cabifunction_1886` → `…_edited`).
 * Sans ça, rev.ng refuse : le source est compilé en plus de l'entête courant.
 */
export function renameTypedef(header: string, suffix = "_edited"): string | null {
	const match = TYPEDEF.exec(header);
	if (!match) return null;
	const [, prefix, before, name, params] = match;
	return header.replace(match[0], `${prefix}${before}${name}${suffix}(${params});`);
}

/** Types des paramètres déclarés dans l'entête éditable, ou `null`. */
export function parameterTypes(header: string): string[] | null {
	const match = TYPEDEF.exec(header);
	if (!match) return null;
	const list = splitParameters(match[4] ?? "");
	return list.map((parameter) => parameter.trim());
}

/** Remplace le type du paramètre `index` (les autres sont laissés tels quels). */
export function withParameterType(header: string, index: number, cType: string): string | null {
	const match = TYPEDEF.exec(header);
	if (!match) return null;
	const parameters = splitParameters(match[4] ?? "");
	if (index < 0 || index >= parameters.length) return null;
	parameters[index] = cType;
	const rebuilt = match[0].replace(`(${match[4]})`, `(${parameters.map((part) => part.trim()).join(", ")})`);
	return header.replace(match[0], rebuilt);
}

/** Découpe une liste de paramètres en respectant les parenthèses imbriquées. */
export function splitParameters(list: string): string[] {
	const parts: string[] = [];
	let depth = 0;
	let current = "";
	for (const character of list) {
		if (character === "(" || character === "[") depth += 1;
		if (character === ")" || character === "]") depth -= 1;
		if (character === "," && depth === 0) {
			parts.push(current);
			current = "";
			continue;
		}
		current += character;
	}
	if (current.trim().length > 0) parts.push(current);
	return parts;
}

/**
 * Changements de `edit-c-type` qui ne concernent **pas** l'argument visé.
 *
 * `generic64_t` n'est pas du C : réimporté, il devient `uint64_t`. Ces
 * normalisations sont propres à l'import, pas à l'intention de l'utilisateur ;
 * le service les annule ensuite pour que seul l'argument visé bouge.
 */
export function collateralChanges(diff: string, definitionId: string, argumentIndex: number): DiffChange[] {
	const argumentsOf = new RegExp(
		`^/TypeDefinitions/${escape(definitionId)}/CABIFunctionDefinition::Arguments/(\\d+)/`,
	);
	const returnType = new RegExp(`^/TypeDefinitions/${escape(definitionId)}/CABIFunctionDefinition::ReturnType/`);
	return parseDiff(diff).filter((change) => {
		// Le type de retour fait aussi partie de la définition : l'import le
		// normalise comme les autres (`generic64_t` → `uint64_t`).
		if (returnType.test(change.path)) return true;
		const match = argumentsOf.exec(change.path);
		return match !== null && Number(match[1]) !== argumentIndex;
	});
}

/** Le diff touche-t-il bien l'argument visé ? */
export function touchesArgument(diff: string, definitionId: string, argumentIndex: number): boolean {
	return parseDiff(diff).some((change) =>
		new RegExp(`^/TypeDefinitions/${escape(definitionId)}/CABIFunctionDefinition::Arguments/${argumentIndex}/`).test(
			change.path,
		),
	);
}

/** Inverse un diff de `edit-c-type` : chaque `Remove`/`Add` est échangé. */
export function invertDiff(diff: string): string {
	const lines = ["---", "Changes:"];
	for (const change of parseDiff(diff)) {
		lines.push(`  - Path: '${change.path.replace(/'/g, "''")}'`);
		lines.push(`    Remove: ${scalar(change.add)}`);
		lines.push(`    Add: ${scalar(change.remove)}`);
	}
	return `${lines.join("\n")}\n`;
}

/** Sérialise les changements annexes pour un `apply-diff`. */
export function changesToDiff(changes: DiffChange[]): string {
	const lines = ["---", "Changes:"];
	for (const change of changes) {
		lines.push(`  - Path: '${change.path.replace(/'/g, "''")}'`);
		lines.push(`    Remove: ${scalar(change.remove)}`);
		lines.push(`    Add: ${scalar(change.add)}`);
	}
	return `${lines.join("\n")}\n`;
}

/** Lit `---\nChanges:\n  - Path: '…'\n    Remove: X\n    Add: Y`. */
export function parseDiff(diff: string): DiffChange[] {
	const changes: DiffChange[] = [];
	let current: DiffChange | null = null;
	for (const raw of diff.split("\n")) {
		const line = raw.trimEnd();
		const path = /^\s*-\s*Path:\s*'?(.*?)'?$/.exec(line);
		if (path) {
			if (current) changes.push(current);
			current = { path: path[1]!.replace(/''/g, "'"), remove: null, add: null };
			continue;
		}
		if (!current) continue;
		const remove = /^\s*Remove:\s*(.*)$/.exec(line);
		if (remove) {
			current.remove = unquote(remove[1]!);
			continue;
		}
		const add = /^\s*Add:\s*(.*)$/.exec(line);
		if (add) current.add = unquote(add[1]!);
	}
	if (current) changes.push(current);
	return changes;
}

function unquote(raw: string): string {
	const value = raw.trim();
	if (value.startsWith("'") && value.endsWith("'")) return value.slice(1, -1).replace(/''/g, "'");
	if (value.startsWith('"') && value.endsWith('"')) {
		try {
			return JSON.parse(value) as string;
		} catch {
			return value.slice(1, -1);
		}
	}
	return value;
}

function scalar(value: string | null): string {
	if (value === null) return "''";
	return /^[A-Za-z0-9_.-]+$/.test(value) ? value : JSON.stringify(value);
}

function escape(text: string): string {
	return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
