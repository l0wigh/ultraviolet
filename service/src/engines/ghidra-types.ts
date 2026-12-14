/**
 * Data Type Manager Ghidra (bloc G6) — logique **pure**, sans Ghidra ni HTTP.
 *
 * Contrat : `docs/CONTRACT-types.md`, section « Section ghidra ». Quatre responsabilités, chacune
 * testable sans session :
 *
 * 1. **Chemins** : `path` d'un type (`/auto/astruct`) ↔ URL (`/api/uv/types/auto/astruct`).
 * 2. **Adresses** : service (`0x406920`) ↔ Ghidra (`0x106920`), pour les cibles et les réponses.
 * 3. **Journal** : un `TypeDelta` rendu par la session est conservé sous forme de deux « côtés »
 *    (avant / après) sérialisés dans `Edit.before` / `Edit.after`.
 * 4. **Rejeu** : un côté devient une suite d'opérations de session (`types.define`, `types.delete`,
 *    `types.apply`, `types.archive`) pour l'undo / le redo.
 */

/** Actions de journal propres aux types (s'ajoutent à `Edit.action`). */
export type TypeAction =
	| "create-type"
	| "edit-type"
	| "delete-type"
	| "apply-type"
	| "auto-struct"
	| "import-header"
	| "apply-archive";

export const TYPE_ACTIONS: readonly TypeAction[] = [
	"create-type",
	"edit-type",
	"delete-type",
	"apply-type",
	"auto-struct",
	"import-header",
	"apply-archive",
];

export function isTypeAction(action: string): action is TypeAction {
	return (TYPE_ACTIONS as readonly string[]).includes(action);
}

/** Premiers segments d'URL réservés aux routes fixes (un type racine de ce nom n'est pas adressable). */
export const RESERVED_SEGMENTS: readonly string[] = ["apply", "auto-struct", "parse-header", "archives", "target"];

/** Taille maximale d'un en-tête C importé : 1 Mio. */
export const MAX_HEADER_BYTES = 1024 * 1024;

// ------------------------------------------------------------------ chemins

/** Segments d'URL (déjà décodés) → `path` de type (`["auto","astruct"]` → `/auto/astruct`). */
export function typePathFromSegments(segments: readonly string[]): string {
	return `/${segments.filter((segment) => segment.length > 0).join("/")}`;
}

/** `path` de type → URL de l'API, chaque segment passé par `encodeURIComponent`. */
export function typePathToUrl(path: string): string {
	const segments = path.split("/").filter((segment) => segment.length > 0);
	return `/api/uv/types${segments.length === 0 ? "" : `/${segments.map(encodeURIComponent).join("/")}`}`;
}

/** Catégorie d'un `path` : `/auto/astruct` → `/auto` ; `/int` → `/`. */
export function categoryOf(path: string): string {
	const index = path.lastIndexOf("/");
	return index <= 0 ? "/" : path.slice(0, index);
}

/** Nom d'un `path` : `/auto/astruct` → `astruct`. */
export function nameOfPath(path: string): string {
	return path.slice(path.lastIndexOf("/") + 1);
}

/**
 * Cible d'édition `/type/<nom ou path>` (compatibilité `POST /api/uv/edits`) → `path` de type, ou
 * `null`. `/type/ctx_t` → `/ctx_t` ; `/type/auto/ctx_t` et `/type//auto/ctx_t` → `/auto/ctx_t`.
 */
export function typePathFromTarget(target: string): string | null {
	const match = /^\/type\/(.+)$/.exec(target);
	if (!match) return null;
	const path = `/${match[1]!.replace(/^\/+/, "")}`;
	return path === "/" ? null : path;
}

// ------------------------------------------------------------------ adresses

/** `0x106920` / `00106920` → nombre, ou `null`. */
export function parseAddress(address: string): number | null {
	const match = /^(?:0x)?([0-9a-fA-F]+)$/.exec(address.trim());
	return match ? Number.parseInt(match[1]!, 16) : null;
}

/** Adresse Ghidra (`0x106920`, `00106920`) → adresse du service (`0x406920`). Illisible : renvoyée telle quelle. */
export function ghidraToService(address: string, imageBase: number, mapBase: number): string {
	const value = parseAddress(address);
	return value === null ? address : `0x${(value - imageBase + mapBase).toString(16)}`;
}

/** Adresse du service (`0x406920`) → adresse Ghidra (`0x106920`), ou `null` si illisible. */
export function serviceToGhidra(address: string, imageBase: number, mapBase: number): string | null {
	const value = parseAddress(address);
	return value === null ? null : `0x${(value + imageBase - mapBase).toString(16)}`;
}

/** Cible d'édition Ghidra (`/function/0x106e80/local/x`) → cible du service (première adresse convertie). */
export function targetToService(target: string, imageBase: number, mapBase: number): string {
	if (target.startsWith("/type/")) return target;
	return target.replace(/0x[0-9a-fA-F]+/, (hex) => ghidraToService(hex, imageBase, mapBase));
}

/** Cible du service → cible Ghidra ; `/type/<path>/field/<n>` n'a pas d'adresse et passe telle quelle. `null` : aucune adresse. */
export function targetToGhidra(target: string, imageBase: number, mapBase: number): string | null {
	if (target.startsWith("/type/")) return target;
	const match = /0x[0-9a-fA-F]+/.exec(target);
	if (!match) return null;
	const converted = serviceToGhidra(match[0], imageBase, mapBase);
	return converted === null ? null : target.replace(match[0], converted);
}

export interface TypeUsage {
	address: string | null;
	function: string | null;
	kind: string;
	owner?: string;
}

/** Usages rendus par la session : les adresses Ghidra passent en adresses du service. */
export function usagesToService(usages: unknown, imageBase: number, mapBase: number): TypeUsage[] {
	if (!Array.isArray(usages)) return [];
	return usages.map((raw) => {
		const usage = raw as TypeUsage;
		return typeof usage.address === "string"
			? { ...usage, address: ghidraToService(usage.address, imageBase, mapBase) }
			: usage;
	});
}

// ------------------------------------------------------------------ delta de journal

export interface TypeDelta {
	types: Array<{ path: string; before: string | null; after: string | null }>;
	applies: Array<{ target: string; before: string; after: string }>;
	archive?: { name: string; added: string[] };
}

/** Le journal garde des cibles **du service** (stables pour l'interface) : le delta de la session est converti. */
export function deltaToService(delta: TypeDelta, imageBase: number, mapBase: number): TypeDelta {
	return { ...delta, applies: delta.applies.map((item) => ({ ...item, target: targetToService(item.target, imageBase, mapBase) })) };
}

/** Un côté (avant ou après) d'un delta : ce que le journal sérialise dans `Edit.before` / `Edit.after`. */
export interface DeltaSide {
	/** Déclaration C du type dans cet état ; `null` = le type n'existe pas. */
	types: Array<{ path: string; declaration: string | null }>;
	/** Type appliqué à la cible dans cet état. */
	applies: Array<{ target: string; type: string }>;
	/** Archive : `applied` vrai côté « après » (rejeu = ré-application), faux côté « avant » (rejeu = retrait de `added`). */
	archive?: { name: string; added: string[]; applied: boolean };
}

/** Delta rendu par la session, remis en forme sans rien supposer (une session ancienne peut omettre des champs). */
export function normaliseDelta(raw: unknown): TypeDelta {
	const source = (raw ?? {}) as Partial<TypeDelta>;
	const delta: TypeDelta = {
		types: Array.isArray(source.types)
			? source.types.map((item) => ({ path: String(item.path), before: item.before ?? null, after: item.after ?? null }))
			: [],
		applies: Array.isArray(source.applies)
			? source.applies.map((item) => ({ target: String(item.target), before: String(item.before), after: String(item.after) }))
			: [],
	};
	if (source.archive && typeof source.archive.name === "string") {
		delta.archive = { name: source.archive.name, added: Array.isArray(source.archive.added) ? source.archive.added.map(String) : [] };
	}
	return delta;
}

/** Le delta ne change rien : pas d'entrée de journal, pas de ré-export. */
export function isEmptyDelta(delta: TypeDelta): boolean {
	return (
		delta.types.every((item) => item.before === item.after) &&
		delta.applies.every((item) => item.before === item.after) &&
		(delta.archive === undefined || delta.archive.added.length === 0)
	);
}

export function deltaSides(delta: TypeDelta): { before: DeltaSide; after: DeltaSide } {
	const before: DeltaSide = {
		types: delta.types.map((item) => ({ path: item.path, declaration: item.before })),
		applies: delta.applies.map((item) => ({ target: item.target, type: item.before })),
	};
	const after: DeltaSide = {
		types: delta.types.map((item) => ({ path: item.path, declaration: item.after })),
		applies: delta.applies.map((item) => ({ target: item.target, type: item.after })),
	};
	if (delta.archive) {
		before.archive = { ...delta.archive, applied: false };
		after.archive = { ...delta.archive, applied: true };
	}
	return { before, after };
}

export function serialiseSide(side: DeltaSide): string {
	return JSON.stringify(side);
}

/** Relit un côté du journal ; `null` si l'entrée n'en porte pas un (journal d'une autre forme). */
export function parseSide(text: string | null): DeltaSide | null {
	if (typeof text !== "string") return null;
	try {
		const value = JSON.parse(text) as Partial<DeltaSide>;
		if (typeof value !== "object" || value === null || !Array.isArray(value.types) || !Array.isArray(value.applies)) return null;
		return value as DeltaSide;
	} catch {
		return null;
	}
}

// ------------------------------------------------------------------ rejeu

export interface ReplayStep {
	op: "types.define" | "types.delete" | "types.apply" | "types.archive";
	payload: Record<string, unknown>;
	/** Rejeu d'une suppression : un type déjà absent est le but, pas une erreur. */
	tolerateMissing?: boolean;
}

/**
 * Suite d'opérations de session qui amène le projet à `side`.
 *
 * - `types.define` (replace) des déclarations non nulles, **groupées par catégorie** (une transaction,
 *   et les types qui se référencent restent dans le même corps) ;
 * - `types.delete` (force) des `null` et des types ajoutés par une archive qu'on retire ;
 * - `types.apply` des applications ;
 * - archive appliquée : `types.archive` `apply`.
 *
 * Ordre : annulation = applications → définitions → suppressions (le type d'une variable est rétabli
 * avant que sa struct disparaisse) ; rétablissement = définitions → applications → suppressions.
 */
export function replaySteps(side: DeltaSide, direction: "undo" | "redo"): ReplayStep[] {
	const defines = new Map<string, string[]>();
	const deletes: string[] = [];
	for (const item of side.types) {
		if (item.declaration === null) {
			if (!deletes.includes(item.path)) deletes.push(item.path);
			continue;
		}
		const category = categoryOf(item.path);
		defines.set(category, [...(defines.get(category) ?? []), item.declaration]);
	}
	const steps: ReplayStep[] = [];
	const defineSteps: ReplayStep[] = [...defines].map(([category, declarations]) => ({
		op: "types.define",
		payload: { declaration: declarations.join("\n"), replace: true, category },
	}));
	const applySteps: ReplayStep[] = side.applies.map((item) => ({ op: "types.apply", payload: { target: item.target, type: item.type } }));
	const archiveSteps: ReplayStep[] = [];
	if (side.archive?.applied) archiveSteps.push({ op: "types.archive", payload: { action: "apply", name: side.archive.name } });
	else if (side.archive) for (const path of side.archive.added) if (!deletes.includes(path)) deletes.push(path);
	const deleteSteps: ReplayStep[] =
		deletes.length > 0 ? [{ op: "types.delete", payload: { paths: deletes, force: true }, tolerateMissing: true }] : [];
	if (direction === "undo") steps.push(...applySteps, ...defineSteps, ...archiveSteps, ...deleteSteps);
	else steps.push(...defineSteps, ...archiveSteps, ...applySteps, ...deleteSteps);
	return steps;
}

// ------------------------------------------------------------------ erreurs de session

/** Statut HTTP de chaque code d'erreur de la session (`docs/CONTRACT-types.md`). */
export const TYPE_ERROR_STATUS: Readonly<Record<string, number>> = {
	"invalid-request": 400,
	"bad-request": 400,
	"invalid-declaration": 400,
	"unknown-type": 400,
	"invalid-type": 400,
	"type-not-found": 404,
	"unknown-function": 404,
	"archive-not-found": 404,
	"unsupported-target": 422,
	"type-exists": 409,
	"type-in-use": 409,
	"type-conflict": 409,
	"auto-struct-empty": 409,
};

/** Libellé de journal d'une définition : `Create type <nom>` / `Edit type <nom>`. */
export function defineLabel(created: boolean, name: string): string {
	return `${created ? "Create" : "Edit"} type ${name}`;
}
