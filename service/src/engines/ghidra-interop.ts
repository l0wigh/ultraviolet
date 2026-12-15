/**
 * Interop Ghidra (bloc G13) : archives `.gzf`, export `gzf` / SARIF / C, import d'annotations SARIF.
 *
 * Contrat : `docs/CONTRACT-interop.md`. Ce fichier ne contient que de la logique pure (nommage, validation,
 * constantes, lecture des réponses de la session) ; les routes et les appels de session sont dans `service.ts`
 * (`create`, `exportProject`, `importSarif`) et `app.ts`.
 *
 * Ops de la session (contrat §4, écrites par le sous-agent A) : `interop.exportGzf`, `interop.exportSarif`,
 * `interop.exportC`, `interop.importSarif`.
 */

/** Message de l'échec d'import d'un `.gzf` illisible (`code: "invalid-gzf"`). */
export const INVALID_GZF_MESSAGE = "This file is not a valid Ghidra archive.";
/** Message du `422` quand une archive est envoyée avec le moteur Rizin (ou sans moteur). */
export const GZF_NEEDS_GHIDRA_MESSAGE = "Ghidra archives need the Ghidra engine.";
/** Message du `422 unsupported-for-engine` des routes d'export et d'import d'annotations. */
export const INTEROP_NEEDS_GHIDRA_MESSAGE = "Exporting and importing annotations are only available for ghidra projects.";
/** Message de `422 invalid-sarif`. */
export const INVALID_SARIF_MESSAGE = "This file is not a valid annotations file.";

/** Taille maximale du fichier d'annotations (`file` de `import-sarif`). */
export const MAX_SARIF_BYTES = 256 * 1024 * 1024;
/** Délai de la session : `gzf` et `sarif` (contrat §2). */
export const EXPORT_TIMEOUT_MS = 5 * 60 * 1000;
/** Délai de la session pour `c` : décompile tout le programme (contrat §2). */
export const EXPORT_C_TIMEOUT_MS = 15 * 60 * 1000;
/** Délai de la session pour `interop.importSarif`. */
export const IMPORT_SARIF_TIMEOUT_MS = 5 * 60 * 1000;

/** Sous-dossier (de `<dossier projet>/ghidra/`) où vivent les fichiers le temps d'une opération. */
export const INTEROP_DIR = "interop";

export type ExportFormat = "gzf" | "sarif" | "c";

export interface ExportSpec {
	readonly format: ExportFormat;
	/** Action de `CAPABILITIES.interop`. */
	readonly action: "export-gzf" | "export-sarif" | "export-c";
	/** Op de la session. */
	readonly op: "interop.exportGzf" | "interop.exportSarif" | "interop.exportC";
	readonly contentType: string;
	/** Suffixe ajouté à `<nom sans extension>` : `.gzf`, `.sarif`, `-c.zip`. */
	readonly suffix: string;
	readonly timeoutMs: number;
}

const EXPORTS: Readonly<Record<ExportFormat, ExportSpec>> = {
	gzf: { format: "gzf", action: "export-gzf", op: "interop.exportGzf", contentType: "application/octet-stream", suffix: ".gzf", timeoutMs: EXPORT_TIMEOUT_MS },
	sarif: { format: "sarif", action: "export-sarif", op: "interop.exportSarif", contentType: "application/json", suffix: ".sarif", timeoutMs: EXPORT_TIMEOUT_MS },
	c: { format: "c", action: "export-c", op: "interop.exportC", contentType: "application/zip", suffix: "-c.zip", timeoutMs: EXPORT_C_TIMEOUT_MS },
};

/** `?format=` : le format demandé, ou `null` s'il est absent ou inconnu (`400 invalid-format`). */
export function parseExportFormat(value: string | null): ExportSpec | null {
	if (value === "gzf" || value === "sarif" || value === "c") return EXPORTS[value];
	return null;
}

/** Le nom du fichier envoyé désigne-t-il une archive Ghidra (`.gzf`, insensible à la casse) ? */
export function isGzfName(name: string | null | undefined): boolean {
	return typeof name === "string" && /\.gzf$/i.test(name);
}

/**
 * Ghidra a-t-il refusé le fichier comme archive ? `analyzeHeadless` sort avec le code 0 même dans ce cas : seul le log le
 * dit (`No load spec found` ou `GZF`, contrat §1). Appelé quand `model.json` n'a pas été produit.
 */
export function detectInvalidArchive(log: string): boolean {
	return /No load spec found|GZF/.test(log);
}

/**
 * `<nom sans extension>` des fichiers téléchargés : le nom du projet sans son extension, les caractères hors
 * `[A-Za-z0-9._-]` remplacés par `_` ; vide → `program`.
 */
export function exportBaseName(projectName: string): string {
	const slash = Math.max(projectName.lastIndexOf("/"), projectName.lastIndexOf("\\"));
	const leaf = projectName.slice(slash + 1);
	const dot = leaf.lastIndexOf(".");
	const stem = dot > 0 ? leaf.slice(0, dot) : leaf; // `.bashrc` : pas d'extension
	const clean = stem.replace(/[^A-Za-z0-9._-]/g, "_");
	return clean.length > 0 ? clean : "program";
}

/** Nom du fichier téléchargé : `<nom>.gzf`, `<nom>.sarif`, `<nom>-c.zip`. */
export function exportFileName(projectName: string, spec: ExportSpec): string {
	return `${exportBaseName(projectName)}${spec.suffix}`;
}

/** `Content-Disposition` d'un téléchargement (le nom ne contient que `[A-Za-z0-9._-]`, aucun guillemet à échapper). */
export function contentDisposition(fileName: string): string {
	return `attachment; filename=${fileName}`;
}

/** Statut HTTP des erreurs de la session pour l'interop. Les autres codes : `500`. */
export const INTEROP_ERROR_STATUS: Readonly<Record<string, number>> = {
	"analysis-running": 409,
	"script-running": 409,
	"invalid-sarif": 422,
	"export-failed": 500,
};

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

/** `interop.importSarif` → `{functions}` ; `null` si la réponse est illisible. */
export function readImportResult(body: Record<string, unknown> | null): { functions: number } | null {
	if (!isRecord(body)) return null;
	const functions = body.functions;
	return typeof functions === "number" && Number.isFinite(functions) && functions >= 0 ? { functions } : null;
}
