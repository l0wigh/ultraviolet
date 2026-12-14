/**
 * G5 — options d'import Ghidra (`POST /api/uv/projects` : `language`, `compiler`, `baseAddress`,
 * `loader`), leurs arguments `analyzeHeadless` et la détection du « format inconnu ».
 *
 * Fonctions pures : le service les appelle, les tests les éprouvent avec les chaînes réelles de Ghidra.
 */
import type { LanguageCatalog } from "./ghidra-languages";

export type ImportLoader = "auto" | "raw";

/** Options d'import **validées** (celles qu'on stocke dans le projet). */
export interface ImportOptions {
	loader: ImportLoader;
	language?: string;
	compiler?: string;
	/** `0x` + hexadécimal minuscule. */
	baseAddress?: string;
}

export type ImportValidation =
	| { ok: true; options: ImportOptions }
	| { ok: false; code: string; message: string; status: 400 };

const refuse = (code: string, message: string): ImportValidation => ({ ok: false, code, message, status: 400 });

const text = (value: unknown): string => (typeof value === "string" ? value.trim() : "");

/**
 * Valide les champs d'import. `lookup` : le catalogue des langages ; `null` s'il est introuvable (pas
 * d'installation Ghidra lisible) — on ne peut alors pas contrôler `language`/`compiler`, c'est
 * `analyzeHeadless` qui tranchera.
 */
export function validateImportOptions(
	input: { language?: unknown; compiler?: unknown; baseAddress?: unknown; loader?: unknown },
	lookup: Pick<LanguageCatalog, "find"> | null,
): ImportValidation {
	const loaderText = text(input.loader) || "auto";
	if (loaderText !== "auto" && loaderText !== "raw") {
		return refuse("invalid-loader", 'loader must be "auto" or "raw".');
	}
	const loader: ImportLoader = loaderText;
	const language = text(input.language);
	const compiler = text(input.compiler);
	const baseText = text(input.baseAddress);

	if (loader === "raw" && language === "") return refuse("language-required", "A language is required to import a raw binary.");
	if (compiler !== "" && language === "") return refuse("language-required", "A compiler requires a language.");

	let baseAddress: string | undefined;
	if (baseText !== "") {
		const digits = /^0x([0-9a-f]{1,16})$/i.exec(baseText)?.[1] ?? (/^[0-9a-f]{1,16}$/i.test(baseText) ? baseText : null);
		if (digits === null) return refuse("invalid-base-address", "baseAddress must be a hexadecimal address such as 0x08000000.");
		if (loader !== "raw") return refuse("raw-base-address-only", "baseAddress is only accepted with the raw loader.");
		baseAddress = `0x${digits.toLowerCase()}`;
	}

	if (language !== "" && lookup) {
		const known = lookup.find(language);
		if (!known) return refuse("unknown-language", `Unknown language "${language}".`);
		if (compiler !== "" && !known.compilers.some((entry) => entry.id === compiler)) {
			return refuse("unknown-compiler", `Unknown compiler "${compiler}" for language "${language}".`);
		}
	}

	return {
		ok: true,
		options: {
			loader,
			...(language !== "" ? { language } : {}),
			...(compiler !== "" ? { compiler } : {}),
			...(baseAddress !== undefined ? { baseAddress } : {}),
		},
	};
}

/**
 * Arguments `analyzeHeadless` des options d'import, à placer juste après `-import <fichier>`.
 *  - `raw` : `-processor <language> [-cspec <compiler>] -loader BinaryLoader [-loader-baseAddr <hex>]` ;
 *  - `auto` + langage : `-processor <language> [-cspec <compiler>]` (le loader reconnu reste utilisé) ;
 *  - sinon rien : Ghidra choisit tout seul.
 */
export function importArgs(options: ImportOptions | undefined): string[] {
	if (!options || !options.language) return [];
	const args = ["-processor", options.language];
	if (options.compiler) args.push("-cspec", options.compiler);
	if (options.loader === "raw") {
		args.push("-loader", "BinaryLoader");
		if (options.baseAddress) args.push("-loader-baseAddr", options.baseAddress.replace(/^0x/i, ""));
	}
	return args;
}

/** Message anglais du projet en erreur `unknown-format`. */
export const UNKNOWN_FORMAT_MESSAGE =
	"Auto-detection failed: unknown binary format. Import it as a raw binary and choose a language.";

/**
 * Ghidra a-t-il refusé le fichier faute de loader ? Mesuré sur `analyzeHeadless` pour un binaire
 * inconnu en loader auto :
 *
 *   INFO  No load spec found for import file: raw-arm.bin (ProgramLoader)
 *   ERROR The ProgramLoader could not successfully load file:///… with the provided import parameters…
 *   ERROR REPORT: Import failed for file: file:///tmp/g5x/raw-arm.bin (HeadlessAnalyzer)
 *
 * avec un **code de sortie 0** et aucun `model.json`. Le code de sortie ne dit donc rien, et « Import
 * failed » seul est trop général (langage invalide, fichier illisible…) : le seul critère fiable est
 * « No load spec found ».
 */
export function detectUnknownFormat(log: string): boolean {
	return /No load spec found/i.test(log);
}
