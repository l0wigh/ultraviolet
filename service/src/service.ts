/**
 * Orchestration : file d'attente unique et cycle de vie des projets (Rizin, Ghidra).
 *
 * Règles du contrat (docs/CONTRACT-bloc1.md) appliquées ici :
 *  - une seule analyse à la fois (le moteur sature la machine) ;
 *  - `open` ferme le moteur du projet précédent avant d'ouvrir le suivant ;
 *  - l'état survit au redémarrage (`store`).
 */
import { countRizinRefs, RefCountCache, withRefCounts } from "./string-refs";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { randomUUID, createHash } from "node:crypto";
import {
	ANALYSIS_TIMEOUT_MS,
	FULL_ANALYSIS_TIMEOUT_MS,
	CACHE_DIR,
	LOGS_DIR,
	MAX_UPLOAD_BYTES,
	PROJECTS_DIR,
	SERVICE_VERSION,
	STATE_FILE,
} from "./config";
import type { AnalysisHandle, AnalysisOutcome } from "./process";
import {
	EditHistoryStore,
	currentType,
	currentValue,
	invertChanges,
	newEditId,
	indexModel,
	parseLocation,
	readNode,
	serializeDiff,
	translate,
	validateComment,
	validateRename,
	type Change,
	type Edit,
	type EditAction,
	type EditState,
	type ModelIndex,
	type TranslationContext,
} from "./edits";
import { RizinEngine } from "./engines/rizin-engine";
import { ARCHIVE_FILE, GhidraEngine, ORIGINAL_FILE } from "./engines/ghidra-engine";
import { SessionError } from "./engines/ghidra-session";
import {
	SYMBOLS_ERROR_STATUS,
	bookmarkAddLabel,
	bookmarkDeleteLabel,
	bookmarkListing,
	bookmarkTarget,
	buildCommentPlan,
	buildLabelPlan,
	commentLabel,
	commentRange,
	commentTarget,
	commentsToService,
	convertTree,
	hexOf,
	isLabelAction,
	isSymbolsEntry,
	labelEditLabel,
	overlayComments,
	parseBookmarkQuery,
	parseBookmarkRequest,
	parseCommentKind,
	parseOutcome as parseSymbolsOutcome,
	parseReferenceRequest,
	readBookmark,
	referencedAddresses,
	readComments,
	readReference,
	readTree,
	referenceAddLabel,
	referenceDeleteLabel,
	referenceTarget,
	symbolsReplayPlan,
	type Bookmark,
	type CommentKind,
	type LabelAction,
	type LineComments,
	type Reference,
	type TreeNode,
} from "./engines/ghidra-symbols";
import {
	ANALYSIS_ERROR_STATUS,
	AnalysisTask,
	EventsJournal,
	IDLE_STATUS,
	LONG_SESSION_TIMEOUT_MS,
	MAX_DEBUG_INFO_BYTES,
	convertFidResult,
	detectDebugKind,
	mergeLog,
	parseAnalyzeLog,
	parseAnalyzersField,
	parseFidBody,
	parseLogQuery,
	parseOptionsBody,
	parsePopulateBody,
	parseRunBody,
	readAnalyzers,
	readCatalog,
	readDwarfResult,
	runPayload,
	safeDebugName,
	sessionLogEntries,
	type AnalysisJournalEntry,
	type AnalysisLogEntry,
} from "./engines/ghidra-analysis";
import {
	HISTORY_CONFLICT_MESSAGE,
	SCRIPT_ERROR_STATUS,
	ScriptRuns,
	ScriptTask,
	newRunId,
	parseArgs,
	parseRunBody as parseScriptRunBody,
	parseWriteBody as parseScriptWriteBody,
	readScriptSource,
	resolveScript,
	scanLibrary,
	scriptInfo,
	scriptsDirFromEnv,
	writeUserScript,
	type ResolvedScript,
	type ScriptRoots,
} from "./engines/ghidra-scripts";
import {
	SEARCH_ERROR_STATUS,
	SEARCH_MODES,
	SearchCache,
	cacheKey,
	convertHits,
	finishComputation,
	pageOf,
	parseSearchRequest,
	searchDecompiledC,
	sessionPayload,
	type SearchComputation,
} from "./engines/ghidra-search";
import {
	FUNCTION_ERROR_STATUS,
	attributeLabel,
	attributeRequest,
	attributeText,
	frameJournalAction,
	frameLabel,
	frameTarget,
	frameToService,
	functionAddressFromId,
	functionAddressFromTarget,
	infoToService,
	isFunctionAction,
	parseFrameRequest,
	parseVariable,
	replayRequest,
	sameVariable,
	serialiseVariable,
	isFunctionAttributeAction,
	type FunctionAttributeAction,
} from "./engines/ghidra-function";
import {
	DECOMPILER_ERROR_STATUS,
	buildEditPlan,
	editLabel,
	isDecompilerAction,
	journalTarget,
	optionsBody,
	parseOptionsRequest,
	parseOutcome,
	parseSliceQuery,
	parseVariableTarget,
	replayPlan as decompilerReplayPlan,
	restorePayload,
	sameOptions,
	sliceTokens,
	type DecompilerAction,
} from "./engines/ghidra-decompiler";
import {
	MAX_HEADER_BYTES,
	TYPE_ERROR_STATUS,
	type TypeAction,
	categoryOf,
	defineLabel,
	deltaSides,
	deltaToService,
	ghidraToService,
	isEmptyDelta,
	isTypeAction,
	nameOfPath,
	normaliseDelta,
	parseSide,
	replaySteps,
	serialiseSide,
	serviceToGhidra,
	targetToGhidra,
	typePathFromTarget,
	usagesToService,
} from "./engines/ghidra-types";
import {
	appliedMemberValue,
	ghidraAddressRefs,
	ghidraEditState,
	ghidraGlobalNameConflict,
	ghidraNameConflict,
	noOpRenameError,
	ghidraSectionAt,
	ghidraTypeEntries,
	mergeFunctionSnapshot,
	syncFunctionNameCopies,
	type GhidraFunctionSnapshot,
} from "./engines/ghidra-model";
import { parseHex, toServiceAddress } from "./engines/ghidra-model";
import type { AnalysisMode } from "./engines/ghidra-engine";
import {
	historyMatches,
	invertEdit,
	journalEntry,
	replayEdit,
	toGhidraTarget,
	imageBaseOf,
	pushEdit,
	isStructureAction,
	type StructureAction,
} from "./engines/ghidra-edits";
import {
	functionAddress,
	ghidraCallees,
	ghidraCallers,
	ghidraCallNode,
	ghidraExports,
	ghidraImports,
	ghidraNames,
	ghidraFunctionAt,
	decompileProgress,
	ghidraDecompile,
	ghidraFunction,
	ghidraDisasm,
	ghidraResolve,
	ghidraSegmentAt,
	ghidraSegments,
	serviceFunctionId,
	ghidraStringAt,
	ghidraStringUses,
	ghidraRefCounts,
	ghidraStrings,
	searchGhidraModel,
	type GhidraModel,
} from "./engines/ghidra-model";
import { cleanRizinSymbols, cleanSymbolName } from "./engines/rizin-format";
import { decodeRefText, refOfOperands, stringRefResolver, type RefResolver } from "./engines/inline-refs";
import { GhidraLinear } from "./engines/ghidra-linear";
import { RizinLinear, type LinearDisassembler, type LinearRawLine } from "./engines/linear-disasm";
import {
	addressRefs,
	buildRizinNames,
	calleesFromDisassembly,
	containingFunction,
	namedCallers,
	parseRizinExports,
	parseRizinFunctions,
	parseRizinImports,
	parseRizinSections,
	loadedSegments,
	segmentsFromSections,
	resolveRizinModel,
	searchRizinModel,
	type RzModel,
} from "./engines/rizin-model";
import {
	formatDecompile,
	formatDisassembly,
	formatStrings,
	displayName,
	formatXrefs,
	type RzNameContext,
} from "./engines/rizin-format";
import {
	canonicalRzType,
	editStatePayload,
	enumDeclarationFromTej,
	hexAddress,
	journalMigrate,
	journalRecord,
	journalStep,
	makeVarTarget,
	parseRzTarget,
	parseRzTypeDeclaration,
	planRzFunctionEdit,
	planRzGlobalEdit,
	readJournalFile,
	replayPlan,
	rzVariablesFromAfvl,
	writeJournalFile,
	type RzFunctionAction,
	type RzFunctionState,
	type RzGlobalAction,
	type RzGlobalState,
	type RzTypeAction,
	type RzTypeAfter,
	type RzTypeState,
	type RzJournal,
	type RzJournalEntry,
	type RzTarget,
} from "./engines/rizin-journal";
import type { RzStructureAction } from "./engines/rizin-journal";
import { applyRzGlobalEdit } from "./engines/rizin-global-edit";
import { RZ_OPTION_SPECS, optionCommands, validateRzOption } from "./engines/rizin-options";
import { applyRzTypeEdit } from "./engines/rizin-type-edit";
import { parseRzSignature, signatureMatches, type RzSignatureState } from "./engines/rizin-signature";
import { guardRizin } from "./command/rizin-guard";
import { guardRizinRaw, RZ_READONLY_COMMANDS, truncateRzOutput } from "./command/rizin-raw";
import { EmuError, EmuManager, type EmuSession } from "./emu/session";
import {
	pcSymbolFor,
	pointerSymbol,
	symbolsFromGhidra,
	symbolsFromRizin,
	type EmuSymbol,
} from "./emu/names";
import type { EmuState } from "./emu/protocol";
import { parseValue } from "./emu/values";
import { commandHelp, parseCommand, rewriteRizinWrite, type Command } from "./command/parse";
import {
	MAX_PATCH_BYTES,
	applyOverlay,
	patchSignature,
	invertJcc,
	mergePatch,
	parseHexBytes,
	readPatchFile,
	toDif,
	writePatchFile,
	type Patch,
	type PatchFile,
	type PatchKind,
} from "./patches";
import {
	MAX_ITEMS,
	completeRizin,
	completeScripts,
	completeUv,
	currentFromHelp,
	currentUv,
	scriptWord,
	splitLine,
} from "./command/complete";

/** Commandes du langage `uv` qui écrivent dans le projet. */
type CommandEdit = Extract<
	Command,
	{
		kind:
			| "create-function"
			| "delete-function"
			| "disassemble"
			| "undefine"
			| "define-data"
			| "define-string"
			| "rename"
			| "comment"
			| "signature";
	}
>;
import { functionLocation, parseAddressTarget, type EngineName } from "./engines/engine";
import { capabilitiesFor, supports } from "./capabilities";
import { buildAddressMap, buildGhidraAddressMap } from "./engines/address-map";
import { LanguageCatalog } from "./engines/ghidra-languages";
import { UNKNOWN_FORMAT_MESSAGE, validateImportOptions, type ImportOptions } from "./engines/ghidra-import";
import {
	DIFF_RUNNING_MESSAGE,
	DiffRunError,
	DiffRuns,
	DiffTask,
	NEEDS_GHIDRA_MESSAGE as DIFF_NEEDS_GHIDRA_MESSAGE,
	cleanDiffDir,
	parseApplyBody,
	parseDiffBody,
	runApply,
	sessionFailure as diffSessionFailure,
	type AddressConverters,
} from "./engines/ghidra-diff";
import {
	EXPORT_TIMEOUT_MS as DIFF_EXPORT_TIMEOUT_MS,
	GZF_NEEDS_GHIDRA_MESSAGE,
	IMPORT_SARIF_TIMEOUT_MS,
	INTEROP_DIR,
	INTEROP_NEEDS_GHIDRA_MESSAGE,
	INVALID_GZF_MESSAGE,
	INVALID_SARIF_MESSAGE,
	MAX_SARIF_BYTES,
	contentDisposition,
	exportFileName,
	isGzfName,
	parseExportFormat,
	readImportResult,
} from "./engines/ghidra-interop";
import {
	buildNames,
	buildSegments,
	callgraph,
	CALLGRAPH_MAX_DEPTH,
	type RelayMap,
	normalizeFunctionId,
	annotateRelays,
	relayMapFrom,
	xrefsFrom,
	type CallerMap,
	type NavFunction,
	type SegmentEntry,
} from "./nav";
import { buildTypeObject, canonicalTypeSpacing, formatTypeObject, parseTypeExpression, PRIMITIVES, type TypeEntry, type TypeObject } from "./model-types";
import {
	MAX_SEARCH_LIMIT,
	parseAddress,
	type FunctionRange,
	SEARCH_LINE_LENGTH,
	type FunctionEntry,
	type ImportEntry,
	type IndexStatus,
	type Segment,
	type SearchHit,
	type StringEntry,
	type XrefEntry,
	extractLocalVariables,
	parseDisassembly,
	ptmlToText,
	type AddressRef,
} from "./read-index";
import {
	detectFormat,
	MAX_BYTES_RANGE,
	parsePeExports,
	parseSections,
	readRange,
	readWholeFile,
	rebaseSections,
	sectionForOffset,
	segmentForAddress,
	segmentForOffset,
	type BinarySection,
	type BinarySegment,
} from "./binary";
import { ProjectStore } from "./store";

const hex = (value: number): string => `0x${value.toString(16)}`;
import { apiError, json, type Project } from "./types";

/**
 * `?v <expr>`, `?vi`, `? <expr>` : la famille `?` de rizin 0.9.1 ne sait plus
 * calculer (« Error while parsing command », mesuré). L'équivalent est `%` :
 * `% 0x10+1` affiche les conversions, `%vi 0x10+1` la valeur entière.
 *
 * Seuls les segments qui demandent un **calcul** sont traduits : `?` seul
 * (aide) et `?af` (aide d'une commande) restent intacts.
 */
export function translateQuestionMath(line: string): string {
	return line
		.split(";")
		.map((segment) => {
			const trimmed = segment.trimStart();
			const match = /^\?([a-zA-Z]*)(\s+)(\S.*)$/.exec(trimmed);
			if (!match) return segment;
			const [, letters, space, expression] = match;
			// `?af x` n'est pas un calcul : c'est l'aide de `af`.
			if (letters !== "" && letters !== "v" && letters !== "vi" && letters !== "e") return segment;
			if (letters === "e") return segment; // `?e` n'existe pas non plus : laissé tel quel
			return `%${letters}${space}${expression}`;
		})
		.join("; ");
}

/** Troncature des sorties de la barre de commandes (256 Kio). */
const COMMAND_OUTPUT_LIMIT = 256 * 1024;

/** Message du contrat pour un projet créé avec un moteur qui n'existe plus. */
const ENGINE_REMOVED = "Engine removed. Delete this project and import the binary again.";

/**
 * Projet créé avec un moteur qui n'existe plus : le champ est absent (projets
 * antérieurs) ou porte une valeur inconnue. Aucune migration : la vue le montre
 * en échec et `open` refuse.
 *
 * Le test ne nomme **volontairement** aucun moteur : « ni rizin ni ghidra ».
 */
const isRemovedEngine = (project: { engine?: string }): boolean =>
	project.engine !== "rizin" && project.engine !== "ghidra";

export interface ServiceOptions {
	/** Racine des sessions d'émulation (`/data/emu`). */
	emuDir?: string;
	/** Dossiers de travail des comparaisons de versions (`/data/diff`), vidés au démarrage. */
	diffDir?: string;
	/** Réglages du démon d'émulation (tests : `bun` + faux démon). */
	emu?: {
		python?: string;
		daemon?: string;
		rootfs?: string;
		commandTimeoutMs?: number;
		stateTimeoutMs?: number;
		maxSessions?: number;
	};
	/**
	 * Index de noms injectable pour les tests (`pcSymbol`, `symbol` de pile) :
	 * permet d'éprouver chaque moteur avec un index factice, sans son démon.
	 */
	emuSymbols?: (projectId: string) => Promise<EmuSymbol[]>;
	dataDir?: string;
	projectsDir?: string;
	cacheDir?: string;
	stateFile?: string;
	logsDir?: string;
	engineQueueTimeoutMs?: number;
	analysisTimeoutMs?: number;
	/** Délai minimal avant de retenter un `axlj` en échec. */
	refCountRetryMs?: number;
	maxUploadBytes?: number;
	/** Listing linéaire injectable (tests) ; par défaut un rizin sans analyse. */
	/** Plages de fonctions injectables (tests) : `[début, dernière adresse]`. */
	linearFunctionRanges?: (
		engine: EngineName,
	) => Promise<Array<{ id: string; ranges: Array<[number, number]> }>>;
	linearDisassembler?: Partial<LinearDisassembler> & {
		lines(
			projectId: string,
			binaryPath: string,
			address: number,
			before: number,
			after: number,
		): Promise<LinearRawLine[]>;
	};
	version?: string;
	/**
	 * Injectable pour les tests : lance l'analyse **rizin** (faux analyseur).
	 * En production, la file passe par `#startRizinPreload`.
	 */
	rizinStarter?: (project: { id: string; name: string; path: string; timeoutMs: number }) => AnalysisHandle;
	/** Binaire rizin (les tests branchent un faux répondant de pipe). */
	rizinBin?: string;
	/** Installation de Ghidra dont on lit les `.ldefs` (défaut : `UV_GHIDRA_HOME`, sinon déduite d'`UV_GHIDRA_ANALYZE`). */
	ghidraHome?: string;
}

/** Comparaison de signatures tolérante aux espaces (`char*` = `char *`). */
function squashSpaces(value: string): string {
	return value.replace(/\s+/g, " ").replace(/\s*\*\s*/g, " *").trim();
}

/** Projet ghidra actif prêt pour une route de types (`#typesContext`). */
interface TypesContext {
	id: string;
	model: GhidraModel;
	map: ReturnType<typeof buildAddressMap>;
	path: string;
	imageBase: number;
}

export class UltravioletService {
	readonly #store: ProjectStore;
	readonly #projectsDir: string;
	/** Moteur Rizin : un processus par projet, créé à l'ouverture. */
	#rizin: RizinEngine | null = null;
	#ghidra: GhidraEngine | null = null;
	/** Catalogue des langages Ghidra (`.ldefs`), lu à la demande puis gardé en mémoire. */
	readonly #languages: LanguageCatalog;
	readonly #cacheDir: string;
	readonly #logsDir: string;
	readonly #history: EditHistoryStore;
	readonly #analysisTimeoutMs: number;
	readonly #maxUploadBytes: number;
	readonly #linearRangesInjected:
		| ((engine: EngineName) => Promise<Array<{ id: string; ranges: Array<[number, number]> }>>)
		| null;
	readonly #linearInjected: (Partial<LinearDisassembler> & {
		lines(
			projectId: string,
			binaryPath: string,
			address: number,
			before: number,
			after: number,
		): Promise<LinearRawLine[]>;
	}) | null;
	readonly #version: string;
	readonly #rizinStarter: ServiceOptions["rizinStarter"];
	readonly #rizinBin: string;

	#queue: string[] = [];
	#current: { id: string; handle: AnalysisHandle } | null = null;
	#activeProjectId: string | null = null;

	#emu: EmuManager | null = null;
	readonly #emuDir: string;
	readonly #diffDir: string;
	readonly #emuOptions: ServiceOptions["emu"];
	readonly #emuSymbolsOverride: ServiceOptions["emuSymbols"];

	constructor(options: ServiceOptions = {}) {
		const projectsDir = options.projectsDir ?? PROJECTS_DIR;
		// Les sessions d'émulation vivent à côté des projets (…/emu), donc un
		// `projectsDir` surchargé les déplace aussi (tests, autre volume).
		this.#emuDir = options.emuDir ?? (options.projectsDir ? join(dirname(options.projectsDir), "emu") : "/data/emu");
		this.#diffDir = options.diffDir ?? (options.projectsDir ? join(dirname(options.projectsDir), "diff") : "/data/diff");
		// Reliquats d'un service arrêté pendant une comparaison (dossiers `<diffId>`).
		cleanDiffDir(this.#diffDir);
		this.#emuOptions = options.emu;
		this.#emuSymbolsOverride = options.emuSymbols;
		this.#projectsDir = projectsDir;
		this.#cacheDir = options.cacheDir ?? CACHE_DIR;
		this.#store = new ProjectStore(options.stateFile ?? STATE_FILE);
		// Par défaut, les journaux vivent à côté des projets (…/logs), ce qui suit
		// automatiquement un `projectsDir` surchargé (tests, autre volume).
		this.#logsDir =
			options.logsDir ?? (options.projectsDir ? join(dirname(options.projectsDir), "logs") : LOGS_DIR);
		this.#history = new EditHistoryStore(this.#projectsDir);
		this.#analysisTimeoutMs = options.analysisTimeoutMs ?? ANALYSIS_TIMEOUT_MS;
		this.#rzRefCounts = new RefCountCache(options.refCountRetryMs);
		this.#maxUploadBytes = options.maxUploadBytes ?? MAX_UPLOAD_BYTES;
		this.#linearInjected = options.linearDisassembler ?? null;
		this.#linearRangesInjected = options.linearFunctionRanges ?? null;
		this.#version = options.version ?? SERVICE_VERSION;
		this.#rizinStarter = options.rizinStarter;
		this.#rizinBin = options.rizinBin ?? process.env.UV_RIZIN_BINARY ?? "rizin";
		this.#languages = new LanguageCatalog(() => options.ghidraHome ?? ghidraHomeFromEnv());

		mkdirSync(this.#projectsDir, { recursive: true });
		mkdirSync(this.#cacheDir, { recursive: true });
		mkdirSync(this.#logsDir, { recursive: true });
		this.#store.load();
	}

	// ---------------------------------------------------------------- lecture

	/**
	 * `GET /api/uv/health` — versions annoncées par l'image, jamais devinées :
	 * `unknown` quand la variable d'environnement n'est pas posée (build local).
	 */
	health(): Response {
		return json({
			ok: true,
			version: this.#version,
			engines: {
				rizin: process.env.UV_RIZIN_VERSION ?? "unknown",
				ghidra: process.env.UV_GHIDRA_VERSION ?? "unknown",
			},
		});
	}

	list(): Response {
		return json(this.#store.all().map((project) => this.#view(project)));
	}

	get(id: string): Response {
		const project = this.#store.get(id);
		if (!project) return apiError("project-not-found", "Project not found", 404);
		return json(this.#view(project));
	}

	// ---------------------------------------------------------------- imports

	async create(request: Request): Promise<Response> {
		// `formData()` est typé par undici dans @types/node et par le DOM dans Bun :
		// on reste sur une forme minimale, sans dépendre de l'identité du type.
		let form: { get(name: string): unknown };
		try {
			form = (await request.formData()) as unknown as { get(name: string): unknown };
		} catch {
			return apiError("invalid-multipart", "Expected a multipart/form-data body with a `file` field", 400);
		}
		const uploaded = form.get("file") as
			| { size: number; name?: string; arrayBuffer(): Promise<ArrayBuffer> }
			| null
			| undefined;
		if (!uploaded || typeof uploaded.arrayBuffer !== "function") {
			return apiError("missing-file", "Missing `file` field", 400);
		}
		if (uploaded.size === 0) return apiError("empty-file", "Uploaded file is empty", 400);
		if (uploaded.size > this.#maxUploadBytes) {
			const limitMb = Math.round(this.#maxUploadBytes / (1024 * 1024));
			return apiError("file-too-large", `File exceeds the ${limitMb} MB limit`, 413);
		}

		const requestedEngine = form.get("engine");
		const engineValue = typeof requestedEngine === "string" && requestedEngine.length > 0 ? requestedEngine : "rizin";
		if (engineValue !== "rizin" && engineValue !== "ghidra") {
			return apiError("invalid-engine", 'engine must be "rizin" or "ghidra"', 400);
		}
		// G13 : une archive Ghidra (`.gzf`) n'existe que pour ghidra (`docs/CONTRACT-interop.md` §1).
		const archive = isGzfName(uploaded.name);
		if (archive && !supports(engineValue, "interop", "import-gzf")) {
			return apiError("unsupported-for-engine", GZF_NEEDS_GHIDRA_MESSAGE, 422);
		}
		// Profondeur d'analyse ghidra (`full` = analyseurs supplémentaires).
		// Validée **toujours**, pour ne pas accepter silencieusement une valeur
		// inconnue ; conservée pour ghidra seulement, ignorée sur les autres
		// moteurs (documenté dans `docs/CONTRACT-analysis.md`).
		const requestedAnalysis = form.get("analysis");
		const analysisValue =
			typeof requestedAnalysis === "string" && requestedAnalysis.length > 0 ? requestedAnalysis : "default";
		if (analysisValue !== "default" && analysisValue !== "full") {
			return apiError("invalid-analysis", 'analysis must be "default" or "full"', 400);
		}
		// Archive `.gzf` : importée telle quelle, les options d'import et d'analyse sont ignorées sans erreur.
		if (archive) {
			return this.#createFromBytes(basename(uploaded.name || "binary"), new Uint8Array(await uploaded.arrayBuffer()), "ghidra", "default", undefined, {}, true);
		}
		// G5 : options d'import ghidra. Validées **toujours** (comme `analysis`), conservées pour ghidra
		// seulement, ignorées sur rizin.
		const validated = validateImportOptions(
			{
				language: form.get("language"),
				compiler: form.get("compiler"),
				baseAddress: form.get("baseAddress"),
				loader: form.get("loader"),
			},
			engineValue === "ghidra" ? this.#languages : null,
		);
		if (!validated.ok) return apiError(validated.code, validated.message, validated.status);
		// G11 : surcharges d'analyseurs (`{nom: bool}`), validées pour tout moteur, ignorées sur rizin.
		const analyzers = parseAnalyzersField(form.get("analyzers"));
		if (!analyzers.ok) return apiError(analyzers.code, analyzers.message, analyzers.status);
		const bytes = new Uint8Array(await uploaded.arrayBuffer());
		return this.#createFromBytes(
			basename(uploaded.name || "binary"),
			bytes,
			engineValue,
			analysisValue as AnalysisMode,
			validated.options,
			analyzers.analyzers,
		);
	}

	/**
	 * Crée un projet à partir d'octets déjà en mémoire. Extrait de `create` pour
	 * que le **fork** (`/patches/fork`) réutilise exactement le même chemin
	 * (disque, store, file d'analyse, vue).
	 */
	#createFromBytes(
		name: string,
		bytes: Uint8Array,
		engine: EngineName,
		analysis: AnalysisMode,
		importOptions?: ImportOptions,
		analyzers: Record<string, boolean> = {},
		archive = false,
	): Response {
		const id = this.#newId();
		const dir = `${this.#projectsDir}/${id}`;
		mkdirSync(dir, { recursive: true });
		writeFileSync(`${dir}/${name}`, bytes);
		const overrides = engine === "ghidra" && Object.keys(analyzers).length > 0;
		if (overrides) writeFileSync(`${dir}/analyzers.json`, JSON.stringify(analyzers));

		const project: Project = {
			id,
			name,
			size: bytes.byteLength,
			sha256: createHash("sha256").update(bytes).digest("hex"),
			// Rizin a maintenant un vrai préchargement (avenant 1) : analyse en
			// arrière-plan dans la file commune, donc `queued` comme ghidra.
			status: "queued",
			createdAt: new Date().toISOString(),
			// `full` allonge l'analyse : plancher de 60 min, sans changer le délai
			// des projets `default` (contrat, § Délai).
			timeoutMs:
				engine === "ghidra" && analysis === "full"
					? Math.max(this.#analysisTimeoutMs, FULL_ANALYSIS_TIMEOUT_MS)
					: this.#analysisTimeoutMs,
			engine,
			...(engine === "ghidra" ? { analysis } : {}),
			...(engine === "ghidra" && importOptions ? importOptionsRecord(importOptions) : {}),
			...(overrides ? { analyzers } : {}),
			// G13 : archive Ghidra importée telle quelle, sans analyse.
			...(archive ? { source: "gzf" as const } : {}),
		};
		// Le contrat impose un 201 avec le statut `queued` : on enregistre une copie
		// (que la file fera passer à `analyzing`) et on répond avec l'instantané.
		this.#store.put({ ...project });
		this.#queue.push(id);
		this.#pump();

		// Même vue que `GET /projects` : `engine` et `analysis` sont toujours
		// présents, l'interface n'a pas à deviner.
		return json(this.#view(project), 201);
	}

	// ------------------------------------------------------------- commandes

	async cancel(id: string): Promise<Response> {
		const project = this.#store.get(id);
		if (!project) return apiError("project-not-found", "Project not found", 404);

		if (this.#current?.id === id) {
			const handle = this.#current.handle;
			handle.cancel();
			// On attend que le statut soit effectivement écrit avant de répondre.
			await handle.done;
			return json(this.#view(this.#store.get(id)!));
		}
		const queuedAt = this.#queue.indexOf(id);
		if (queuedAt >= 0) {
			this.#queue.splice(queuedAt, 1);
			this.#finish(project, "cancelled");
			return json(this.#view(this.#store.get(id)!));
		}
		if (project.status === "cancelled") return json(this.#view(project));
		return apiError("not-cancellable", `Project is ${project.status}, nothing to cancel`, 409);
	}

	async remove(id: string): Promise<Response> {
		const project = this.#store.get(id);
		if (!project) return apiError("project-not-found", "Project not found", 404);

		if (this.#current?.id === id) {
			this.#current.handle.cancel();
			await this.#current.handle.done;
		}
		const queuedAt = this.#queue.indexOf(id);
		if (queuedAt >= 0) this.#queue.splice(queuedAt, 1);

		if (this.#activeProjectId === id) {
			await this.closeProjectEngine(id);
			this.#activeProjectId = null;
		} else {
			// Projet supprimé sans être actif : son processus rizin, s'il tourne
			// encore, doit partir avec lui.
			await this.closeProjectEngine(id);
		}
		this.#store.delete(id);
		this.#analysisTasks.delete(id);
		this.#scriptRuns.drop(id);
		rmSync(`${this.#projectsDir}/${id}`, { recursive: true, force: true });
		return new Response(null, { status: 204 });
	}

	/**
	 * Moteur d'un projet. Un projet d'un moteur retiré se lit `rizin` ici : il ne
	 * s'ouvre de toute façon pas (`open` répond `409 engine-removed`).
	 */
	#engineOf(projectId: string): EngineName {
		return this.#store.get(projectId)?.engine === "ghidra" ? "ghidra" : "rizin";
	}

	/** Moteur du projet actif (`null` si aucun projet ouvert). */
	activeEngine(): EngineName | null {
		return this.#activeProjectId ? this.#engineOf(this.#activeProjectId) : null;
	}

	/** Instance Rizin, créée à la demande. */
	#rizinEngine(): RizinEngine {
		this.#rizin ??= new RizinEngine({
			rizinBinary: this.#rizinBin,
			log: (message) => console.error(`[rizin] ${message}`),
			// `Ps`/`Po` : renommages et commentaires vivent dans le dossier du
			// projet, donc sur le volume — ils survivent au redémarrage.
			projectFile: (projectId) => `${this.#projectsDir}/${projectId}/rizin-project.rzdb`,
		});
		return this.#rizin;
	}

	/** Listing linéaire d'un projet rizin (`rizin -q0`), créé à la demande. */
	#linear: RizinLinear | null = null;
	/** Listing linéaire d'un projet Ghidra : la session persistante, **aucun** processus rizin. */
	#ghidraLinear: GhidraLinear | null = null;

	/**
	 * Listing linéaire **du moteur du projet** : `GhidraLinear` (session Ghidra) pour un projet Ghidra,
	 * `RizinLinear` sinon. Un faux injecté par les tests répond pour les deux (il ne lance rien).
	 */
	#linearDisassembler(projectId: string): Partial<LinearDisassembler> & Pick<LinearDisassembler, "lines"> {
		if (this.#linearInjected) return this.#linearInjected;
		if (this.#engineOf(projectId) === "ghidra") {
			this.#ghidraLinear ??= new GhidraLinear({
				host: {
					sessionOp: (id, path, op, payload) => this.#ghidraEngine().sessionOp(id, path, op, payload),
					model: (id, path) => this.#ghidraEngine().model(id, path),
				},
				log: (message) => console.error(`[linear] ${message}`),
			});
			return this.#ghidraLinear;
		}
		this.#linear ??= new RizinLinear({
			rizinBinary: this.#rizinBin,
			log: (message) => console.error(`[linear] ${message}`),
		});
		return this.#linear;
	}

	/** Instance Ghidra, créée à la demande (analyse en une passe). */
	#ghidraEngine(): GhidraEngine {
		this.#ghidra ??= new GhidraEngine({
			analyze: process.env.UV_GHIDRA_ANALYZE ?? "/ghidra/support/analyzeHeadless",
			scripts: process.env.UV_GHIDRA_SCRIPTS ?? "/app/ghidra-scripts",
			log: (message) => console.error(`[ghidra] ${message}`),
			// Options du décompilateur (G8) : rejouées à l'ouverture de chaque session du projet.
			sessionInit: (projectId) => {
				const stored = this.#decompilerStoredOptions(projectId);
				return Object.keys(stored).length > 0 ? stored : null;
			},
		});
		return this.#ghidra;
	}

	/**
	 * Analyse Ghidra en arrière-plan : même cycle que Rizin
	 * (`analyzing` → `ready`). On attend la **sortie du processus** puis on
	 * vérifie `model.json` : aucun sondage, et le délai du projet s'applique.
	 */
	/** `<dossier projet>/analyzers.json` (surcharges de l'import) : écrit au besoin, `undefined` s'il n'y en a pas. */
	#analyzersFile(project: Project): string | undefined {
		if (!project.analyzers || Object.keys(project.analyzers).length === 0) return undefined;
		const file = `${this.#projectsDir}/${project.id}/analyzers.json`;
		if (!existsSync(file)) writeFileSync(file, JSON.stringify(project.analyzers));
		return file;
	}

	/**
	 * G13 : une archive `.gzf` ne contient pas l'exécutable, mais Ghidra en garde les octets d'origine ; `ExtractOriginalFile.java` les
	 * a écrits à côté. Le service lit `<dossier>/<nom>` (carte d'adresses, listing, hexdump) : on y met le fichier d'origine et on range
	 * l'archive à côté (`archive.gzf`). Pas d'octets d'origine : l'archive reste en place.
	 */
	#adoptOriginalFile(path: string): void {
		const original = join(dirname(path), ORIGINAL_FILE);
		try {
			if (!existsSync(original) || statSync(original).size === 0) return;
			renameSync(path, join(dirname(path), ARCHIVE_FILE));
			renameSync(original, path);
		} catch (error) {
			console.error(`[ghidra] fichier d'origine non adopté : ${(error as Error).message}`);
		}
	}

	#startGhidraAnalysis(project: Project): AnalysisHandle {
		const engine = this.#ghidraEngine();
		const path = `${this.#projectsDir}/${project.id}/${project.name}`;
		let cancelled = false;
		const done = (async (): Promise<AnalysisOutcome> => {
			try {
				await engine.start(project.id, path, project.analysis ?? "default", projectImportOptions(project), this.#analyzersFile(project), project.source === "gzf");
				if (cancelled) return { status: "cancelled" };
				const finished = await Promise.race([
					engine.completion(project.id),
					new Promise<false>((resolve) => setTimeout(() => resolve(false), project.timeoutMs)),
				]);
				if (cancelled) return { status: "cancelled" };
				if (!finished) {
					// Ghidra sort avec le code 0 même quand il refuse le fichier : seul son log le dit.
					if (project.source === "gzf" && engine.invalidArchive(project.id)) {
						await engine.stop(project.id);
						return { status: "failed", error: INVALID_GZF_MESSAGE, code: "invalid-gzf" };
					}
					if (engine.unknownFormat(project.id)) {
						await engine.stop(project.id);
						return { status: "failed", error: UNKNOWN_FORMAT_MESSAGE, code: "unknown-format" };
					}
					await engine.stop(project.id);
					return { status: "failed", error: "Ghidra analysis failed: model.json was not produced in time." };
				}
				if (project.source === "gzf") this.#adoptOriginalFile(path);
				return { status: "ready" };
			} catch (error) {
				return { status: "failed", error: `Ghidra analysis failed: ${(error as Error).message}` };
			}
		})();
		return { pid: 0, done, cancel: () => { cancelled = true; } };
	}

	/**
	 * Contexte de lecture ghidra : `model.json` + `AddressMap` du binaire, ou
	 * réponse d'erreur. Une seule lecture par requête ; les adresses sont
	 * rebasées par les lecteurs de `ghidra-model.ts`.
	 */
	/**
	 * Carte d'adresses du projet : celle de son moteur. Un projet Ghidra brut (`BinaryLoader`) est une
	 * identité à `imageBase` ; sinon (ELF, PE, rizin) c'est `buildAddressMap`.
	 */
	#addressMapOf(projectId: string, path: string, bytes: Uint8Array): ReturnType<typeof buildAddressMap> {
		if (this.#engineOf(projectId) !== "ghidra") return buildAddressMap(bytes);
		return buildGhidraAddressMap(bytes, this.#ghidraEngine().peekModel(projectId, path));
	}

	async #ghidraContext(): Promise<
		{ id: string; model: GhidraModel; map: ReturnType<typeof buildAddressMap>; path: string } | Response
	> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const project = this.#store.get(activeId);
		if (!project) return apiError("project-not-found", "Project not found", 404);
		const path = `${this.#projectsDir}/${activeId}/${project.name}`;
		const model = await this.#ghidraEngine().model(activeId, path);
		if (!model) {
			return apiError("engine-down", "The ghidra model is not available for this project.", 503);
		}
		return { id: activeId, model, map: buildGhidraAddressMap(readWholeFile(path), model), path };
	}

	/**
	 * Le C (jetons, variables du décompilateur) d'une fonction vient à la demande dans un modèle
	 * allégé : on le fait venir avant de lire la fonction. `true` si elle est utilisable.
	 */
	async #ghidraEnsureDecompiled(context: { id: string; path: string }, entry: string): Promise<boolean> {
		return this.#ghidraEngine().ensureDecompiled(context.id, context.path, entry);
	}

	/**
	 * Édition ghidra : convertit la cible (service → Ghidra), lit la valeur
	 * courante dans le modèle, lance `ApplyEdit.java`, journalise et renvoie le
	 * C ré-exporté. Aucune écriture sans effet : un `applyEdit` qui n'a rien
	 * changé répond `409 type-ignored`.
	 */
	async #ghidraApply(
		activeId: string,
		action: "rename" | "comment" | "retype" | "signature" | StructureAction | "restore",
		target: string,
		value: string,
	): Promise<Response> {
		const context = await this.#ghidraContext();
		if (context instanceof Response) return context;
		const imageBase = imageBaseOf(context.model);
		if (imageBase === null) return apiError("invalid-model", "model.json has no imageBase", 500);
		const converted = toGhidraTarget(target, imageBase, context.map);
		if (!converted) return apiError("unsupported-target", `The location "${target}" is not supported by the ghidra engine.`, 422);
		// Une variable du décompilateur n'existe qu'une fois la fonction décompilée : on la fait venir
		// avant de lire la valeur courante et de chercher un conflit de nom.
		if (/\/(local|param)\//.test(converted.target)) {
			const owner = /0x([0-9a-fA-F]+)/.exec(converted.target)?.[1];
			if (owner) await this.#ghidraEnsureDecompiled(context, owner);
		}
		// Opérations **structurelles** : la cible est toujours `/address/0x…` et
		// `before`/`after` sont des états d'unité, rendus par le script
		// (`STRUCTURE OK`). Rien à lire dans le modèle, donc aucune valeur
		// courante : c'est le moteur qui fait foi.
		const isStructure = isStructureAction(action) || action === "restore";
		if (isStructure) {
			if (parseAddressTarget(target) === null) {
				return apiError("invalid-address", `"${target}" is not an /address/0x… target.`, 400);
			}
			// Type validé **avant** le headless : un `not a type!!` ne doit pas
			// coûter 11 s de Ghidra ni laisser une trace dans l'historique.
			if (action === "define-data") {
				const parsed = parseTypeExpression(value);
				if (!parsed.ok) return apiError(parsed.code, parsed.message, 400);
			}
		}
		// Un commentaire d'**instruction** vise `/address/<adresse>` : la cible
		// n'est pas une fonction, donc pas de valeur courante à lire — mais
		// l'édition est légitime (l'UI commente les lignes du désassemblage).
		const isAddressComment = action === "comment" && target.startsWith("/address/");
		const before = isStructure || isAddressComment
			? ""
			: this.#ghidraValueOf(context.model, imageBase, context.map.base, action, target);
		if (before === null) return apiError("unsupported-target", `"${target}" is not editable in this engine.`, 422);
		if (action === "signature") {
			// Cible : une **fonction** (`/function/0x…` avec ou sans `:<espace d'adresses>`), rien d'autre.
			if (!/\/function\/0x[0-9a-fA-F]+(:[^/\s]+)?$/.test(target)) {
				return apiError("unsupported-target", `"${target}" is not a function: a full signature only applies to one.`, 422);
			}
			// Signature identique à l'actuelle : 200, sans entrée d'historique.
			if (squashSpaces(value) === squashSpaces(before)) {
				return json({ action, target, before, after: before, engine: "ghidra", code: null });
			}
		}
		if (action === "rename") {
			// Validation du contrat, puis conflit de nom **avant** d'appeler Ghidra :
			// il accepte un nom existant sans rien appliquer (200 + entrée de
			// journal `before === after`), alors que le contrat attend un refus.
			const validation = validateRename(value);
			if (!validation.ok) return apiError(validation.code, validation.message, 400);
			// Même valeur : le contrat dit 200 sans nouvelle entrée.
			if (value === before) {
				return json({ action, target, before, after: before, engine: "ghidra", code: null });
			}
			const globalAddress = /\/global\/0x([0-9a-fA-F]+)$/.exec(target);
			const conflict =
				globalAddress !== null
					? ghidraGlobalNameConflict(
							context.model,
							imageBase,
							context.map.base,
							Number.parseInt(globalAddress[1]!, 16),
							value,
						)
					: ghidraNameConflict(context.model, imageBase, context.map.base, target, value);
			if (conflict !== null) {
				return apiError("name-conflict", `"${value}" is already used by ${conflict}.`, 409);
			}
		}
		const result = await this.#ghidraEngine().applyEdit(activeId, context.path, {
			action,
			target: converted.target,
			value,
		});
		if (!result.ok) {
			const detail = lastScriptError(result.log);
			// La signature porte ses propres codes de contrat : un prototype
			// inanalysable n'est pas un « type ignoré ».
			const coded = /signature refuse: (invalid-signature|invalid-name|name-conflict|edit-not-applied): (.+)$/.exec(detail);
			if (coded) {
				const status = coded[1] === "invalid-signature" || coded[1] === "invalid-name" ? 400 : 409;
				return apiError(coded[1]!, coded[2]!, status);
			}
			// Codes du contrat structurel, émis par le script lui-même.
			// `lastScriptError` renvoie la ligne sans son préfixe `ApplyEdit: ERROR`.
			const structure = /(invalid-address|invalid-type|invalid-state|invalid-action|already-function|not-a-function|edit-not-applied): (.+)$/.exec(detail);
			if (structure) {
				const status =
					structure[1] === "invalid-address" || structure[1] === "invalid-type" || structure[1] === "invalid-action"
						? 400
						: 409;
				return apiError(structure[1]!, structure[2]!, status);
			}
			return apiError("type-ignored", `Ghidra did not apply the edit: ${detail}`, 409);
		}
		// Une **globale** ou un **segment** touché change le C de plusieurs
		// fonctions : l'instantané d'une seule ne suffit pas, on relance un
		// export complet (réouverture, jamais une réanalyse) et on mesure.
		// Une globale/segment change le C de plusieurs fonctions ; une
		// opération structurelle change la **liste des fonctions** : même
		// remède, ré-export complet (jamais une réanalyse).
		const needsFullExport = /\/(global|segment)\//.test(target) || isStructure;
		let reexportMs: number | null = null;
		if (needsFullExport) {
			reexportMs = await this.#ghidraEngine().reexport(activeId, context.path);
		} else {
			this.#ghidraPatchModel(
				this.#ghidraEngine().modelPath(activeId, context.path),
				converted.target,
				action,
				target,
				value,
				result.code,
				result.snapshot,
			);
		}
		// Valeur **réellement appliquée** : Ghidra peut transformer la demande
		// (`const char *` → `char *`). Journaliser la demande ferait refuser
		// l'undo suivant.
		let applied: string;
		if (isStructure) {
			// États d'unité rendus par le script : `undefined` → `function:main`.
			applied = result.after ?? value;
			if (applied === before) return apiError("edit-not-applied", "Ghidra did not change the unit state.", 409);
		} else if (action === "signature") {
			// `after` = signature **telle que Ghidra l'a appliquée**, jamais la
			// chaîne envoyée (Ghidra normalise `char*` en `char *`, les `...`…).
			applied = result.snapshot?.signature ?? value;
			if (squashSpaces(applied) === squashSpaces(before)) {
				return apiError("edit-not-applied", "Ghidra did not change the signature.", 409);
			}
		} else if (needsFullExport) {
			const fresh = await this.#ghidraContext();
			applied =
				fresh instanceof Response
					? value
					: (this.#ghidraValueOf(fresh.model, imageBaseOf(fresh.model) ?? 0, fresh.map.base, action, target) ??
						value);
		} else {
			applied =
				action === "comment" || !result.snapshot
					? value
					: (appliedMemberValue(result.snapshot, target, action as "rename" | "retype") ?? value);
		}
		// Garde-fou : une valeur « appliquée » identique à l'ancienne alors que la
		// demande différait signifie que le moteur n'a rien fait. Jamais de 200
		// silencieux, jamais d'entrée de journal qui rendrait `canUndo` menteur.
		const noOp =
			action === "comment" || action === "signature" || isStructure
				? null
				: noOpRenameError(before, value, applied);
		if (noOp !== null) return apiError("type-ignored", noOp, 409);
		const history = this.#history.load(activeId);
		this.#history.save(
			activeId,
			pushEdit(
				history,
				journalEntry({
					action,
					target,
					label: target,
					// Structure : `before` vient du moteur (état réel avant l'édition).
					before: isStructure ? (result.before ?? before) : before,
					after: applied,
					at: new Date().toISOString(),
				}),
			),
		);
		this.#bumpEpoch(activeId);
		return json({
			action,
			target,
			// Structure : `before` vient du moteur (état réel de l'unité).
			before: isStructure ? (result.before ?? before) : before,
			after: applied,
			engine: "ghidra",
			code: result.code,
			...(reexportMs === null ? {} : { reexportMs }),
			// UV-003 : l'état d'historique est poussé avec la réponse (le client n'a pas à le sonder)
			...this.#ghidraState(activeId),
		});
	}

	/**
	 * Export **partiel** du modèle après une édition : met à jour la seule
	 * fonction touchée (`name`, `params[i].type`, `locals[].type`, `c`) dans
	 * `model.json`, puis jette le cache. Aucune passe `ExportModel` complète
	 * (19 s sur `ls`, 270 s sur un PE de 191 Mo) : c'est ce qui rend les
	 * éditions utilisables, et ce qui permet à `edits/current` de voir l'état
	 * réel — sans quoi undo/redo répondent `409 history-conflict` à juste titre.
	 */
	#ghidraPatchModel(
		modelPath: string,
		ghidraEntry: string,
		action: string,
		target: string,
		value: string,
		code: string | null,
		snapshot: GhidraFunctionSnapshot | null = null,
	): void {
		if (!existsSync(modelPath)) return;
		type PatchModel = Parameters<typeof syncFunctionNameCopies>[0] & { functions?: Array<Record<string, unknown>> };
		let model: PatchModel;
		try {
			model = JSON.parse(readFileSync(modelPath, "utf8")) as PatchModel;
		} catch {
			return; // modèle illisible : on ne l'abîme pas
		}
		const functions = model.functions ?? [];
		// La cible arrive sous la forme `/function/0x104070/param/0` : on extrait
		// l'hexadécimal, puis on l'aligne sur la forme du modèle (`00104070`).
		const hex = /0x([0-9a-fA-F]+)/.exec(ghidraEntry)?.[1];
		if (!hex) return;
		const entry = hex.toLowerCase().padStart(8, "0");
		const fn = functions.find((candidate) => String(candidate.entry).toLowerCase() === entry);
		if (!fn) return;
		if (snapshot) {
			// `ApplyEdit` a ré-exporté la fonction : son instantané est la **seule**
			// source juste après une édition, parce que Ghidra renumérote les noms
			// auto-générés (`cVar1` → `cVar8`…) dès qu'un nom utilisateur est
			// committé. Il remplace **tous** les champs de la fonction — jetons
			// compris, sinon la coloration et les cibles disparaissent.
			if (mergeFunctionSnapshot(functions, entry, snapshot)) {
				// UV-001 : `names[]` et `calls[].callees[]` copient le nom de la fonction
				syncFunctionNameCopies(model, entry, snapshot.name);
				writeFileSync(modelPath, JSON.stringify(model));
			}
			return;
		}
		if (action === "rename") {
			const param = /\/param\/(\d+)/.exec(target);
			const local = /\/local\/(.+)$/.exec(target);
			if (param) {
				const params = (fn.params ?? []) as Array<{ name?: string }>;
				const item = params[Number.parseInt(param[1]!, 10)];
				if (item) item.name = value;
			} else if (local) {
				for (const list of ["locals", "highvars"] as const) {
					const entries = (fn[list] ?? []) as Array<{ name?: string }>;
					const item = entries.find((candidate) => candidate.name === local[1]);
					if (item) item.name = value;
				}
			} else {
				fn.name = value;
				syncFunctionNameCopies(model, entry, value);
			}
		}
		if (action === "retype") {
			const param = /\/param\/(\d+)/.exec(target);
			const local = /\/local\/(.+)$/.exec(target);
			if (param) {
				const params = (fn.params ?? []) as Array<{ name?: string; type?: string }>;
				const item = params[Number.parseInt(param[1]!, 10)];
				if (item) item.type = value;
			}
			if (local) {
				const locals = (fn.locals ?? []) as Array<{ name?: string; type?: string }>;
				const item = locals.find((candidate) => candidate.name === local[1]);
				if (item) item.type = value;
				// Variable du décompilateur : la déclaration est dans `highvars`.
				const highvars = (fn.highvars ?? []) as Array<{ name?: string; type?: string }>;
				const high = highvars.find((candidate) => candidate.name === local[1]);
				if (high) high.type = value;
			}
		}
		if (code) fn.c = code;
		// Écriture directe : le cache est invalidé juste après, et un modèle de
		// 191 Mo ne se réécrit qu'à l'édition, jamais à la lecture.
		writeFileSync(modelPath, JSON.stringify(model));
	}

	/** Valeur courante d'une cible, lue dans le modèle (nom, type ou commentaire). */
	#ghidraValueOf(
		model: GhidraModel,
		imageBase: number,
		base: number,
		action: EditAction,
		target: string,
	): string | null {
		const address = /0x([0-9a-fA-F]+)/.exec(target);
		if (!address) return null;
		const wanted = Number.parseInt(address[1]!, 16);
		// Les entrées du modèle sont en adresses **Ghidra** : on les ramène dans
		// l'espace du service avant de comparer (même formule que `toServiceAddress`).
		// Les entrées du modèle sont en hexadécimal **sans** préfixe `0x`
		// (`00104070`) : `parseHex` est la seule lecture correcte.
		// Les globales et les segments n'appartiennent à aucune fonction : on les
		// traite **avant** la recherche de fonction, sinon `!fn` rendrait `null`.
		// Globale : son **nom** (rename) ou son **type** (retype).
		const global = /\/global\/0x([0-9a-fA-F]+)$/.exec(target);
		if (global) {
			const wantedGlobal = Number.parseInt(global[1]!, 16);
			const addressOfGlobal = (entry: string): number | null => {
				const raw = parseHex(entry);
				return raw === null ? null : raw - imageBase + base;
			};
			if (action === "rename") {
				const symbol = model.names.find((entry) => addressOfGlobal(entry.address) === wantedGlobal);
				return symbol?.name ?? null;
			}
			const data = model.globals.find((entry) => addressOfGlobal(entry.address) === wantedGlobal);
			return data ? canonicalTypeSpacing(data.type) : null;
		}
		// Segment : son nom, repéré par l'adresse de **début** du bloc.
		const segment = /\/segment\/0x([0-9a-fA-F]+)$/.exec(target);
		if (segment) {
			const wantedSegment = Number.parseInt(segment[1]!, 16);
			const block = model.segments.find((entry) => {
				const start = parseHex(entry.start);
				return start !== null && start - imageBase + base === wantedSegment;
			});
			return block?.name ?? null;
		}
		const fn = model.functions.find((candidate) => {
			const raw = parseHex(candidate.entry);
			if (raw === null) return false;
			return raw - imageBase + base === wanted;
		});
		if (!fn) return null;
		if (action === "rename") {
			// Un **membre** (paramètre, locale, variable du décompilateur) porte
			// son propre nom : c'est lui qu'on renomme, pas la fonction.
			const paramIndex = /\/param\/(\d+)/.exec(target);
			if (paramIndex) return fn.params[Number.parseInt(paramIndex[1]!, 10)]?.name ?? null;
			const memberName = /\/local\/(.+)$/.exec(target);
			if (memberName) {
				const known =
					fn.locals.find((entry) => entry.name === memberName[1]) ??
					fn.highvars.find((entry) => entry.name === memberName[1]);
				return known?.name ?? null;
			}
			return fn.name;
		}
		if (action === "comment") return fn.comment ?? "";
		// Signature complète : la chaîne canonique du modèle, telle que Ghidra
		// l'a appliquée (préremplissage de « Edit signature… »).
		if (action === "signature") return fn.signature ?? null;
		// Type de **retour** : `/function/0x…/return`.
		if (/\/return$/.test(target)) {
			return fn.returnType ? canonicalTypeSpacing(fn.returnType) : null;
		}
		const param = /\/param\/(\d+)/.exec(target);
		if (param) return fn.params[Number.parseInt(param[1]!, 10)]?.type ?? null;
		const local = /\/local\/(.+)$/.exec(target);
		if (local) {
			// Une locale de pile est dans `locals` ; une variable du décompilateur
			// (`cVar1`, `pcVar6`…) est dans `highvars`. Les deux sont éditables.
			const type =
				fn.locals.find((entry) => entry.name === local[1])?.type ??
				fn.highvars.find((entry) => entry.name === local[1])?.type ??
				null;
			// Un **seul** formateur de type, partagé par les moteurs : sans cela la même
			// variable s'affiche `char * *` ici et `char **` ailleurs.
			return type === null ? null : canonicalTypeSpacing(type);
		}
		return null;
	}

	/** Annule / rétablit la dernière édition ghidra (journal `edits.json`). */
	async #ghidraStep(activeId: string, direction: "undo" | "redo"): Promise<Response> {
		const history = this.#history.load(activeId);
		const entry = direction === "undo" ? history.undo.at(-1) : history.redo.at(-1);
		if (!entry) {
			return apiError("history-conflict", direction === "undo" ? "Nothing to undo." : "Nothing to redo.", 409);
		}
		// Un run de script : une seule étape d'annulation Ghidra (`uv-script:<runId>`), à rejouer par la session.
		if (entry.action === "script-run") return this.#scriptStep(activeId, direction, history, entry);
		if (isTypeAction(entry.action)) return this.#typesStep(activeId, direction, history, entry);
		if (isFunctionAction(entry.action)) return this.#functionStep(activeId, direction, history, entry);
		if (isDecompilerAction(entry.action)) return this.#decompilerStep(activeId, direction, history, entry);
		if (isSymbolsEntry(entry)) return this.#symbolsStep(activeId, direction, history, entry);
		const intent = direction === "undo" ? invertEdit(entry) : replayEdit(entry);
		if (!intent) return apiError("history-conflict", "This entry cannot be replayed.", 409);
		const context = await this.#ghidraContext();
		if (context instanceof Response) return context;
		const expected = direction === "undo" ? entry.after : entry.before;
		// Renommer un **membre** change la cible elle-même (`/local/cVar1` devient
		// `/local/ch`) : on vérifie et on rejoue sur le nom attendu, sinon toute
		// annulation d'un rename de membre finirait en `409 history-conflict`.
		const member = /^(.*\/(?:param\/\d+|local\/))(.+)$/.exec(entry.target);
		const currentTarget = entry.action === "rename" && member ? `${member[1]}${expected}` : entry.target;
		// Les états d'unité (structurel) ne vivent pas dans le modèle : on ne
		// peut pas les comparer avant rejeu, le script fera foi (`restore`).
		const structural = isStructureAction(entry.action);
		if (!structural) {
			const current = this.#ghidraValueOf(
				context.model,
				imageBaseOf(context.model) ?? 0,
				context.map.base,
				entry.action === "comment" ? "comment" : entry.action,
				currentTarget,
			);
			if (entry.action !== "comment" && !historyMatches({ ...entry, after: expected }, current)) {
				return apiError("history-conflict", "The target no longer matches the journal entry.", 409);
			}
		}
		const imageBase = imageBaseOf(context.model);
		if (imageBase === null) return apiError("invalid-model", "model.json has no imageBase", 500);
		const converted = toGhidraTarget(currentTarget, imageBase, context.map);
		if (!converted) return apiError("unsupported-target", `"${entry.target}" is not editable.`, 422);
		const result = await this.#ghidraEngine().applyEdit(activeId, context.path, {
			action: intent.action,
			target: converted.target,
			value: intent.value,
		});
		if (!result.ok) return apiError("type-ignored", `Ghidra did not apply the ${direction}: ${lastScriptError(result.log)}`, 409);
		// Même règle que l'édition : une globale ou un segment change le C de
		// plusieurs fonctions, donc l'instantané d'une seule ne suffit pas et le
		// modèle doit être ré-exporté entièrement (sinon les noms restent périmés
		// après un undo, ce qui a été mesuré).
		if (/\/(global|segment)\//.test(entry.target) || structural) {
			await this.#ghidraEngine().reexport(activeId, context.path);
		} else {
			this.#ghidraPatchModel(
				this.#ghidraEngine().modelPath(activeId, context.path),
				converted.target,
				intent.action,
				entry.target,
				intent.value,
				result.code,
				result.snapshot,
			);
		}
		const next =
			direction === "undo"
				? { undo: history.undo.slice(0, -1), redo: [...history.redo, entry] }
				: { undo: [...history.undo, entry], redo: history.redo.slice(0, -1) };
		this.#history.save(activeId, next);
		this.#bumpEpoch(activeId);
		return json({ action: intent.action, target: entry.target, value: intent.value, engine: "ghidra", code: result.code, ...this.#ghidraState(activeId) });
	}

	// ------------------------------------------------------------------ symboles (G9)
	// Contrat : `docs/CONTRACT-symbols.md`. Logique pure : `engines/ghidra-symbols.ts`. Session : `symbols.*`.

	/** Projet ghidra actif prêt pour les routes de symboles, ou la réponse d'erreur (409 / 422 / 503). */
	async #symbolsContext(): Promise<TypesContext | Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (!supports(this.#engineOf(activeId), "symbols", "tree")) {
			return apiError("unsupported-for-engine", "Symbols, bookmarks and references are only available for ghidra projects.", 422);
		}
		const context = await this.#ghidraContext();
		if (context instanceof Response) return context;
		const imageBase = imageBaseOf(context.model);
		if (imageBase === null) return apiError("invalid-model", "model.json has no imageBase", 500);
		return { ...context, imageBase };
	}

	/** Une opération `symbols.*` ; l'erreur de la session garde son code et prend son statut dans `statuses` (`SYMBOLS_ERROR_STATUS`). */
	async #symbolsCall(
		context: { id: string; path: string },
		op: string,
		payload: Record<string, unknown>,
		statuses: Readonly<Record<string, number>> = SYMBOLS_ERROR_STATUS,
	): Promise<Record<string, unknown> | Response> {
		try {
			const body = await this.#ghidraEngine().sessionOp(context.id, context.path, op, payload);
			return body ?? apiError("session-unavailable", "The ghidra session is not available.", 503);
		} catch (error) {
			if (!(error instanceof SessionError)) throw error;
			const { code, message, ...extra } = error.body as Record<string, unknown>;
			const name = String(code);
			return apiError(name, String(message), statuses[name] ?? ANALYSIS_ERROR_STATUS[name] ?? 500, extra);
		}
	}

	/** Adresse du service d'un texte : `0x…` tel quel, sinon nom de fonction, de nom ou de globale du modèle. */
	#symbolsResolve(context: TypesContext, text: string): number | null {
		if (/^0x[0-9a-fA-F]+$/.test(text)) return Number.parseInt(text.slice(2), 16);
		if (text.length === 0 || /^0x/i.test(text)) return null;
		const candidates: Array<{ name: string; raw: string }> = [
			...context.model.functions.map((entry) => ({ name: entry.name, raw: entry.entry })),
			...context.model.names.map((entry) => ({ name: entry.name, raw: entry.address })),
			...context.model.globals.map((entry) => ({ name: entry.name, raw: entry.address })),
		];
		for (const candidate of candidates) {
			if (candidate.name !== text) continue;
			const raw = parseHex(candidate.raw);
			if (raw !== null) return toServiceAddress(context.model, context.map, raw);
		}
		return null;
	}

	/** Ce que l'écriture change dans le reste du service : labels et références → ré-export ; commentaire → C invalidé. */
	async #symbolsRefresh(context: TypesContext, scope: "label" | "comment" | "bookmark" | "reference", ghidraAddress: string): Promise<void> {
		const engine = this.#ghidraEngine();
		if (scope === "bookmark") return;
		if (scope === "comment") {
			if (!engine.invalidateDecompiled(context.id, context.path, ghidraAddress)) await engine.reexport(context.id, context.path);
			return;
		}
		await engine.reexport(context.id, context.path);
	}

	/**
	 * Une écriture de session = une transaction = une entrée de journal (`before` / `after` opaques) + époque.
	 * Valeur identique : ni ré-export, ni entrée, ni époque.
	 */
	async #symbolsWrite(
		context: TypesContext,
		op: string,
		payload: Record<string, unknown>,
		scope: "label" | "comment" | "bookmark" | "reference",
		ghidraAddress: string,
		journal: (outcome: { before: string; after: string }, result: Record<string, unknown>) => { action: EditAction; target: string; label: string },
	): Promise<Response | { result: Record<string, unknown>; outcome: { before: string; after: string }; entry: { action: EditAction; target: string; label: string }; changed: boolean }> {
		const result = await this.#symbolsCall(context, op, payload);
		if (result instanceof Response) return result;
		const outcome = parseSymbolsOutcome(result);
		if (!outcome) return apiError("invalid-response", "The symbols session returned an unreadable result.", 502);
		const entry = journal(outcome, result);
		const changed = outcome.before !== outcome.after;
		if (changed) {
			await this.#symbolsRefresh(context, scope, ghidraAddress);
			this.#history.save(
				context.id,
				pushEdit(
					this.#history.load(context.id),
					journalEntry({ ...entry, before: outcome.before, after: outcome.after, at: new Date().toISOString() }),
				),
			);
			this.#bumpEpoch(context.id);
		}
		return { result, outcome, entry, changed };
	}

	/** `POST /api/uv/edits` `create-name` / `rename-flag` / `rename-global` / `delete-name` (ghidra). Session : `symbols.label*`. */
	async #symbolsLabelEdit(action: LabelAction, target: string, value: string): Promise<Response> {
		const context = await this.#symbolsContext();
		if (context instanceof Response) return context;
		const plan = buildLabelPlan(action, target, value, (address) => serviceToGhidra(address, context.imageBase, context.map.base));
		if (!plan.ok) return apiError(plan.code, plan.message, plan.status);
		const written = await this.#symbolsWrite(context, plan.op, plan.payload, "label", String(plan.payload.address), (outcome, result) => ({
			action,
			target: `/address/${plan.address}`,
			label: labelEditLabel(action, { ...outcome, name: typeof result.name === "string" ? result.name : value }),
		}));
		if (written instanceof Response) return written;
		return json({
			action,
			target: written.entry.target,
			before: written.outcome.before,
			after: written.outcome.after,
			engine: "ghidra",
			code: null,
			...this.#ghidraState(context.id),
		});
	}

	/** `POST /api/uv/edits` `comment` sur `/address/0x…` (ghidra, tous les `kind`). Session : `symbols.comment`. */
	async #symbolsCommentEdit(target: string, value: string, kind: CommentKind): Promise<Response> {
		const context = await this.#symbolsContext();
		if (context instanceof Response) return context;
		const plan = buildCommentPlan(target, value, kind, (address) => serviceToGhidra(address, context.imageBase, context.map.base));
		if (!plan.ok) return apiError(plan.code, plan.message, plan.status);
		const written = await this.#symbolsWrite(context, plan.op, plan.payload, "comment", String(plan.payload.address), () => ({
			action: "comment",
			target: commentTarget(plan.address, kind),
			label: commentLabel(kind, plan.address),
		}));
		if (written instanceof Response) return written;
		return json({
			action: "comment",
			target: written.entry.target,
			before: written.outcome.before,
			after: written.outcome.after,
			engine: "ghidra",
			code: null,
			...this.#ghidraState(context.id),
		});
	}

	/** Annule / rétablit une entrée G9 : la session rétablit le côté voulu (`symbols.restore`), opaque. */
	async #symbolsStep(activeId: string, direction: "undo" | "redo", history: { undo: Edit[]; redo: Edit[] }, entry: Edit): Promise<Response> {
		const plan = symbolsReplayPlan(entry, direction);
		if (!plan) return apiError("history-conflict", "This entry cannot be replayed.", 409);
		const context = await this.#symbolsContext();
		if (context instanceof Response) return context;
		const address = serviceToGhidra(plan.address, context.imageBase, context.map.base);
		const to = plan.to === undefined ? undefined : serviceToGhidra(plan.to, context.imageBase, context.map.base);
		if (address === null || to === null) return apiError("history-conflict", "The address of this entry is not valid any more.", 409);
		const result = await this.#symbolsCall(context, "symbols.restore", { ...plan.payload, address, ...(to === undefined ? {} : { to }) });
		if (result instanceof Response) return result;
		await this.#symbolsRefresh(context, plan.scope, address);
		const next =
			direction === "undo"
				? { undo: history.undo.slice(0, -1), redo: [...history.redo, entry] }
				: { undo: [...history.undo, entry], redo: history.redo.slice(0, -1) };
		this.#history.save(activeId, next);
		this.#bumpEpoch(activeId);
		return json({
			action: entry.action,
			target: entry.target,
			...(typeof result.before === "string" ? { before: result.before } : {}),
			...(typeof result.after === "string" ? { after: result.after } : {}),
			engine: "ghidra",
			code: null,
			...this.#ghidraState(activeId),
		});
	}

	/** Adresses d'un signet de la session → adresses du service. */
	#symbolsBookmark(context: TypesContext, value: unknown): Bookmark | null {
		const bookmark = readBookmark(value);
		return bookmark ? { ...bookmark, address: ghidraToService(bookmark.address, context.imageBase, context.map.base) } : null;
	}

	/** `GET /api/uv/symbols/tree` — arbre des symboles, en cache par époque. Session : `symbols.tree`. */
	async symbolsTree(): Promise<Response> {
		const context = await this.#symbolsContext();
		if (context instanceof Response) return context;
		const epoch = this.#ghidraEpochs.get(context.id) ?? 0;
		const cached = this.#symbolsTrees.get(context.id);
		if (cached && cached.epoch === epoch) return json({ epoch, engine: "ghidra", root: cached.root, truncated: cached.truncated });
		const result = await this.#symbolsCall(context, "symbols.tree", {});
		if (result instanceof Response) return result;
		const tree = readTree(result);
		if (!tree) return apiError("invalid-response", "The symbols session returned an unreadable tree.", 502);
		const root = convertTree(tree.root, (address) => ghidraToService(address, context.imageBase, context.map.base));
		this.#symbolsTrees.set(context.id, { epoch, root, truncated: tree.truncated });
		return json({ epoch, engine: "ghidra", root, truncated: tree.truncated });
	}
	#symbolsTrees = new Map<string, { epoch: number; root: TreeNode; truncated: boolean }>();

	/** `GET /api/uv/bookmarks?type=&category=` — signets triés, compteurs sur la liste complète. Session : `symbols.bookmarks`. */
	async bookmarksList(params: URLSearchParams): Promise<Response> {
		const context = await this.#symbolsContext();
		if (context instanceof Response) return context;
		const query = parseBookmarkQuery(params);
		if (!query.ok) return apiError(query.code, query.message, query.status);
		const result = await this.#symbolsCall(context, "symbols.bookmarks", {});
		if (result instanceof Response) return result;
		const all = (Array.isArray(result.bookmarks) ? result.bookmarks : [])
			.map((value) => this.#symbolsBookmark(context, value))
			.filter((bookmark): bookmark is Bookmark => bookmark !== null);
		const { type, category } = query;
		const listing = bookmarkListing(all, { ...(type === undefined ? {} : { type }), ...(category === undefined ? {} : { category }) });
		return json({ epoch: this.#ghidraEpochs.get(context.id) ?? 0, engine: "ghidra", ...listing });
	}

	/** `POST /api/uv/bookmarks` — pose un signet (`201`) ou en remplace un identique (`200`). Session : `symbols.bookmarkAdd`. */
	async bookmarksAdd(request: Request): Promise<Response> {
		const context = await this.#symbolsContext();
		if (context instanceof Response) return context;
		const body = await this.#typesBody(request);
		if (body instanceof Response) return body;
		const parsed = parseBookmarkRequest(body, (text) => this.#symbolsResolve(context, text));
		if (!parsed.ok) return apiError(parsed.code, parsed.message, parsed.status);
		const address = serviceToGhidra(parsed.address, context.imageBase, context.map.base);
		if (address === null) return apiError("invalid-address", `Invalid address "${parsed.address}": expected hex address or known symbol.`, 400);
		const written = await this.#symbolsWrite(
			context,
			"symbols.bookmarkAdd",
			{ address, type: parsed.type, category: parsed.category, comment: parsed.comment },
			"bookmark",
			address,
			() => ({ action: "bookmark-add", target: bookmarkTarget(parsed.address), label: bookmarkAddLabel(parsed.type, parsed.address) }),
		);
		if (written instanceof Response) return written;
		const bookmark = this.#symbolsBookmark(context, written.result.bookmark);
		if (!bookmark) return apiError("invalid-response", "The symbols session returned an unreadable bookmark.", 502);
		return json({ bookmark, ...this.#ghidraState(context.id) }, written.outcome.before === "" ? 201 : 200);
	}

	/** `DELETE /api/uv/bookmarks?id=` — retire un signet modifiable. Session : `symbols.bookmarkDelete`. */
	// `bookmarkId` et non `id` : `id` est l'identifiant de requête du protocole de session (écart au contrat, voir le rapport).
	async bookmarksDelete(params: URLSearchParams): Promise<Response> {
		const context = await this.#symbolsContext();
		if (context instanceof Response) return context;
		const id = params.get("id");
		if (!id) return apiError("invalid-request", "A bookmark id is required.", 400);
		const written = await this.#symbolsWrite(context, "symbols.bookmarkDelete", { bookmarkId: id }, "bookmark", "0x0", (_outcome, result) => {
			const bookmark = this.#symbolsBookmark(context, result.bookmark);
			return {
				action: "bookmark-delete",
				target: bookmarkTarget(bookmark?.address ?? "0x0"),
				label: bookmarkDeleteLabel(bookmark?.type ?? "Note", bookmark?.address ?? "0x0"),
			};
		});
		if (written instanceof Response) return written;
		const bookmark = this.#symbolsBookmark(context, written.result.bookmark);
		if (!bookmark) return apiError("invalid-response", "The symbols session returned an unreadable bookmark.", 502);
		return json({ bookmark, ...this.#ghidraState(context.id) });
	}

	/** Référence de la session → adresses du service. */
	#symbolsReference(context: TypesContext, value: unknown): Reference | null {
		const reference = readReference(value);
		return reference
			? {
					...reference,
					from: ghidraToService(reference.from, context.imageBase, context.map.base),
					to: ghidraToService(reference.to, context.imageBase, context.map.base),
				}
			: null;
	}

	/** `POST /api/uv/references` — ajoute une référence manuelle. Session : `symbols.refAdd`. */
	async referencesAdd(request: Request): Promise<Response> {
		const context = await this.#symbolsContext();
		if (context instanceof Response) return context;
		const body = await this.#typesBody(request);
		if (body instanceof Response) return body;
		const parsed = parseReferenceRequest(body, (text) => this.#symbolsResolve(context, text), true);
		if (!parsed.ok) return apiError(parsed.code, parsed.message, parsed.status);
		const from = serviceToGhidra(parsed.from, context.imageBase, context.map.base);
		const to = serviceToGhidra(parsed.to, context.imageBase, context.map.base);
		if (from === null || to === null) return apiError("invalid-address", "Invalid address: expected hex address or known symbol.", 400);
		const written = await this.#symbolsWrite(
			context,
			"symbols.refAdd",
			{ from, to, type: parsed.type, operandIndex: parsed.operandIndex },
			"reference",
			from,
			() => ({
				action: "reference-add",
				target: referenceTarget(parsed.from, parsed.to, parsed.operandIndex),
				label: referenceAddLabel(parsed.type ?? "data", parsed.from, parsed.to),
			}),
		);
		if (written instanceof Response) return written;
		const reference = this.#symbolsReference(context, written.result.reference);
		if (!reference) return apiError("invalid-response", "The symbols session returned an unreadable reference.", 502);
		return json({ reference, ...this.#ghidraState(context.id) }, 201);
	}

	/** `DELETE /api/uv/references?from=&to=&operandIndex=` — retire une référence manuelle. Session : `symbols.refDelete`. */
	async referencesDelete(params: URLSearchParams): Promise<Response> {
		const context = await this.#symbolsContext();
		if (context instanceof Response) return context;
		const parsed = parseReferenceRequest(
			{ from: params.get("from") ?? undefined, to: params.get("to") ?? undefined, operandIndex: params.get("operandIndex") ?? undefined },
			(text) => this.#symbolsResolve(context, text),
			false,
		);
		if (!parsed.ok) return apiError(parsed.code, parsed.message, parsed.status);
		const from = serviceToGhidra(parsed.from, context.imageBase, context.map.base);
		const to = serviceToGhidra(parsed.to, context.imageBase, context.map.base);
		if (from === null || to === null) return apiError("invalid-address", "Invalid address: expected hex address or known symbol.", 400);
		const written = await this.#symbolsWrite(
			context,
			"symbols.refDelete",
			{ from, to, operandIndex: parsed.operandIndex },
			"reference",
			from,
			(_outcome, result) => ({
				action: "reference-delete",
				target: referenceTarget(parsed.from, parsed.to, parsed.operandIndex),
				label: referenceDeleteLabel(readReference(result.reference)?.type ?? "data", parsed.from, parsed.to),
			}),
		);
		if (written instanceof Response) return written;
		const reference = this.#symbolsReference(context, written.result.reference);
		if (!reference) return apiError("invalid-response", "The symbols session returned an unreadable reference.", 502);
		return json({ reference, ...this.#ghidraState(context.id) });
	}

	/**
	 * Commentaires lus en direct pour des lignes d'ASM (`symbols.comments`, une requête par appel). Session indisponible,
	 * adresse hors modèle, réponse illisible : table vide, jamais d'erreur (les champs sont simplement absents).
	 */
	async #commentsOverlay(
		context: { id: string; path: string; model: GhidraModel; map: ReturnType<typeof buildAddressMap> },
		rawLines: Array<{ address: number; referenced: number[] }>,
	): Promise<Map<number, LineComments>> {
		let lines = rawLines;
		try {
			const imageBase = imageBaseOf(context.model);
			// Un littéral d'opérande (`0x1`) n'est une référence que s'il tombe dans un segment chargé.
			const mapped = context.map;
			lines = lines.map((line) => ({
				address: line.address,
				referenced: line.referenced.filter((address) => ghidraSectionAt(context.model, mapped, address) !== ""),
			}));
			const range = commentRange(lines);
			if (imageBase === null || range === null) return new Map();
			const from = serviceToGhidra(hexOf(range.from), imageBase, context.map.base);
			const to = serviceToGhidra(hexOf(range.to), imageBase, context.map.base);
			if (from === null || to === null) return new Map();
			const body = await this.#ghidraEngine().sessionOp(context.id, context.path, "symbols.comments", { from, to });
			const entries = readComments(body);
			if (entries === null) return new Map();
			return overlayComments(lines, commentsToService(entries, (address) => ghidraToService(address, imageBase, context.map.base)));
		} catch {
			return new Map();
		}
	}


	// ------------------------------------------------------------------ Contrôle de l'analyse (G11)
	// Contrat : `docs/CONTRACT-analysis.md` (G11). Logique pure et tâche longue : `engines/ghidra-analysis.ts`. Session : `analysis.*`,
	// `fid.*`, `debuginfo.*`. La garde « écriture pendant un run » est dans le moteur (`sessionOp` / `applyEdit`), pas ici.

	/** Un run par projet : le dernier état reste lisible jusqu'au run suivant. */
	#analysisTasks = new Map<string, AnalysisTask>();

	/** Projet ghidra actif prêt pour une route d'analyse, ou la réponse d'erreur (409 / 422 / 503). */
	async #analysisContext(action: string): Promise<TypesContext | Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (!supports(this.#engineOf(activeId), "analysis", action)) {
			return apiError("unsupported-for-engine", "Analysis control is only available for ghidra projects.", 422);
		}
		const context = await this.#ghidraContext();
		if (context instanceof Response) return context;
		const imageBase = imageBaseOf(context.model);
		if (imageBase === null) return apiError("invalid-model", "model.json has no imageBase", 500);
		return { ...context, imageBase };
	}

	/** Une opération `analysis.*` / `fid.*` / `debuginfo.*` ; le code de l'erreur de session est conservé (`ANALYSIS_ERROR_STATUS`). */
	async #analysisCall(
		context: { id: string; path: string },
		op: string,
		payload: Record<string, unknown>,
		timeoutMs?: number,
	): Promise<Record<string, unknown> | Response> {
		try {
			const body = await this.#ghidraEngine().sessionOp(context.id, context.path, op, payload, timeoutMs);
			return body ?? apiError("session-unavailable", "The ghidra session is not available.", 503);
		} catch (error) {
			if (!(error instanceof SessionError)) throw error;
			const { code, message, ...extra } = error.body as Record<string, unknown>;
			const name = String(code);
			return apiError(name, String(message), ANALYSIS_ERROR_STATUS[name] ?? SYMBOLS_ERROR_STATUS[name] ?? 500, extra);
		}
	}

	#events(projectId: string): EventsJournal {
		return new EventsJournal(`${this.#projectsDir}/${projectId}`);
	}

	/** Corps JSON d'une route d'analyse : absent = `{}` ; autre chose qu'un objet = `400 invalid-request`. */
	async #analysisBody(request: Request, required = false): Promise<unknown | Response> {
		const text = await request.text();
		if (text.trim().length === 0 && !required) return {};
		try {
			return JSON.parse(text) as unknown;
		} catch {
			return apiError("invalid-request", "The body must be a JSON object.", 400);
		}
	}

	/** Sauvegarde le programme, ré-exporte le modèle et fait avancer l'époque (fin d'un run, FID, debug-info). */
	async #analysisExport(context: { id: string; path: string }): Promise<void> {
		const engine = this.#ghidraEngine();
		try {
			await engine.sessionOp(context.id, context.path, "save", {}, undefined, true);
		} catch (error) {
			if (!(error instanceof SessionError)) throw error;
			// La session peut avoir disparu : le ré-export relit le `.gpr` tel qu'il est.
		}
		await engine.reexport(context.id, context.path);
		this.#bumpEpoch(context.id);
	}

	/** `GET /api/uv/analysis/options[?scope=catalog]` — analyseurs du programme ouvert, ou catalogue sans projet. Session : `analysis.options`. */
	async analysisOptions(params: URLSearchParams): Promise<Response> {
		const scope = params.get("scope");
		if (scope !== null && scope !== "" && scope !== "program" && scope !== "catalog") {
			return apiError("invalid-request", 'scope must be "program" or "catalog".', 400);
		}
		if (scope === "catalog") {
			const activeId = this.#activeProjectId;
			if (activeId && !supports(this.#engineOf(activeId), "analysis", "options")) {
				return apiError("unsupported-for-engine", "Analysis control is only available for ghidra projects.", 422);
			}
			const catalog = readCatalog();
			return catalog ? json(catalog) : apiError("catalog-unavailable", "The analyzer catalog is not available.", 500);
		}
		const context = await this.#analysisContext("options");
		if (context instanceof Response) return context;
		return this.#analyzerList(context);
	}

	async #analyzerList(context: TypesContext, raw?: unknown): Promise<Response> {
		let list = raw;
		if (list === undefined) {
			const result = await this.#analysisCall(context, "analysis.options", {});
			if (result instanceof Response) return result;
			list = result.analyzers;
		}
		const analyzers = readAnalyzers(list);
		if (!analyzers) return apiError("invalid-response", "The analysis session returned an unreadable analyzer list.", 502);
		return json({ engine: "ghidra", source: "program", analyzers });
	}

	/** `PUT /api/uv/analysis/options` — écrit les options du programme (sans relancer). Session : `analysis.setOptions`. */
	async analysisSetOptions(request: Request): Promise<Response> {
		const context = await this.#analysisContext("set-options");
		if (context instanceof Response) return context;
		const body = await this.#analysisBody(request, true);
		if (body instanceof Response) return apiError("invalid-options", "The body must be { analyzers: { \"<name>\": true | false } }.", 400);
		const parsed = parseOptionsBody(body);
		if (!parsed.ok) return apiError(parsed.code, parsed.message, parsed.status);
		const result = await this.#analysisCall(context, "analysis.setOptions", { analyzers: parsed.analyzers });
		if (result instanceof Response) return result;
		return this.#analyzerList(context, result.analyzers);
	}

	/** `POST /api/uv/analysis/run` — relance l'analyse (tâche longue, `202`). Session : `analysis.run`, puis `analysis.status`. */
	async analysisRun(request: Request): Promise<Response> {
		const context = await this.#analysisContext("run");
		if (context instanceof Response) return context;
		const body = await this.#analysisBody(request);
		if (body instanceof Response) return body;
		const parsed = parseRunBody(body);
		if (!parsed.ok) return apiError(parsed.code, parsed.message, parsed.status);
		if (this.#analysisTasks.get(context.id)?.active) return apiError("analysis-running", "An analysis is already running.", 409);
		const payload = runPayload(parsed.request, context.imageBase, context.map.base);
		if (!payload) return apiError("address-not-mapped", "range is outside the program memory.", 422);
		const started = await this.#analysisCall(context, "analysis.run", payload);
		if (started instanceof Response) return started;
		const engine = this.#ghidraEngine();
		const events = this.#events(context.id);
		const task = new AnalysisTask({
			call: (op, args) => engine.sessionOp(context.id, context.path, op, args),
			exportModel: () => this.#analysisExport(context),
			bump: () => undefined,
			lock: () => engine.lockWrites(context.id),
			unlock: () => engine.unlockWrites(context.id),
			collectLog: async () => {
				const log = await engine.sessionOp(context.id, context.path, "analysis.log", {});
				return sessionLogEntries(log?.entries, context.imageBase, context.map.base);
			},
			event: (entry) => events.append(entry),
		}, this.#analysisPollMs);
		this.#analysisTasks.set(context.id, task);
		const status = task.begin(context.model.functions.length);
		return json({ state: "running", startedAt: status.startedAt }, 202);
	}
	#analysisPollMs = Number(process.env.UV_ANALYSIS_POLL_MS ?? 1000);

	/** `POST /api/uv/analysis/cancel` — `{cancelled}` ; `false` s'il n'y a rien à annuler. Session : `analysis.cancel`. */
	async analysisCancel(): Promise<Response> {
		const context = await this.#analysisContext("cancel");
		if (context instanceof Response) return context;
		const task = this.#analysisTasks.get(context.id);
		if (!task?.active) return json({ cancelled: false });
		try {
			return json({ cancelled: await task.cancel() });
		} catch (error) {
			if (!(error instanceof SessionError)) throw error;
			return json({ cancelled: false });
		}
	}

	// ---------------------------------------------------------------- scripts Ghidra (G12, `docs/CONTRACT-scripts.md`)

	/** Les runs de scripts (10 derniers, en mémoire). La garde d'écriture est dans le moteur (`script-running`). */
	#scriptRuns = new ScriptRuns();
	#scriptPollMs = Number(process.env.UV_SCRIPT_POLL_MS ?? process.env.UV_ANALYSIS_POLL_MS ?? 1000);

	#scriptRoots(): ScriptRoots {
		return { userDir: scriptsDirFromEnv(), ghidraHome: ghidraHomeFromEnv() };
	}

	/** Un projet Rizin ouvert : `422 unsupported-for-engine`. Sans projet (ou Ghidra) : la route est servie. */
	#scriptsEngineGuard(action: string): Response | null {
		const activeId = this.#activeProjectId;
		if (activeId && !supports(this.#engineOf(activeId), "scripts", action)) {
			return apiError("unsupported-for-engine", "Scripts are only available for ghidra projects.", 422);
		}
		return null;
	}

	/** Erreur de session `scripts.*` → réponse (code conservé). */
	#scriptsError(error: SessionError): Response {
		const { code, message, ...extra } = error.body as Record<string, unknown>;
		const name = String(code);
		return apiError(name, String(message), SCRIPT_ERROR_STATUS[name] ?? ANALYSIS_ERROR_STATUS[name] ?? SYMBOLS_ERROR_STATUS[name] ?? 500, extra);
	}

	/** `GET /api/uv/scripts` — bibliothèque (utilisateur + intégrés), triée. */
	async scriptsList(): Promise<Response> {
		const refused = this.#scriptsEngineGuard("list");
		if (refused) return refused;
		return json({ scripts: scanLibrary(this.#scriptRoots()) });
	}

	/** `GET /api/uv/scripts/source?path=` — source d'un script (≤ 512 Ko). */
	async scriptsSource(path: string | null): Promise<Response> {
		const refused = this.#scriptsEngineGuard("read");
		if (refused) return refused;
		const script = resolveScript(path, this.#scriptRoots());
		if (!script.ok) return apiError(script.code, script.message, script.status);
		const read = readScriptSource(script);
		if (!read.ok) return apiError(read.code, read.message, read.status);
		return json({ path: script.path, source: read.source, readOnly: script.origin === "builtin" });
	}

	/** `PUT /api/uv/scripts` — écrit (crée ou remplace) un script utilisateur. */
	async scriptsWrite(request: Request): Promise<Response> {
		const refused = this.#scriptsEngineGuard("write");
		if (refused) return refused;
		const raw = await this.#analysisBody(request, true);
		if (raw instanceof Response) return raw;
		const body = parseScriptWriteBody(raw);
		if (!body.ok) return apiError(body.code, body.message, body.status);
		const script = resolveScript(body.path, this.#scriptRoots());
		if (!script.ok) return apiError(script.code, script.message, script.status);
		if (script.origin === "builtin") return apiError("read-only-script", "A built-in script cannot be changed. Duplicate it first.", 403);
		for (const run of this.#scriptRuns.running()) {
			if (run.info.path === script.path) return apiError("script-running", "This script is running; try again when it has finished.", 409);
		}
		try {
			writeUserScript(script, body.source);
		} catch (error) {
			return apiError("write-failed", `The script could not be written: ${(error as Error).message}`, 500);
		}
		const written = resolveScript(body.path, this.#scriptRoots());
		const info = written.ok ? scriptInfo(written) : null;
		if (!info) return apiError("write-failed", "The script could not be read back.", 500);
		return json(info);
	}

	/** `POST /api/uv/scripts/run` — lance un script dans la session ; `202 {runId, startedAt}`. */
	async scriptsRun(request: Request): Promise<Response> {
		const context = await this.#scriptsContext("run");
		if (context instanceof Response) return context;
		const raw = await this.#analysisBody(request, true);
		if (raw instanceof Response) return raw;
		const body = parseScriptRunBody(raw);
		if (!body.ok) return apiError(body.code, body.message, body.status);
		const script = resolveScript(body.path, this.#scriptRoots());
		if (!script.ok) return apiError(script.code, script.message, script.status);
		if (!script.exists) return apiError("script-not-found", "The script was not found.", 404);
		const started = await this.#scriptsStart(context, script, body.args);
		if (started instanceof Response) return started;
		return json(started, 202);
	}

	/** Projet ghidra actif pour une route de scripts qui touche la session : 409 / 422 / 503. */
	async #scriptsContext(action: string): Promise<{ id: string; path: string } | Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (!supports(this.#engineOf(activeId), "scripts", action)) {
			return apiError("unsupported-for-engine", "Scripts are only available for ghidra projects.", 422);
		}
		const project = this.#store.get(activeId);
		if (!project) return apiError("project-not-found", "Project not found", 404);
		return { id: activeId, path: `${this.#projectsDir}/${activeId}/${project.name}` };
	}

	/** Verrou, `scripts.run`, tâche de suivi. Un seul run (script ou analyse) à la fois par projet. */
	async #scriptsStart(
		context: { id: string; path: string },
		script: ResolvedScript,
		args: string[],
	): Promise<{ runId: string; startedAt: string } | Response> {
		if (this.#scriptRuns.activeFor(context.id)) return apiError("script-running", "A script is running; try again when it has finished.", 409);
		if (this.#analysisTasks.get(context.id)?.active) return apiError("analysis-running", "An analysis is running; try again when it has finished.", 409);
		const engine = this.#ghidraEngine();
		const runId = newRunId();
		try {
			await engine.snapshotScriptState(context.id, context.path, runId);
		} catch (error) {
			return apiError("snapshot-failed", `The project could not be prepared for undo: ${(error as Error).message}`, 500);
		}
		engine.lockWrites(context.id, "script-running");
		try {
			const accepted = await engine.sessionOp(context.id, context.path, "scripts.run", { runId, file: script.file, args }, undefined, true);
			if (!accepted) {
				engine.unlockWrites(context.id, "script-running");
				engine.discardScriptSnapshot(context.id, context.path, runId);
				return apiError("session-unavailable", "The ghidra session is not available.", 503);
			}
		} catch (error) {
			engine.unlockWrites(context.id, "script-running");
			engine.discardScriptSnapshot(context.id, context.path, runId);
			if (!(error instanceof SessionError)) throw error;
			return this.#scriptsError(error);
		}
		const task = new ScriptTask(
			{
				call: (op, payload) => engine.sessionOp(context.id, context.path, op, payload),
				exportModel: async () => {
					try {
						await engine.sessionOp(context.id, context.path, "save", {}, undefined, true);
					} catch (error) {
						if (!(error instanceof SessionError)) throw error;
						// La session peut avoir disparu : le ré-export relit le `.gpr` tel qu'il est.
					}
					await engine.reexport(context.id, context.path);
				},
				journal: (entry) => {
					const label = `Ran ${entry.name}`;
					this.#history.save(
						context.id,
						pushEdit(
							this.#history.load(context.id),
							journalEntry({
								action: "script-run",
								target: `/script/${entry.runId}`,
								label,
								before: `script:${entry.runId}`,
								after: `script:${entry.runId}`,
								at: entry.at,
							}),
						),
					);
				},
				bump: () => this.#bumpEpoch(context.id),
				epoch: () => this.#ghidraEpochs.get(context.id) ?? 0,
				discard: () => engine.discardScriptSnapshot(context.id, context.path, runId),
				unlock: () => engine.unlockWrites(context.id, "script-running"),
			},
			{ runId, name: script.name, path: script.path, projectId: context.id },
			this.#scriptPollMs,
		);
		this.#scriptRuns.add(task);
		const { startedAt } = task.begin();
		return { runId, startedAt };
	}

	// ---------------------------------------------------------------- diff de versions (G14, `docs/CONTRACT-diff.md`)

	/** Les 10 dernières comparaisons (en mémoire) ; une seule tourne à la fois. */
	#diffRuns = new DiffRuns();

	/** Le projet existe, est ghidra et prêt ; sinon 404 / 422 / 409. */
	#diffProject(id: string, action: "compare" | "apply"): { id: string; project: Project; path: string } | Response {
		const project = this.#store.get(id);
		if (!project) return apiError("project-not-found", "Project not found", 404);
		if (!supports(this.#engineOf(id), "diff", action)) return apiError("unsupported-for-engine", DIFF_NEEDS_GHIDRA_MESSAGE, 422);
		return { id, project, path: `${this.#projectsDir}/${id}/${project.name}` };
	}

	/** Les deux projets d'une route de diff : tous les 404 puis tous les 422, puis le statut. */
	#diffPair(source: string, destination: string, action: "compare" | "apply") {
		for (const id of [source, destination]) if (!this.#store.get(id)) return apiError("project-not-found", "Project not found", 404);
		const first = this.#diffProject(source, action);
		if (first instanceof Response) return first;
		const second = this.#diffProject(destination, action);
		if (second instanceof Response) return second;
		for (const found of [first, second]) {
			if (found.project.status !== "ready") return apiError("project-not-ready", "Both projects must be ready before they can be compared.", 409);
		}
		return { source: first, destination: second };
	}

	/** Conversions d'adresses d'**un** projet : son `imageBase` et sa carte. `null` : modèle indisponible. */
	async #diffAddresses(found: { id: string; path: string }): Promise<{ toService: (a: string) => string; toGhidra: (a: string) => string | null } | null> {
		const model = await this.#ghidraEngine().model(found.id, found.path);
		const imageBase = model ? imageBaseOf(model) : null;
		if (!model || imageBase === null) return null;
		const map = buildGhidraAddressMap(readWholeFile(found.path), model);
		return {
			toService: (address) => ghidraToService(address, imageBase, map.base),
			toGhidra: (address) => serviceToGhidra(address, imageBase, map.base),
		};
	}

	/** Un projet qui analyse ou exécute un script : `409` du code du verrou. */
	#diffBusy(...ids: string[]): Response | null {
		for (const id of ids) {
			const busy = this.#interopBusy(id);
			if (busy) return busy;
		}
		return null;
	}

	/** `POST /api/uv/diff` — lance une comparaison ; `202 {diffId, status, startedAt}`. */
	async diffStart(request: Request): Promise<Response> {
		const raw = await this.#analysisBody(request, true);
		if (raw instanceof Response) return raw;
		const body = parseDiffBody(raw);
		if (!body.ok) return apiError(body.code, body.message, body.status);
		const pair = this.#diffPair(body.source, body.destination, "compare");
		if (pair instanceof Response) return pair;
		if (this.#diffRuns.running()) return apiError("diff-running", DIFF_RUNNING_MESSAGE, 409);
		const busy = this.#diffBusy(body.source, body.destination);
		if (busy) return busy;
		const engine = this.#ghidraEngine();
		// Les sessions doivent répondre avant d'accepter : les exports, eux, se font pendant le run.
		for (const found of [pair.source, pair.destination]) {
			try {
				if (!(await engine.sessionOp(found.id, found.path, "ping", {}))) {
					return apiError("session-unavailable", "The ghidra session is not available.", 503);
				}
			} catch (error) {
				if (!(error instanceof SessionError)) throw error;
				return apiError("session-unavailable", "The ghidra session is not available.", 503);
			}
		}
		if (this.#diffRuns.running()) return apiError("diff-running", DIFF_RUNNING_MESSAGE, 409);
		const diffId = newRunId();
		const task = new DiffTask({
			diffId,
			source: { id: pair.source.id, name: pair.source.project.name },
			destination: { id: pair.destination.id, name: pair.destination.project.name },
		});
		this.#diffRuns.add(task);
		const sides = { source: pair.source, destination: pair.destination };
		void task.run({
			dir: join(this.#diffDir, diffId),
			analyze: engine.analyzePath,
			scripts: engine.scriptsPath,
			exportProject: async (side, file) => {
				const found = sides[side];
				try {
					try {
						await engine.sessionOp(found.id, found.path, "save", {}, undefined, true);
					} catch (error) {
						if (!(error instanceof SessionError)) throw error;
					}
					const result = await engine.sessionOp(found.id, found.path, "interop.exportGzf", { path: file }, DIFF_EXPORT_TIMEOUT_MS);
					if (!result || !existsSync(file)) throw new DiffRunError("export-failed", `Comparison failed: the ${side} project could not be exported.`);
				} catch (error) {
					if (error instanceof DiffRunError) throw error;
					throw new DiffRunError("export-failed", `Comparison failed: the ${side} project could not be exported.`);
				}
			},
			converters: async (): Promise<AddressConverters | null> => {
				const [source, destination] = await Promise.all([this.#diffAddresses(pair.source), this.#diffAddresses(pair.destination)]);
				return source && destination ? { source: source.toService, destination: destination.toService } : null;
			},
		});
		return json({ diffId, status: "running", startedAt: task.startedAt }, 202);
	}

	/** `GET /api/uv/diff/<diffId>` — suivi et résultat. */
	diffGet(diffId: string): Response {
		const task = this.#diffRuns.get(diffId);
		if (!task) return apiError("diff-not-found", "This comparison is not known.", 404);
		return json(task.body());
	}

	/** `POST /api/uv/diff/<diffId>/cancel` — `{cancelled}` ; `false` si la comparaison est déjà finie. */
	async diffCancel(diffId: string): Promise<Response> {
		const task = this.#diffRuns.get(diffId);
		if (!task) return apiError("diff-not-found", "This comparison is not known.", 404);
		const cancelled = task.cancel();
		// Le processus est tué : on laisse le dossier partir avant de répondre (borné, un export de session ne s'interrompt pas).
		if (cancelled) await Promise.race([task.settled, new Promise((resolve) => setTimeout(resolve, 3000))]);
		return json({ cancelled });
	}

	/** `GET /api/uv/diff/function?project=<id>&address=<0x…>` — le C décompilé d'une fonction, en texte brut. */
	async diffFunction(params: URLSearchParams): Promise<Response> {
		const id = params.get("project");
		const address = params.get("address");
		if (!id) return apiError("invalid-request", "project is required.", 400);
		const found = this.#diffProject(id, "compare");
		if (found instanceof Response) return found;
		if (!address || parseAddress(address) === null) return apiError("invalid-request", "address must be an address such as 0x401136.", 400);
		if (found.project.status !== "ready") return apiError("project-not-ready", "The project must be ready before a function can be read.", 409);
		const engine = this.#ghidraEngine();
		const addresses = await this.#diffAddresses(found);
		if (!addresses) return apiError("session-unavailable", "The ghidra model is not available for this project.", 503);
		const ghidra = addresses.toGhidra(address);
		const entry = ghidra === null ? null : GhidraEngine.normalizeEntry(ghidra);
		const lookup = async () => (await engine.model(found.id, found.path))?.functions.find((fn) => GhidraEngine.normalizeEntry(fn.entry) === entry);
		if (!entry || !(await lookup())) return apiError("function-not-found", "No function at this address.", 404);
		try {
			if (!(await engine.ensureDecompiled(found.id, found.path, entry))) {
				return apiError("session-unavailable", "The ghidra session is not available.", 503);
			}
		} catch (error) {
			if (!(error instanceof SessionError)) throw error;
			return apiError("session-unavailable", "The ghidra session is not available.", 503);
		}
		const fn = await lookup();
		if (!fn) return apiError("function-not-found", "No function at this address.", 404);
		return json({ project: found.id, name: fn.name, address: addresses.toService(entry), c: fn.c });
	}

	/** `POST /api/uv/diff/apply` — transfère noms, signatures, commentaires, types de la source vers la destination. */
	async diffApply(request: Request): Promise<Response> {
		const raw = await this.#analysisBody(request, true);
		if (raw instanceof Response) return raw;
		const body = parseApplyBody(raw);
		if (!body.ok) return apiError(body.code, body.message, body.status);
		const pair = this.#diffPair(body.source, body.destination, "apply");
		if (pair instanceof Response) return pair;
		if (this.#diffRuns.running()) return apiError("diff-running", DIFF_RUNNING_MESSAGE, 409);
		const busy = this.#diffBusy(body.destination);
		if (busy) return busy;
		const [source, destination] = await Promise.all([this.#diffAddresses(pair.source), this.#diffAddresses(pair.destination)]);
		if (!source || !destination) return apiError("session-unavailable", "The ghidra model is not available for this project.", 503);
		const engine = this.#ghidraEngine();
		const id = pair.destination.id;
		const path = pair.destination.path;
		let outcome;
		try {
			outcome = await runApply(
				{
					sourceName: pair.source.project.name,
					sourceToGhidra: source.toGhidra,
					destinationToGhidra: destination.toGhidra,
					destinationToService: destination.toService,
					newRunId,
					read: (payload) => engine.sessionOp(pair.source.id, pair.source.path, "diff.read", payload),
					snapshot: (runId) => engine.snapshotScriptState(id, path, runId),
					lock: () => engine.lockWrites(id, "script-running"),
					unlock: () => engine.unlockWrites(id, "script-running"),
					apply: (payload) => engine.sessionOp(id, path, "diff.apply", payload, undefined, true),
					exportModel: async () => {
						try {
							await engine.sessionOp(id, path, "save", {}, undefined, true);
						} catch (error) {
							if (!(error instanceof SessionError)) throw error;
						}
						await engine.reexport(id, path);
					},
					journal: (entry) =>
						this.#history.save(
							id,
							pushEdit(
								this.#history.load(id),
								journalEntry({
									action: "script-run",
									target: `/script/${entry.runId}`,
									label: entry.label,
									before: `script:${entry.runId}`,
									after: `script:${entry.runId}`,
									at: entry.at,
								}),
							),
						),
					bump: () => this.#bumpEpoch(id),
					discard: (runId) => engine.discardScriptSnapshot(id, path, runId),
				},
				body,
			);
		} catch (error) {
			if (!(error instanceof SessionError)) throw error;
			outcome = diffSessionFailure(error);
		}
		if (!outcome.ok) return apiError(outcome.code, outcome.message, outcome.status, outcome.extra);
		return json(outcome.body);
	}

	/** `GET /api/uv/scripts/run/<runId>/output?after=<seq>` — suite de la sortie et état. */
	async scriptsOutput(runId: string, after: string | null): Promise<Response> {
		const refused = this.#scriptsEngineGuard("run");
		if (refused) return refused;
		let cursor: number | null = null;
		if (after !== null && after !== "") {
			cursor = Number(after);
			if (!Number.isInteger(cursor) || cursor < -1) return apiError("invalid-request", "after must be a whole number of 0 or more.", 400);
		}
		const task = this.#scriptRuns.get(runId);
		if (!task) return apiError("run-not-found", "This script run is not known.", 404);
		return json(task.output(cursor));
	}

	/** `POST /api/uv/scripts/run/<runId>/stop` — `{stopped}` ; `false` si le run est déjà fini. */
	async scriptsStop(runId: string): Promise<Response> {
		const refused = this.#scriptsEngineGuard("stop");
		if (refused) return refused;
		const task = this.#scriptRuns.get(runId);
		if (!task) return apiError("run-not-found", "This script run is not known.", 404);
		try {
			return json({ stopped: await task.requestStop() });
		} catch (error) {
			if (!(error instanceof SessionError)) throw error;
			return json({ stopped: false });
		}
	}

	/** Annule / rétablit un run de script : la session rejoue l'étape d'annulation `uv-script:<runId>`. */
	async #scriptStep(activeId: string, direction: "undo" | "redo", history: { undo: Edit[]; redo: Edit[] }, entry: Edit): Promise<Response> {
		const match = /^script:([A-Za-z0-9_-]{1,64})$/.exec(entry.after ?? "");
		if (!match) return apiError("history-conflict", "This entry cannot be replayed.", 409);
		const context = await this.#ghidraContext();
		if (context instanceof Response) return context;
		const engine = this.#ghidraEngine();
		if (this.#scriptRuns.activeFor(activeId)) return apiError("script-running", "A script is running; try again when it has finished.", 409);
		try {
			if (!(await engine.swapScriptSnapshot(activeId, context.path, match[1]!))) {
				return apiError("history-conflict", HISTORY_CONFLICT_MESSAGE, 409);
			}
		} catch (error) {
			return apiError("snapshot-failed", `The script could not be ${direction === "undo" ? "undone" : "redone"}: ${(error as Error).message}`, 500);
		}
		await engine.reexport(activeId, context.path);
		const next =
			direction === "undo"
				? { undo: history.undo.slice(0, -1), redo: [...history.redo, entry] }
				: { undo: [...history.undo, entry], redo: history.redo.slice(0, -1) };
		this.#history.save(activeId, next);
		this.#bumpEpoch(activeId);
		return json({ action: entry.action, target: entry.target, before: entry.before, after: entry.after, engine: "ghidra", code: null, ...this.#ghidraState(activeId) });
	}

	/** `script <nom> [args]` (barre de commandes) : même tâche que `POST /scripts/run`. */
	async #scriptCommand(activeId: string, command: { name: string; args: string }): Promise<Response> {
		const context = await this.#scriptsContext("run");
		if (context instanceof Response) return context;
		const file = command.name.endsWith(".java") ? command.name : `${command.name}.java`;
		const library = scanLibrary(this.#scriptRoots());
		const user = library.filter((entry) => entry.origin === "user" && entry.name === file);
		const matches = user.length > 0 ? user : library.filter((entry) => entry.origin === "builtin" && entry.name === file);
		if (matches.length === 0) return apiError("script-not-found", `No script is named ${file}.`, 404);
		if (matches.length > 1) {
			return apiError("invalid-command", `${file} is ambiguous: ${matches.map((entry) => entry.path).join(", ")}.`, 400);
		}
		const args = parseArgs(command.args);
		if (!args.ok) return apiError(args.code, args.message, args.status);
		const script = resolveScript(matches[0]!.path, this.#scriptRoots());
		if (!script.ok) return apiError(script.code, script.message, script.status);
		const started = await this.#scriptsStart(context, script, args.args);
		if (started instanceof Response) return started;
		void activeId;
		return json({
			ok: true,
			command: "script",
			output: `Started ${script.name}`,
			runId: started.runId,
			effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null },
		});
	}

	/** Noms de scripts pour la complétion de `script <nom>`. */
	scriptNames(): Array<{ name: string; description: string; category: string }> {
		return scanLibrary(this.#scriptRoots()).map((entry) => ({ name: entry.name, description: entry.description, category: entry.category }));
	}

	/** `POST /api/uv/analysis/fid` — applique les bases Function ID. Session : `fid.apply` (10 min). */
	async analysisFid(request: Request): Promise<Response> {
		const context = await this.#analysisContext("fid");
		if (context instanceof Response) return context;
		const body = await this.#analysisBody(request);
		if (body instanceof Response) return body;
		const parsed = parseFidBody(body);
		if (!parsed.ok) return apiError(parsed.code, parsed.message, parsed.status);
		const result = await this.#analysisCall(context, "fid.apply", parsed.databases ? { databases: parsed.databases } : {}, LONG_SESSION_TIMEOUT_MS);
		if (result instanceof Response) return result;
		const fid = convertFidResult(result, (address) => ghidraToService(address, context.imageBase, context.map.base));
		if (!fid) return apiError("invalid-response", "The analysis session returned an unreadable Function ID result.", 502);
		if (fid.renamed > 0) await this.#analysisExport(context);
		this.#events(context.id).append({
			source: "fid",
			level: "info",
			message: fid.renamed > 0 ? `Function ID: ${fid.renamed} of ${fid.scanned} functions renamed` : (fid.message ?? "Function ID: no function renamed"),
		});
		return json(fid);
	}

	/** `POST /api/uv/analysis/fid/populate` — construit `<volume>/fid/<name>.fidb`. Session : `fid.populate` (10 min). */
	async analysisFidPopulate(request: Request): Promise<Response> {
		const context = await this.#analysisContext("fid-populate");
		if (context instanceof Response) return context;
		const body = await this.#analysisBody(request, true);
		if (body instanceof Response) return body;
		const parsed = parsePopulateBody(body);
		if (!parsed.ok) return apiError(parsed.code, parsed.message, parsed.status);
		const result = await this.#analysisCall(context, "fid.populate", parsed.payload, LONG_SESSION_TIMEOUT_MS);
		if (result instanceof Response) return result;
		if (typeof result.name !== "string" || typeof result.path !== "string" || typeof result.functions !== "number") {
			return apiError("invalid-response", "The analysis session returned an unreadable Function ID database.", 502);
		}
		this.#events(context.id).append({ source: "fid", level: "info", message: `Function ID database "${result.name}" built from ${result.functions} functions` });
		return json({ name: result.name, path: result.path, functions: result.functions });
	}

	/** `POST /api/uv/projects/:id/debug-info` (multipart `file`, `kind?`) — DWARF séparé ; PDB prévu. Session : `debuginfo.dwarf` (10 min). */
	async debugInfo(id: string, request: Request): Promise<Response> {
		const project = this.#store.get(id);
		if (!project) return apiError("project-not-found", "Project not found", 404);
		if (!supports(this.#engineOf(id), "analysis", "debug-info")) {
			return apiError("unsupported-for-engine", "Debug information is only available for ghidra projects.", 422);
		}
		if (project.status !== "ready" || this.#activeProjectId !== id) {
			return apiError("project-not-ready", "The project must be ready and open to load debug information.", 409);
		}
		if (this.#analysisTasks.get(id)?.active) return apiError("analysis-running", "An analysis is running; try again when it has finished.", 409);
		let form: { get(name: string): unknown };
		try {
			form = (await request.formData()) as unknown as { get(name: string): unknown };
		} catch {
			return apiError("missing-file", "Expected a multipart/form-data body with a `file` field", 400);
		}
		const uploaded = form.get("file") as { size: number; name?: string; arrayBuffer(): Promise<ArrayBuffer> } | null | undefined;
		if (!uploaded || typeof uploaded.arrayBuffer !== "function") return apiError("missing-file", "Missing `file` field", 400);
		if (uploaded.size === 0) return apiError("empty-file", "Uploaded file is empty", 400);
		if (uploaded.size > MAX_DEBUG_INFO_BYTES) return apiError("file-too-large", "File exceeds the 256 MB limit", 413);
		const requested = form.get("kind");
		const kind = typeof requested === "string" && requested.length > 0 ? requested : "auto";
		if (kind !== "auto" && kind !== "dwarf" && kind !== "pdb") return apiError("invalid-request", 'kind must be "auto", "dwarf" or "pdb".', 400);

		const dir = `${this.#projectsDir}/${id}/debug`;
		mkdirSync(dir, { recursive: true });
		const file = `${dir}/${safeDebugName(uploaded.name ?? "debug.bin")}`;
		writeFileSync(file, new Uint8Array(await uploaded.arrayBuffer()));
		const detected = detectDebugKind(file);
		const events = this.#events(id);
		if (detected === null || (kind !== "auto" && kind !== detected)) {
			rmSync(file, { force: true });
			return apiError("unsupported-debug-format", "The file is not a supported debug information file (expected DWARF in an ELF file).", 415);
		}
		if (detected === "pdb") {
			rmSync(file, { force: true });
			events.append({ source: "debug-info", level: "warning", message: "PDB debug information is not supported yet" });
			return apiError("debug-format-not-implemented", "PDB debug information is not supported yet", 422);
		}
		const context = await this.#analysisContext("debug-info");
		if (context instanceof Response) return context;
		const result = await this.#analysisCall(context, "debuginfo.dwarf", { path: file }, LONG_SESSION_TIMEOUT_MS);
		if (result instanceof Response) {
			rmSync(file, { force: true });
			return result;
		}
		const applied = readDwarfResult(result);
		if (!applied) return apiError("invalid-response", "The analysis session returned an unreadable debug information result.", 502);
		await this.#analysisExport(context);
		events.append({ source: "debug-info", level: "info", message: `DWARF applied: ${applied.functions} functions, ${applied.types} types` });
		return json({ kind: "dwarf", applied });
	}

	// ---------------------------------------------------------------- interop Ghidra (G13, `docs/CONTRACT-interop.md`)
	// Session : `interop.exportGzf` / `exportSarif` / `exportC` / `importSarif`. Fichiers : `<projet>/ghidra/interop/<run>/`.

	/** Le projet existe, est ghidra et prêt ; sinon 404 / 422 / 409. */
	#interopProject(id: string, action: string): { project: Project; path: string } | Response {
		const project = this.#store.get(id);
		if (!project) return apiError("project-not-found", "Project not found", 404);
		if (!supports(this.#engineOf(id), "interop", action)) {
			return apiError("unsupported-for-engine", INTEROP_NEEDS_GHIDRA_MESSAGE, 422);
		}
		return { project, path: `${this.#projectsDir}/${id}/${project.name}` };
	}

	/** Une analyse ou un script en cours : l'état est incohérent, `409` du code du verrou. */
	#interopBusy(id: string): Response | null {
		if (this.#scriptRuns.activeFor(id) || this.#ghidraEngine().writeLock(id) === "script-running") {
			return apiError("script-running", "A script is running; try again when it has finished.", 409);
		}
		if (this.#analysisTasks.get(id)?.active || this.#ghidraEngine().writeLock(id) === "analysis-running") {
			return apiError("analysis-running", "An analysis is running; try again when it has finished.", 409);
		}
		return null;
	}

	/** Dossier de travail d'une opération (supprimé ensuite par l'appelant). */
	#interopWorkDir(id: string): string {
		const dir = `${this.#projectsDir}/${id}/ghidra/${INTEROP_DIR}/${randomUUID().slice(0, 8)}`;
		mkdirSync(dir, { recursive: true });
		return dir;
	}

	/** `GET /api/uv/projects/:id/export?format=gzf|sarif|c` — télécharge l'état courant du programme. */
	async exportProject(id: string, params: URLSearchParams): Promise<Response> {
		const spec = parseExportFormat(params.get("format"));
		const found = this.#interopProject(id, spec?.action ?? "export-gzf");
		if (found instanceof Response) return found;
		if (!spec) return apiError("invalid-format", "format must be gzf, sarif or c.", 400);
		if (found.project.status !== "ready") return apiError("project-not-ready", "The project must be ready before it can be exported.", 409);
		const busy = this.#interopBusy(id);
		if (busy) return busy;

		const engine = this.#ghidraEngine();
		const dir = this.#interopWorkDir(id);
		const fileName = exportFileName(found.project.name, spec);
		const file = `${dir}/${fileName}`;
		try {
			// État courant : la session sauvegarde d'abord (ou s'ouvre pour la requête).
			try {
				await engine.sessionOp(id, found.path, "save", {}, undefined, true);
			} catch (error) {
				if (!(error instanceof SessionError)) throw error;
			}
			const result = await engine.sessionOp(id, found.path, spec.op, { path: file }, spec.timeoutMs);
			if (!result || !existsSync(file)) return apiError("export-failed", "The export could not be completed. Try again.", 500);
			const bytes = readFileSync(file);
			return new Response(bytes, {
				status: 200,
				headers: {
					"content-type": spec.contentType,
					"content-disposition": contentDisposition(fileName),
					"content-length": String(bytes.byteLength),
				},
			});
		} catch (error) {
			if (!(error instanceof SessionError)) throw error;
			const { code, message } = error.body as Record<string, unknown>;
			if (code === "analysis-running" || code === "script-running") return apiError(String(code), String(message), 409);
			return apiError("export-failed", String(message || "The export could not be completed."), 500);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	}

	/** `POST /api/uv/projects/:id/import-sarif` (multipart `file`) — applique des annotations au projet ouvert ; sans annulation possible. */
	async importSarif(id: string, request: Request): Promise<Response> {
		const found = this.#interopProject(id, "import-sarif");
		if (found instanceof Response) return found;
		if (found.project.status !== "ready" || this.#activeProjectId !== id) {
			return apiError("project-not-ready", "The project must be ready and open to import annotations.", 409);
		}
		const busy = this.#interopBusy(id);
		if (busy) return busy;
		let form: { get(name: string): unknown };
		try {
			form = (await request.formData()) as unknown as { get(name: string): unknown };
		} catch {
			return apiError("missing-file", "Expected a multipart/form-data body with a `file` field", 400);
		}
		const uploaded = form.get("file") as { size: number; arrayBuffer(): Promise<ArrayBuffer> } | null | undefined;
		if (!uploaded || typeof uploaded.arrayBuffer !== "function") return apiError("missing-file", "Missing `file` field", 400);
		if (uploaded.size === 0) return apiError("empty-file", "Uploaded file is empty", 400);
		if (uploaded.size > MAX_SARIF_BYTES) return apiError("file-too-large", "File exceeds the 256 MB limit", 413);

		const context = { id, path: found.path };
		const dir = this.#interopWorkDir(id);
		const file = `${dir}/annotations.sarif`;
		try {
			writeFileSync(file, new Uint8Array(await uploaded.arrayBuffer()));
			const result = await this.#ghidraEngine().sessionOp(id, found.path, "interop.importSarif", { path: file }, IMPORT_SARIF_TIMEOUT_MS);
			if (!result) return apiError("import-failed", "The annotations could not be imported. Try again.", 500);
			const imported = readImportResult(result);
			if (!imported) return apiError("invalid-response", "The import returned an unreadable result.", 502);
			// Le programme est déjà sauvegardé par la session : on refait le modèle et on fait avancer l'époque.
			await this.#analysisExport(context);
			return json({ imported: true, epoch: this.#ghidraEpochs.get(id) ?? 0, functions: imported.functions });
		} catch (error) {
			if (!(error instanceof SessionError)) throw error;
			const { code, message } = error.body as Record<string, unknown>;
			if (code === "analysis-running" || code === "script-running") return apiError(String(code), String(message), 409);
			if (code === "invalid-sarif") return apiError("invalid-sarif", INVALID_SARIF_MESSAGE, 422);
			return apiError("import-failed", String(message || "The annotations could not be imported."), 500);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	}

	/** `GET /api/uv/analysis/log?source=&level=&limit=` — journal fusionné (import, session, événements, signets). */
	async analysisLog(params: URLSearchParams): Promise<Response> {
		const context = await this.#analysisContext("log");
		if (context instanceof Response) return context;
		const query = parseLogQuery(params);
		if (!query.ok) return apiError(query.code, query.message, query.status);
		const convert = (address: string) => ghidraToService(address, context.imageBase, context.map.base);
		const engine = this.#ghidraEngine();
		let imported: AnalysisLogEntry[] = parseAnalyzeLog(engine.importLog(context.id, context.path), convert);
		if (imported.length === 0) {
			imported = [{ source: "analysis", level: "info", message: `Analysis complete: ${context.model.functions.length} functions` }];
		}
		const events: AnalysisLogEntry[] = this.#events(context.id).read();
		if (this.#analysisTasks.get(context.id)?.active) {
			// Run en cours : les messages de la session ne sont dans le journal qu'à la fin.
			try {
				const live = await engine.sessionOp(context.id, context.path, "analysis.log", {});
				events.push(...sessionLogEntries(live?.entries, context.imageBase, context.map.base));
			} catch {
				// le journal reste lisible sans les messages en direct
			}
		}
		const marks = await this.#analysisCall(context, "symbols.bookmarks", {});
		const bookmarks: AnalysisLogEntry[] = [];
		if (!(marks instanceof Response)) {
			for (const value of Array.isArray(marks.bookmarks) ? marks.bookmarks : []) {
				const bookmark = this.#symbolsBookmark(context, value);
				if (!bookmark || (bookmark.type !== "Error" && bookmark.type !== "Warning")) continue;
				bookmarks.push({
					source: "bookmark",
					level: bookmark.type === "Error" ? "error" : "warning",
					message: bookmark.comment || bookmark.category || bookmark.type,
					address: bookmark.address,
				});
			}
		}
		const { source, level, limit } = query;
		return json(mergeLog({ imported, events, bookmarks }, { ...(source ? { source } : {}), ...(level ? { level } : {}), limit }));
	}

	// ------------------------------------------------------------------ Data Type Manager (G6)
	// Contrat : `docs/CONTRACT-types.md`, section ghidra. Logique pure : `engines/ghidra-types.ts`.

	/** Époque du journal ghidra, par projet : augmente à chaque écriture (édition, type, annulation). */
	#ghidraEpochs = new Map<string, number>();

	#bumpEpoch(projectId: string): void {
		this.#ghidraEpochs.set(projectId, (this.#ghidraEpochs.get(projectId) ?? 0) + 1);
	}

	/** `EditState` du projet ghidra : le journal sur disque et l'époque. */
	#ghidraState(projectId: string): Record<string, unknown> {
		return { ...ghidraEditState(this.#history.load(projectId)), epoch: this.#ghidraEpochs.get(projectId) ?? 0 };
	}

	/** Projet ghidra actif prêt pour une route de types, ou la réponse d'erreur (409 / 422 / 503). */
	async #typesContext(
		action: string,
		family: "type" | "function" | "address" | "local-variable" | "decompiler" = "type",
	): Promise<TypesContext | Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		// rizin accorde aussi `create-type`… (via `/edits`) : les routes `/types…` sont propres à ghidra.
		if (this.#engineOf(activeId) !== "ghidra" || !supports(this.#engineOf(activeId), family, action)) {
			return apiError(
				"unsupported-for-engine",
				family === "function"
					? "Function attributes and the stack frame are only available for ghidra projects."
					: family === "type"
						? "The Data Type Manager is only available for ghidra projects."
						: "The advanced decompiler is only available for ghidra projects.",
				422,
			);
		}
		const context = await this.#ghidraContext();
		if (context instanceof Response) return context;
		const imageBase = imageBaseOf(context.model);
		if (imageBase === null) return apiError("invalid-model", "model.json has no imageBase", 500);
		return { ...context, imageBase };
	}

	/** Erreur de la session (`types.*`) → réponse HTTP ; le code, les champs en plus (`line`, `usages`…) sont conservés. */
	#typesError(error: unknown): Response {
		if (!(error instanceof SessionError)) throw error;
		const { code, message, ...extra } = error.body as Record<string, unknown>;
		const name = String(code);
		const status = TYPE_ERROR_STATUS[name] ?? FUNCTION_ERROR_STATUS[name] ?? DECOMPILER_ERROR_STATUS[name] ?? ANALYSIS_ERROR_STATUS[name] ?? 500;
		return apiError(name, String(message), status, name === "invalid-declaration" ? { line: 0, column: 0, ...extra } : extra);
	}

	/** Une opération `types.*` de la session ; `null` du moteur = pas de session (aucun repli pour un projet ghidra). */
	async #typesCall(
		context: { id: string; path: string },
		op: string,
		payload: Record<string, unknown>,
	): Promise<Record<string, unknown> | Response> {
		try {
			const body = await this.#ghidraEngine().sessionOp(context.id, context.path, op, payload);
			return body ?? apiError("session-unavailable", "The ghidra session is not available.", 503);
		} catch (error) {
			return this.#typesError(error);
		}
	}

	async #typesBody(request: Request): Promise<Record<string, unknown> | Response> {
		try {
			const body = await request.json();
			if (typeof body === "object" && body !== null && !Array.isArray(body)) return body as Record<string, unknown>;
		} catch {
			// corps illisible : même réponse que « pas un objet »
		}
		return apiError("invalid-request", "The body must be a JSON object.", 400);
	}

	/**
	 * Écriture réussie : ré-export du modèle (le C change), entrée de journal (delta de la session,
	 * côtés avant / après), époque. Un delta vide (rien n'a changé) ne laisse ni entrée ni ré-export.
	 */
	async #typesCommit(
		context: TypesContext,
		delta: unknown,
		entry: { action: TypeAction; target: string; label: string },
	): Promise<void> {
		const converted = deltaToService(normaliseDelta(delta), context.imageBase, context.map.base);
		if (isEmptyDelta(converted)) return;
		await this.#ghidraEngine().reexport(context.id, context.path);
		const { before, after } = deltaSides(converted);
		this.#history.save(
			context.id,
			pushEdit(
				this.#history.load(context.id),
				journalEntry({ ...entry, before: serialiseSide(before), after: serialiseSide(after), at: new Date().toISOString() }),
			),
		);
		this.#bumpEpoch(context.id);
	}

	/** Adresses Ghidra d'une liste → adresses du service. */
	#typesAddresses(list: unknown, context: { imageBase: number; map: { base: number } }): string[] {
		return Array.isArray(list) ? list.map((address) => ghidraToService(String(address), context.imageBase, context.map.base)) : [];
	}

	/** `GET /api/uv/types/<path>` — détail d'un type. Session : `types.get`. */
	async typesGet(path: string): Promise<Response> {
		const context = await this.#typesContext("get");
		if (context instanceof Response) return context;
		const body = await this.#typesCall(context, "types.get", { path });
		return body instanceof Response ? body : json(body);
	}

	/** `POST /api/uv/types` — crée / remplace des types depuis du C. Session : `types.define`. */
	async typesDefine(request: Request): Promise<Response> {
		const context = await this.#typesContext("create-type");
		if (context instanceof Response) return context;
		const body = await this.#typesBody(request);
		if (body instanceof Response) return body;
		const { declaration, replace, category } = body;
		if (typeof declaration !== "string" || declaration.trim().length === 0) {
			return apiError("invalid-request", "A C declaration is required.", 400);
		}
		if (replace !== undefined && typeof replace !== "boolean") return apiError("invalid-request", "\"replace\" must be a boolean.", 400);
		if (category !== undefined && (typeof category !== "string" || !category.startsWith("/"))) {
			return apiError("invalid-request", "\"category\" must be a path starting with \"/\".", 400);
		}
		return this.#typesDefineIn(context, declaration, replace ?? true, category ?? "/");
	}

	async #typesDefineIn(
		context: TypesContext,
		declaration: string,
		replace: boolean,
		category: string,
	): Promise<Response> {
		const result = await this.#typesCall(context, "types.define", { declaration, replace, category });
		if (result instanceof Response) return result;
		const types = Array.isArray(result.types) ? (result.types as Array<{ name: string; path: string }>) : [];
		const replaced = Array.isArray(result.replaced) ? (result.replaced as string[]) : [];
		const names = types.map((item) => item.name).join(", ");
		await this.#typesCommit(context, result.delta, {
			action: replaced.length === 0 ? "create-type" : "edit-type",
			target: `/type${types[0]?.path ?? "/"}`,
			label: defineLabel(replaced.length === 0, names),
		});
		return json({ types, replaced, ...this.#ghidraState(context.id) });
	}

	/** `DELETE /api/uv/types/<path>[?force=true]`. Session : `types.delete`. */
	async typesDelete(path: string, force: boolean): Promise<Response> {
		const context = await this.#typesContext("delete-type");
		if (context instanceof Response) return context;
		const result = await this.#typesCall(context, "types.delete", { paths: [path], force });
		if (result instanceof Response) return result;
		const inUse = result.inUse as { usageCount?: number; usages?: unknown } | undefined;
		if (inUse) {
			const usages = usagesToService(inUse.usages, context.imageBase, context.map.base).slice(0, 200);
			return apiError("type-in-use", `Type ${path} is used ${inUse.usageCount ?? usages.length} time(s).`, 409, {
				usageCount: inUse.usageCount ?? usages.length,
				usages,
			});
		}
		await this.#typesCommit(context, result.delta, { action: "delete-type", target: `/type${path}`, label: `Delete type ${nameOfPath(path)}` });
		return json({ deleted: path, ...this.#ghidraState(context.id) });
	}

	/** `POST /api/uv/types/apply` — applique un type à une cible. Session : `types.apply`. */
	async typesApply(request: Request): Promise<Response> {
		const context = await this.#typesContext("apply-type");
		if (context instanceof Response) return context;
		const body = await this.#typesBody(request);
		if (body instanceof Response) return body;
		const { target, type } = body;
		if (typeof target !== "string" || target.length === 0 || typeof type !== "string" || type.trim().length === 0) {
			return apiError("invalid-request", "\"target\" and \"type\" are required.", 400);
		}
		const ghidraTarget = targetToGhidra(target, context.imageBase, context.map.base);
		if (ghidraTarget === null) return apiError("unsupported-target", `The location "${target}" is not supported by the ghidra engine.`, 422);
		const result = await this.#typesCall(context, "types.apply", { target: ghidraTarget, type });
		if (result instanceof Response) return result;
		await this.#typesCommit(context, result.delta, { action: "apply-type", target, label: `Apply ${type} to ${target}` });
		return json({
			target,
			before: result.before,
			after: result.after,
			changedFunctions: this.#typesAddresses(result.changedFunctions, context),
			...this.#ghidraState(context.id),
		});
	}

	/** `POST /api/uv/types/auto-struct` — structure déduite des accès d'une variable. Session : `types.autoStruct`. */
	async typesAutoStruct(request: Request): Promise<Response> {
		const context = await this.#typesContext("auto-struct");
		if (context instanceof Response) return context;
		const body = await this.#typesBody(request);
		if (body instanceof Response) return body;
		const { function: functionAddress, variable } = body;
		if (typeof functionAddress !== "string" || typeof variable !== "string" || variable.length === 0) {
			return apiError("invalid-request", "\"function\" and \"variable\" are required.", 400);
		}
		const entry = serviceToGhidra(functionAddress, context.imageBase, context.map.base);
		if (entry === null) return apiError("invalid-request", "\"function\" must be an address.", 400);
		const result = await this.#typesCall(context, "types.autoStruct", { function: entry, variable });
		if (result instanceof Response) return result;
		const type = result.type as { name?: string };
		await this.#typesCommit(context, result.delta, {
			action: "auto-struct",
			target: `/function/${functionAddress}/local/${variable}`,
			label: `Auto create structure ${type?.name ?? ""}`.trim(),
		});
		return json({
			type: result.type,
			variable: result.variable,
			before: result.before,
			after: result.after,
			snapshot: result.snapshot,
			...this.#ghidraState(context.id),
		});
	}

	/** `POST /api/uv/types/parse-header[?dryRun=true]` — C d'un en-tête (fichier ou `source`). Session : `types.parseHeader`. */
	async typesParseHeader(request: Request, dryRun: boolean): Promise<Response> {
		const context = await this.#typesContext("import-header");
		if (context instanceof Response) return context;
		let source: string | null = null;
		const contentType = request.headers.get("content-type") ?? "";
		if (contentType.startsWith("multipart/form-data")) {
			// `formData()` est typé par undici dans @types/node et par le DOM dans Bun : même contournement qu'à l'import.
			let form: { get(name: string): unknown };
			try {
				form = (await request.formData()) as unknown as { get(name: string): unknown };
			} catch {
				return apiError("invalid-request", "The multipart body is not valid.", 400);
			}
			const file = form.get("file");
			if (file instanceof Blob) {
				if (file.size > MAX_HEADER_BYTES) return apiError("file-too-large", "The header exceeds the 1 MB limit.", 413);
				source = await file.text();
			}
		} else {
			const body = await this.#typesBody(request);
			if (body instanceof Response) return body;
			if (typeof body.source === "string") source = body.source;
		}
		if (source === null) return apiError("invalid-request", "A header file (\"file\") or a \"source\" is required.", 400);
		if (new TextEncoder().encode(source).length > MAX_HEADER_BYTES) {
			return apiError("file-too-large", "The header exceeds the 1 MB limit.", 413);
		}
		const result = await this.#typesCall(context, "types.parseHeader", { source, dryRun });
		if (result instanceof Response) return result;
		const types = Array.isArray(result.types) ? result.types : [];
		if (dryRun) return json({ dryRun: true, count: types.length, types });
		await this.#typesCommit(context, result.delta, {
			action: "import-header",
			target: "/type",
			label: `Import ${types.length} types`,
		});
		return json({
			dryRun: false,
			count: types.length,
			types,
			replaced: Array.isArray(result.replaced) ? result.replaced : [],
			...this.#ghidraState(context.id),
		});
	}

	/** `GET /api/uv/types/archives` — archives `.gdt` disponibles. Session : `types.archive` `list`. */
	async typesArchives(): Promise<Response> {
		const context = await this.#typesContext("archives");
		if (context instanceof Response) return context;
		const result = await this.#typesCall(context, "types.archive", { action: "list" });
		return result instanceof Response ? result : json({ archives: result.archives ?? [] });
	}

	/** `POST /api/uv/types/archives/apply` — importe une archive. Session : `types.archive` `apply`. */
	async typesArchiveApply(request: Request): Promise<Response> {
		const context = await this.#typesContext("archives");
		if (context instanceof Response) return context;
		const body = await this.#typesBody(request);
		if (body instanceof Response) return body;
		if (typeof body.name !== "string" || body.name.length === 0) return apiError("invalid-request", "An archive \"name\" is required.", 400);
		const result = await this.#typesCall(context, "types.archive", { action: "apply", name: body.name });
		if (result instanceof Response) return result;
		await this.#typesCommit(context, result.delta, {
			action: "apply-archive",
			target: `/archive/${body.name}`,
			label: `Apply archive ${body.name}`,
		});
		return json({ name: body.name, imported: result.imported ?? 0, ...this.#ghidraState(context.id) });
	}

	/** `POST /api/uv/edits` `create-type` / `edit-type` / `delete-type` sur un projet ghidra (compatibilité). */
	async #typesEdit(action: "create-type" | "edit-type" | "delete-type", target: string, value: string): Promise<Response> {
		const context = await this.#typesContext(action);
		if (context instanceof Response) return context;
		const path = typePathFromTarget(target);
		if (path === null) return apiError("unsupported-target", `"${target}" is not a /type/<name> target.`, 422);
		if (action === "delete-type") return this.typesDelete(path, false);
		return this.#typesDefineIn(context, value, action === "edit-type", categoryOf(path));
	}

	/** Annule / rétablit une entrée de journal de **type** : le côté voulu est rejoué par la session. */
	async #typesStep(activeId: string, direction: "undo" | "redo", history: { undo: Edit[]; redo: Edit[] }, entry: Edit): Promise<Response> {
		const side = parseSide(direction === "undo" ? entry.before : entry.after);
		if (!side) return apiError("history-conflict", "This entry cannot be replayed.", 409);
		const context = await this.#ghidraContext();
		if (context instanceof Response) return context;
		const imageBase = imageBaseOf(context.model);
		if (imageBase === null) return apiError("invalid-model", "model.json has no imageBase", 500);
		let ran = 0;
		for (const step of replaySteps(side, direction)) {
			const payload = { ...step.payload };
			if (step.op === "types.apply") {
				const target = targetToGhidra(String(payload.target), imageBase, context.map.base);
				if (target === null) return apiError("unsupported-target", `"${String(payload.target)}" is not editable.`, 422);
				payload.target = target;
			}
			const result = await this.#typesCall({ id: activeId, path: context.path }, step.op, payload);
			if (result instanceof Response) {
				// Un type déjà absent est le but d'un undo de création, pas une erreur.
				if (step.tolerateMissing && result.status === 404) continue;
				return result;
			}
			ran++;
		}
		if (ran > 0) await this.#ghidraEngine().reexport(activeId, context.path);
		const next =
			direction === "undo"
				? { undo: history.undo.slice(0, -1), redo: [...history.redo, entry] }
				: { undo: [...history.undo, entry], redo: history.redo.slice(0, -1) };
		this.#history.save(activeId, next);
		this.#bumpEpoch(activeId);
		return json({ action: entry.action, target: entry.target, engine: "ghidra", code: null, ...this.#ghidraState(activeId) });
	}

	// ------------------------------------------------------------------ Attributs de fonction et frame (G7)
	// Contrat : `docs/CONTRACT-function-attrs.md`. Logique pure : `engines/ghidra-function.ts`.

	/** `GET /api/uv/types/target?target=<PTML>` — type de base d'une cible. Session : `types.targetType`. */
	async typesTarget(target: string | null): Promise<Response> {
		const context = await this.#typesContext("target-type");
		if (context instanceof Response) return context;
		if (target === null || target.length === 0) return apiError("invalid-request", "A \"target\" is required.", 400);
		const ghidraTarget = targetToGhidra(target, context.imageBase, context.map.base);
		if (ghidraTarget === null) return apiError("unsupported-target", `The location "${target}" is not supported by the ghidra engine.`, 422);
		const result = await this.#typesCall(context, "types.targetType", { target: ghidraTarget });
		return result instanceof Response ? result : json(result);
	}

	/** Adresse Ghidra d'une fonction désignée par `<id>` (déjà décodé), ou la réponse 400. */
	#functionOfId(id: string, context: TypesContext): { service: string; ghidra: string } | Response {
		const service = functionAddressFromId(id);
		const ghidra = service === null ? null : serviceToGhidra(service, context.imageBase, context.map.base);
		if (service === null || ghidra === null) {
			return apiError("invalid-request", `"${id}" is not a function address (0x406920 or /function/0x406920:ram).`, 400);
		}
		return { service, ghidra };
	}

	/** `GET /api/uv/functions/<id>/attributes` — `FunctionInfo`. Session : `function.info`. */
	async functionAttributes(id: string): Promise<Response> {
		const context = await this.#typesContext("attributes", "function");
		if (context instanceof Response) return context;
		const fn = this.#functionOfId(id, context);
		if (fn instanceof Response) return fn;
		const result = await this.#typesCall(context, "function.info", { function: fn.ghidra });
		return result instanceof Response ? result : json(infoToService(result, context.imageBase, context.map.base));
	}

	/** `GET /api/uv/functions/<id>/frame` — `FrameBody`. Session : `function.frame`. */
	async functionFrame(id: string): Promise<Response> {
		const context = await this.#typesContext("frame", "function");
		if (context instanceof Response) return context;
		const fn = this.#functionOfId(id, context);
		if (fn instanceof Response) return fn;
		const result = await this.#typesCall(context, "function.frame", { function: fn.ghidra });
		return result instanceof Response ? result : json(frameToService(result, context.imageBase, context.map.base));
	}

	/** `POST /api/uv/functions/<id>/frame` — édite une variable du frame. Session : `function.frameEdit`, puis `function.frame`. */
	async functionFrameEdit(id: string, request: Request): Promise<Response> {
		const context = await this.#typesContext("edit-frame", "function");
		if (context instanceof Response) return context;
		const fn = this.#functionOfId(id, context);
		if (fn instanceof Response) return fn;
		const body = await this.#typesBody(request);
		if (body instanceof Response) return body;
		const parsed = parseFrameRequest(body);
		if (!parsed.ok) return apiError(parsed.code, parsed.message, 400);
		const payload: Record<string, unknown> = { function: fn.ghidra, action: parsed.action, offset: parsed.offset };
		if (parsed.name !== undefined) payload.name = parsed.name;
		if (parsed.type !== undefined) payload.type = parsed.type;
		const result = await this.#typesCall(context, "function.frameEdit", payload);
		if (result instanceof Response) return result;
		const before = parseVariable(result.before);
		const after = parseVariable(result.after);
		if (!sameVariable(before, after)) {
			await this.#ghidraEngine().reexport(context.id, context.path);
			this.#history.save(
				context.id,
				pushEdit(
					this.#history.load(context.id),
					journalEntry({
						action: frameJournalAction(parsed.action),
						target: frameTarget(fn.service, parsed.offset),
						label: frameLabel(parsed.action, parsed.offset, before, after),
						before: serialiseVariable(before),
						after: serialiseVariable(after),
						at: new Date().toISOString(),
					}),
				),
			);
			this.#bumpEpoch(context.id);
		}
		const frame = await this.#typesCall(context, "function.frame", { function: fn.ghidra });
		if (frame instanceof Response) return frame;
		return json({
			action: parsed.action,
			offset: parsed.offset,
			before,
			after,
			frame: frameToService(frame, context.imageBase, context.map.base),
			...this.#ghidraState(context.id),
		});
	}

	/** `POST /api/uv/edits` `set-cc` / `noreturn` / `clear-noreturn` / `inline` / `varargs` sur un projet ghidra. Session : `function.set`. */
	async #functionEdit(action: FunctionAttributeAction, target: string, value: string): Promise<Response> {
		const context = await this.#typesContext(action, "function");
		if (context instanceof Response) return context;
		const address = functionAddressFromTarget(target);
		if (address === null) return apiError("unsupported-target", `"${target}" is not a function or an address.`, 422);
		const request = attributeRequest(action, value);
		if (!request.ok) return apiError(request.code, request.message, FUNCTION_ERROR_STATUS[request.code] ?? 400);
		const ghidra = serviceToGhidra(address, context.imageBase, context.map.base);
		if (ghidra === null) return apiError("unsupported-target", `"${target}" is not a function or an address.`, 422);
		const result = await this.#typesCall(context, "function.set", { function: ghidra, attribute: request.attribute, value: request.value });
		if (result instanceof Response) return result;
		const before = attributeText(result.before);
		const after = attributeText(result.after);
		const name = String((result.info as { name?: unknown } | undefined)?.name ?? address);
		if (before === after) {
			// Rien n'est écrit : un `noreturn` répété est un conflit (comme Rizin), le reste est un succès sans journal.
			if (action === "noreturn") return apiError("already-noreturn", `${name} is already noreturn.`, 409);
			if (action === "clear-noreturn") return apiError("not-noreturn", `${name} is not marked noreturn.`, 409);
		} else {
			// Le C des **appelants** change (c'est tout l'intérêt de `noreturn`) : ré-export complet du modèle.
			await this.#ghidraEngine().reexport(context.id, context.path);
			this.#history.save(
				context.id,
				pushEdit(
					this.#history.load(context.id),
					journalEntry({ action, target, label: attributeLabel(action, name, after), before, after, at: new Date().toISOString() }),
				),
			);
			this.#bumpEpoch(context.id);
		}
		return json({ action, target, before, after, engine: "ghidra", code: null, ...this.#ghidraState(context.id) });
	}

	/** Annule / rétablit une entrée de journal G7 : la session rétablit le côté voulu (`function.set` ou `frameEdit` `restore`). */
	async #functionStep(activeId: string, direction: "undo" | "redo", history: { undo: Edit[]; redo: Edit[] }, entry: Edit): Promise<Response> {
		const request = replayRequest(entry, direction);
		if (!request) return apiError("history-conflict", "This entry cannot be replayed.", 409);
		const context = await this.#ghidraContext();
		if (context instanceof Response) return context;
		const imageBase = imageBaseOf(context.model);
		if (imageBase === null) return apiError("invalid-model", "model.json has no imageBase", 500);
		const ghidra = serviceToGhidra(request.address, imageBase, context.map.base);
		if (ghidra === null) return apiError("unsupported-target", `"${entry.target}" is not editable.`, 422);
		const result = await this.#typesCall({ id: activeId, path: context.path }, request.op, { function: ghidra, ...request.payload });
		if (result instanceof Response) return result;
		const changed =
			request.op === "function.set"
				? attributeText(result.before) !== attributeText(result.after)
				: !sameVariable(parseVariable(result.before), parseVariable(result.after));
		if (changed) await this.#ghidraEngine().reexport(activeId, context.path);
		const next =
			direction === "undo"
				? { undo: history.undo.slice(0, -1), redo: [...history.redo, entry] }
				: { undo: [...history.undo, entry], redo: history.redo.slice(0, -1) };
		this.#history.save(activeId, next);
		this.#bumpEpoch(activeId);
		return json({ action: entry.action, target: entry.target, engine: "ghidra", code: null, ...this.#ghidraState(activeId) });
	}

	// ------------------------------------------------------------------ décompileur avancé (G8)

	/** Options du décompileur stockées pour le projet : seulement celles qui diffèrent des défauts (`{}` = défauts). */
	#decompilerStoredOptions(projectId: string): Record<string, unknown> {
		const stored = this.#readProjectJson<unknown>(projectId, "decompiler-options.json");
		return typeof stored === "object" && stored !== null && !Array.isArray(stored) ? (stored as Record<string, unknown>) : {};
	}

	/** `GET /api/uv/decompiler/options` — options effectives, défauts et bornes. Session : `decompiler.options`. */
	async decompilerOptions(): Promise<Response> {
		const context = await this.#typesContext("options", "decompiler");
		if (context instanceof Response) return context;
		const result = await this.#typesCall(context, "decompiler.options", {});
		if (result instanceof Response) return result;
		return json(optionsBody(result));
	}

	/**
	 * `PUT /api/uv/decompiler/options` — `{ options }` ou `{ reset: true }`. Valide, applique, persiste (`decompiler-options.json`),
	 * invalide le C du projet. Les options sont un réglage, pas une édition : aucune entrée de journal.
	 */
	async setDecompilerOptions(request: Request): Promise<Response> {
		const context = await this.#typesContext("options", "decompiler");
		if (context instanceof Response) return context;
		const body = await this.#typesBody(request);
		if (body instanceof Response) return body;
		const parsed = parseOptionsRequest(body);
		if (!parsed.ok) return apiError(parsed.code, parsed.message, DECOMPILER_ERROR_STATUS[parsed.code] ?? 400);
		const previous = await this.#typesCall(context, "decompiler.options", {});
		if (previous instanceof Response) return previous;
		const result = await this.#typesCall(context, "decompiler.options", parsed.reset ? { reset: true } : { options: parsed.options });
		if (result instanceof Response) return result;
		const options = (result.options ?? {}) as Record<string, unknown>;
		const defaults = (result.defaults ?? {}) as Record<string, unknown>;
		const changed = Object.fromEntries(Object.entries(options).filter(([key, value]) => value !== defaults[key]));
		this.#writeProjectJson(context.id, "decompiler-options.json", changed);
		if (!sameOptions(previous.options, result.options)) {
			this.#ghidraEngine().invalidateDecompiled(context.id, context.path);
			this.#bumpEpoch(context.id);
		}
		return json(optionsBody(result));
	}

	/** `GET /api/uv/decompile/slice` — jetons du C touchés par le slice d'une variable. Session : `decompiler.slice`. */
	async decompileSlice(params: URLSearchParams): Promise<Response> {
		const query = parseSliceQuery(params);
		if (!query.ok) return apiError(query.code, query.message, DECOMPILER_ERROR_STATUS[query.code] ?? 400);
		const context = await this.#typesContext("slice", "decompiler");
		if (context instanceof Response) return context;
		const fn = this.#functionOfId(query.function, context);
		if (fn instanceof Response) return fn;
		const known = ghidraFunction(context.model, context.map, query.function);
		if (!known) return apiError("function-not-found", `Unknown function "${query.function}".`, 404);
		if (!(await this.#ghidraEnsureDecompiled(context, known.fn.entry))) {
			return apiError("engine-down", "The Ghidra decompiler did not answer for this function.", 503);
		}
		const result = await this.#typesCall(context, "decompiler.slice", { function: fn.ghidra, token: query.token, direction: query.direction });
		if (result instanceof Response) return result;
		const tokens = sliceTokens(result.tokens);
		return json({ function: query.function, token: query.tokenId, direction: query.direction, tokens, count: tokens.length });
	}

	/** Le C change : `convert` / `equate` ré-exportent le modèle (le listing montre l'equate), le reste invalide la fonction. */
	async #decompilerRefresh(context: { id: string; path: string }, action: DecompilerAction, ghidraFunctionAddress: string): Promise<void> {
		const engine = this.#ghidraEngine();
		if (action === "convert" || action === "equate" || !engine.invalidateDecompiled(context.id, context.path, ghidraFunctionAddress)) {
			await engine.reexport(context.id, context.path);
		}
	}

	/** Fonction qui contient l'adresse du service → entrée en adresse Ghidra. */
	#decompilerEnclosing(context: TypesContext, address: string): string | null {
		const value = Number.parseInt(address.replace(/^0x/, ""), 16);
		if (!Number.isFinite(value)) return null;
		const owner = ghidraFunctionAt(context.model, context.map, value);
		return owner ? serviceToGhidra(`0x${owner.entry.toString(16)}`, context.imageBase, context.map.base) : null;
	}

	/** `POST /api/uv/edits` `convert` / `equate` / `split-var` / `merge-vars` / `call-override` (ghidra). Session : `decompiler.*`. */
	async #decompilerEdit(action: DecompilerAction, target: string, value: string, extra: { token?: unknown; constant?: unknown }): Promise<Response> {
		const family = action === "split-var" || action === "merge-vars" ? "local-variable" : "address";
		const context = await this.#typesContext(action, family);
		if (context instanceof Response) return context;
		const plan = buildEditPlan(action, target, value, extra, {
			toGhidra: (address) => serviceToGhidra(address, context.imageBase, context.map.base),
			enclosing: (address) => this.#decompilerEnclosing(context, address),
			nameOf: () => null,
		});
		if (!plan.ok) return apiError(plan.code, plan.message, DECOMPILER_ERROR_STATUS[plan.code] ?? 400);
		const result = await this.#typesCall(context, plan.op, plan.payload);
		if (result instanceof Response) return result;
		const outcome = parseOutcome(action, result);
		if (!outcome) return apiError("invalid-response", "The decompiler session returned an unreadable result.", 502);
		const logged = journalTarget(action, plan, outcome);
		if (outcome.before !== outcome.after) {
			await this.#decompilerRefresh(context, action, plan.function);
			const owner = ghidraFunctionAt(context.model, context.map, Number.parseInt(plan.address.replace(/^0x/, ""), 16));
			const label = editLabel(
				action,
				{
					value,
					...(plan.constant === undefined ? {} : { constant: plan.constant }),
					address: plan.address,
					variable: parseVariableTarget(target)?.name ?? "",
					functionName: owner?.name ?? plan.function,
				},
				outcome,
			);
			this.#history.save(
				context.id,
				pushEdit(
					this.#history.load(context.id),
					journalEntry({ action, target: logged, label, before: outcome.before, after: outcome.after, at: new Date().toISOString() }),
				),
			);
			this.#bumpEpoch(context.id);
		}
		return json({ action, target: logged, before: outcome.before, after: outcome.after, engine: "ghidra", code: null, ...this.#ghidraState(context.id) });
	}

	/** Annule / rétablit une entrée G8 : la session rétablit le côté voulu (`decompiler.restore`), opaque. */
	async #decompilerStep(activeId: string, direction: "undo" | "redo", history: { undo: Edit[]; redo: Edit[] }, entry: Edit): Promise<Response> {
		const plan = decompilerReplayPlan(entry, direction);
		if (!plan) return apiError("history-conflict", "This entry cannot be replayed.", 409);
		const context = await this.#typesContext(plan.action, plan.action === "split-var" || plan.action === "merge-vars" ? "local-variable" : "address");
		if (context instanceof Response) return context;
		const owner = plan.direct ? serviceToGhidra(plan.address, context.imageBase, context.map.base) : this.#decompilerEnclosing(context, plan.address);
		const ghidraAddress = serviceToGhidra(plan.address, context.imageBase, context.map.base);
		if (owner === null || ghidraAddress === null) return apiError("history-conflict", "The function of this entry no longer exists.", 409);
		const result = await this.#typesCall(context, "decompiler.restore", restorePayload(plan, { function: owner, address: ghidraAddress }));
		if (result instanceof Response) return result;
		const changed = typeof result.before === "string" && typeof result.after === "string" ? result.before !== result.after : true;
		if (changed) await this.#decompilerRefresh(context, plan.action, owner);
		const next =
			direction === "undo"
				? { undo: history.undo.slice(0, -1), redo: [...history.redo, entry] }
				: { undo: [...history.undo, entry], redo: history.redo.slice(0, -1) };
		this.#history.save(activeId, next);
		this.#bumpEpoch(activeId);
		return json({ action: entry.action, target: entry.target, engine: "ghidra", code: null, ...this.#ghidraState(activeId) });
	}

	/** Projet actif **rizin** et chemin de son binaire, ou réponse d'erreur. */
	#rzActive(): { id: string; project: Project; path: string; engine: RizinEngine } | Response {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (this.#engineOf(activeId) !== "rizin") {
			return apiError("wrong-engine", "This route is only available for a Rizin project.", 409);
		}
		const project = this.#store.get(activeId);
		if (!project) return apiError("project-not-found", "Project not found", 404);
		return { id: activeId, project, path: `${this.#projectsDir}/${activeId}/${project.name}`, engine: this.#rizinEngine() };
	}

	/**
	 * Journal d'édition Rizin : entrées ordonnées + curseur, persistant
	 * (`rizin-journal.json`). C'est la source de vérité pour Undo/Redo et pour
	 * le rejeu au démarrage ; `rizin-edits.json` (ancien format) est migré.
	 */
	static readonly RZ_JOURNAL_FORMAT = 1;

	#rzJournalPath(projectId: string): string {
		return `${this.#projectsDir}/${projectId}/rizin-journal.json`;
	}

	#rzJournalLoad(projectId: string): RzJournal {
		const stored = readJournalFile(this.#rzJournalPath(projectId));
		if (stored) return stored;
		// Ancien `rizin-edits.json` : migré à la première lecture.
		return journalMigrate(this.#rzEdits(projectId));
	}

	#rzJournalSave(projectId: string, journal: RzJournal): void {
		writeJournalFile(this.#rzJournalPath(projectId), journal);
	}

	/**
	 * Invalide les listes après une édition : `read-cache.json` porte les noms, et
	 * le modèle Rizin en cache aussi. Sans ça `index/functions`, `names` et les
	 * appelants continuaient d'afficher l'ancien nom après un rename.
	 */
	#rzInvalidateLists(projectId: string): void {
		this.#rzCache.clear();
		try {
			rmSync(this.#readCacheFile(projectId), { force: true });
		} catch {
			// rien à supprimer
		}
		this.#rzNames.delete(projectId);
		this.#rzGeneration.set(projectId, (this.#rzGeneration.get(projectId) ?? 0) + 1);
		for (const key of [...this.#rzModels.keys()]) {
			if (key.startsWith(`${projectId}:`)) this.#rzModels.delete(key);
		}
	}

	/** Réponse `EditState` (même forme pour tous les moteurs). */
	#rzEditState(projectId: string): Record<string, unknown> {
		return editStatePayload(this.#rzJournalLoad(projectId), "rizin");
	}

	/** Cibles d'édition Rizin (`/function/…`, `/address/…`, `/rz-var/…`). */
	#rzParseTarget(target: string): RzTarget | null {
		return parseRzTarget(target);
	}

	/** Variables Rizin d'une fonction (`afvl`), avec leur type. */
	async #rzVariables(active: { id: string; engine: RizinEngine }, functionAddress: number): Promise<Map<string, string>> {
		const raw = await active.engine.command(active.id, `afvl @ 0x${functionAddress.toString(16)}`);
		return rzVariablesFromAfvl(raw);
	}

	/** Applique une édition sur le moteur et rend l'entrée de journal, ou une erreur. */
	/**
	 * État d'une unité à l'adresse, au format du contrat : `undefined`, `code`,
	 * `function:<nom>`, `data:<type>` ou `string`. Mêmes sources que l'édition
	 * (`afij`, `Cs.`, `Cd.`) pour que `before`/`after` décrivent ce que rizin a
	 * réellement.
	 */
	async #rzUnitState(
		active: { id: string; engine: RizinEngine },
		address: number,
	): Promise<string> {
		const at = `0x${address.toString(16)}`;
		// `afij` renvoie un **tableau** (`[{...}]`), pas un objet : on parse la
		// valeur complète, sinon une fonction fraîchement créée n'était pas vue
		// (`after` valait `code`).
		const info = (await active.engine.command(active.id, `afij @ ${at}`).catch(() => "")).trim();
		const start = Math.min(...[info.indexOf("["), info.indexOf("{")].filter((index) => index >= 0));
		if (Number.isFinite(start) && start >= 0) {
			const text = info.slice(start);
			try {
				const parsed = JSON.parse(text) as unknown;
				const first = (Array.isArray(parsed) ? parsed[0] : parsed) as { name?: unknown } | undefined;
				if (typeof first?.name === "string" && first.name.length > 0) return `function:${first.name}`;
			} catch {
				// Sortie non JSON (fonction absente) : on continue avec les marques.
			}
		}
		const string = (await active.engine.command(active.id, `Cs. @ ${at}`).catch(() => "")).trim();
		if (string !== "" && string !== "0" && string !== "-1") return "string";
		const data = (await active.engine.command(active.id, `Cd. @ ${at}`).catch(() => "")).trim();
		if (data !== "" && data !== "0" && data !== "-1") return "data";
		const code = (await active.engine.command(active.id, `pi 1 @ ${at}`).catch(() => "")).trim();
		return code.length > 0 ? "code" : "undefined";
	}

	/**
	 * Taille d'un type C pour `Cd <taille>` : les scalaires courants et les
	 * tableaux `T[N]`. Tout le reste est refusé en `400 invalid-type` — rizin n'a
	 * pas de notion de type C, c'est nous qui décidons.
	 */
	#rzTypeSize(text: string): number | null {
		const cleaned = text.trim().replace(/;+$/, "").trim();
		const known: Record<string, number> = {
			byte: 1,
			char: 1,
			int8_t: 1,
			uint8_t: 1,
			short: 2,
			int16_t: 2,
			uint16_t: 2,
			int: 4,
			int32_t: 4,
			uint32_t: 4,
			long: 8,
			longlong: 8,
			int64_t: 8,
			uint64_t: 8,
			size_t: 8,
			uintptr_t: 8,
			float: 4,
			double: 8,
		};
		if (cleaned in known) return known[cleaned]!;
		if (cleaned === "void*" || cleaned.endsWith("*")) return 8;
		const array = /^(.+?)\s*\[(\d+)\]$/.exec(cleaned);
		if (array) {
			const element = this.#rzTypeSize(array[1]!);
			return element === null ? null : element * Number.parseInt(array[2]!, 10);
		}
		return null;
	}

	/**
	 * Actions structurelles sur rizin (B2) : `af`/`afn`, `af-`, `C-`, `Cd`, `Cs`.
	 * Les commandes exécutées sont **journalisées** (`commands`) pour le rejeu :
	 * `Cd <taille>` dépend du type résolu maintenant, pas de `after`.
	 */
	async #rzApplyStructure(
		active: { id: string; path: string; engine: RizinEngine },
		action: RzStructureAction,
		target: string,
		parsed: NonNullable<ReturnType<typeof parseRzTarget>>,
		value: string,
	): Promise<{ ok: true; entry: Omit<RzJournalEntry, "id" | "at"> } | { ok: false; code: string; message: string; status: number }> {
		if (parsed.kind !== "address") {
			return {
				ok: false,
				code: "unsupported-target",
				message: `"${target}" is not an address: ${action} needs /address/0x… .`,
				status: 422,
			};
		}
		const at = `0x${parsed.address.toString(16)}`;
		const before = await this.#rzUnitState(active, parsed.address);
		const commands: string[] = [];
		if (action === "create-function") {
			if (before.startsWith("function:")) {
				return {
					ok: false,
					code: "already-function",
					message: `${at} is already a function (${before.slice("function:".length)}).`,
					status: 409,
				};
			}
			commands.push(`af @ ${at}`);
			// Sans nom, rizin garde le nom du **flag** de l'adresse
			// (`data_10017c0` constaté) : on impose un nom de fonction lisible.
			const name = value.trim();
			commands.push(`afn ${name.length > 0 ? name : `fcn.${at.slice(2)}`} @ ${at}`);
		} else if (action === "delete-function") {
			if (!before.startsWith("function:")) {
				return { ok: false, code: "not-a-function", message: `${at} is not a function.`, status: 409 };
			}
			commands.push(`af- @ ${at}`);
		} else if (action === "undefine") {
			commands.push(`C- @ ${at}`);
		} else if (action === "define-data") {
			const size = this.#rzTypeSize(value);
			if (size === null) {
				return {
					ok: false,
					code: "invalid-type",
					message: `"${value}" is not a type this engine can size.`,
					status: 400,
				};
			}
			commands.push(`Cd ${size} @ ${at}`);
		} else {
			commands.push(`Cs @ ${at}`);
		}
		for (const command of commands) {
			await active.engine.command(active.id, command);
		}
		await active.engine.persist(active.id);
		this.#rzInvalidateLists(active.id);
		const state = await this.#rzUnitState(active, parsed.address);
		// rizin ne connaît pas le type C d'une marque : il vient de la demande.
		const after = action === "define-data" && state === "data" ? `data:${value.trim()}` : state;
		const label =
			action === "create-function"
				? `Create function at ${at}${value.trim() ? ` as ${value.trim()}` : ""}`
				: action === "delete-function"
					? `Delete function at ${at}`
					: action === "undefine"
						? `Undefine ${at}`
						: action === "define-data"
							? `Define ${value.trim()} at ${at}`
							: `Define string at ${at}`;
		return {
			ok: true,
			entry: {
				action,
				target,
				label,
				before: before === "undefined" ? null : before,
				after: after === "undefined" ? null : after,
				commands,
			},
		};
	}

	/**
	 * État d'une fonction Rizin et liste réelle des conventions (`afij`, `afclj`).
	 * `state` vaut `null` à une adresse qui n'est pas une fonction.
	 */
	async #rzFunctionInfo(
		active: { id: string; engine: RizinEngine },
		address: number,
	): Promise<{ state: RzFunctionState | null; ccList: string[] }> {
		const ccList: string[] = [];
		try {
			const rows = await this.#rzJson<Array<Record<string, unknown>>>(active, "afclj");
			for (const row of rows) {
				if (typeof row.name === "string" && row.name.length > 0) ccList.push(row.name);
			}
		} catch {
			// moteur sans base de conventions : liste vide, l'UI n'offre pas afc
		}
		let state: RzFunctionState | null = null;
		try {
			const rows = await this.#rzJson<Array<Record<string, unknown>>>(active, `afij @ ${hexAddress(address)}`);
			const first = rows[0];
			if (first && typeof first.name === "string" && first.name.length > 0) {
				const params: string[] = [];
				for (const key of ["regvars", "stackvars"]) {
					const vars = Array.isArray(first[key]) ? (first[key] as Array<Record<string, unknown>>) : [];
					for (const variable of vars) {
						if (variable.arg === true && typeof variable.name === "string") params.push(variable.name);
					}
				}
				state = {
					address,
					name: first.name,
					cc: typeof first.calltype === "string" ? first.calltype : null,
					noreturn: first.noreturn === true,
					signature: typeof first.signature === "string" ? first.signature : null,
					params,
				};
			}
		} catch {
			// `afij` vide ou en erreur : adresse hors fonction
		}
		return { state, ccList };
	}

	/** `GET /api/uv/rizin/function?target=…` — état du menu « fonctions » (T3). */
	async rizinFunctionInfo(target: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (!supports(this.#engineOf(activeId), "function", "info")) {
			return apiError("unsupported-for-engine", "Function attributes are only available for rizin projects.", 422);
		}
		if (!target) return apiError("invalid-target", "A target is required.", 400);
		const parsed = this.#rzParseTarget(target);
		if (!parsed) return apiError("unsupported-target", `"${target}" is not a function, an address or a variable.`, 422);
		const active = this.#rzActive();
		if (active instanceof Response) return active;
		if (parsed.kind === "var") {
			const variables = await this.#rzVariables(active, parsed.functionAddress);
			return json({
				address: hexAddress(parsed.functionAddress),
				isFunction: true,
				name: parsed.name,
				cc: null,
				ccList: [],
				noreturn: false,
				signature: null,
				globalKind: "none",
				globalName: null,
				globalType: null,
				flagName: null,
				varType: variables.get(parsed.name) ?? null,
			});
		}
		const { state, ccList } = await this.#rzFunctionInfo(active, parsed.address);
		const global = await this.#rzGlobalAt(active, parsed.address);
		return json({
			address: hexAddress(parsed.address),
			isFunction: state !== null,
			name: state?.name ?? null,
			cc: state?.cc ?? null,
			ccList,
			noreturn: state?.noreturn ?? false,
			signature: state?.signature ?? null,
			globalKind: global.kind,
			globalName: global.name,
			globalType: global.type,
			flagName: global.flagName,
			varType: null,
		});
	}

	/**
	 * Types connus de rizin (`tj`) : nom → catégorie. C'est la seule source qui
	 * distingue `Pair` (struct) de `foo_t` (typedef absent → rizin créerait
	 * `unknown_t` silencieusement).
	 */
	async #rzTypeIndex(active: { id: string; engine: RizinEngine }): Promise<Map<string, string>> {
		const key = `${active.id}:${this.#rzGeneration.get(active.id) ?? 0}`;
		const cached = this.#rzTypes.get(key);
		if (cached) return cached;
		const index = new Map<string, string>();
		try {
			const rows = await this.#rzJson<Array<Record<string, unknown>>>(active, "tj");
			for (const row of rows) {
				if (typeof row.type !== "string" || typeof row.kind !== "string") continue;
				index.set(row.type, row.kind);
			}
		} catch {
			// sans base de types, seuls les mots-clés C restent acceptés
		}
		this.#rzTypes.set(key, index);
		return index;
	}

	/**
	 * Résout un type saisi en type canonique rizin, ou `null` s'il est inconnu.
	 * Accepte les pointeurs, tableaux et qualificateurs autour d'un type de base
	 * (`Pair`, `struct Pair`, `char[4]`, `unsigned long *`, `foo_t`).
	 */
	async #rzCanonicalType(active: { id: string; engine: RizinEngine }, input: string): Promise<string | null> {
		return canonicalRzType(input, await this.#rzTypeIndex(active));
	}

	/** Globales typées du projet (`avglj`), par adresse. */	async #rzGlobals(active: { id: string; engine: RizinEngine }): Promise<Map<number, { name: string; type: string }>> {
		const key = `${active.id}:${this.#rzGeneration.get(active.id) ?? 0}`;
		const cached = this.#rzGlobalsCache.get(key);
		if (cached) return cached;
		const globals = new Map<number, { name: string; type: string }>();
		try {
			const rows = await this.#rzJson<Array<Record<string, unknown>>>(active, "avglj");
			for (const row of rows) {
				if (typeof row.name !== "string" || typeof row.addr !== "string") continue;
				const address = Number.parseInt(row.addr.replace(/^0x/, ""), 16);
				if (!Number.isFinite(address)) continue;
				globals.set(address, { name: row.name, type: typeof row.type === "string" ? row.type : "unknown" });
			}
		} catch {
			// avglj vide : aucune globale typée
		}
		this.#rzGlobalsCache.set(key, globals);
		return globals;
	}

	/** Flag exact à une adresse (`fl`), pour `fr` (nom brut `obj.…`). */
	async #rzFlagAt(
		active: { id: string; engine: RizinEngine },
		address: number,
	): Promise<{ rawName: string; shortName: string } | null> {
		try {
			const raw = await active.engine.command(active.id, "fl", { expectData: true });
			for (const line of raw.split("\n")) {
				const match = /^(0x[0-9a-fA-F]+)\s+\d+\s+(\S+)/.exec(line.trim());
				if (!match) continue;
				if (Number.parseInt(match[1]!.slice(2), 16) !== address) continue;
				const rawName = match[2]!;
				if (/^(segment|section)\./.test(rawName)) return null;
				return {
					rawName,
					shortName: cleanSymbolName(rawName, { nameAt: () => null, functionAt: () => null }),
				};
			}
		} catch {
			// pas de flags
		}
		return null;
	}

	/** État globale/donnée à une adresse (globale typée d'abord, puis flag). */
	async #rzGlobalAt(
		active: { id: string; engine: RizinEngine },
		address: number,
	): Promise<RzGlobalState> {
		const globals = await this.#rzGlobals(active);
		const global = globals.get(address);
		if (global) {
			return { address, kind: "global", name: global.name, type: global.type, flagName: null };
		}
		const flag = await this.#rzFlagAt(active, address);
		if (flag) {
			return { address, kind: "flag", name: flag.shortName, type: null, flagName: flag.rawName };
		}
		return { address, kind: "none", name: null, type: null, flagName: null };
	}

	/** Type nommé : déclaration C, kind et usages (fonctions + globales). */
	async #rzTypeInfo(
		active: { id: string; path: string; engine: RizinEngine },
		name: string,
	): Promise<RzTypeState & { exists: boolean }> {
		const kind = (await this.#rzTypeIndex(active)).get(name) ?? "";
		if (!kind) return { name, kind: "", declaration: null, usages: [], exists: false };
		let declaration = "";
		try {
			if (kind === "enum") {
				// `tec` est tronqué dans rizin 0.9.1 : `tej` donne tous les membres.
				const raw = await active.engine.command(active.id, `tej ${name}`, { expectData: true });
				declaration = enumDeclarationFromTej(name, raw) ?? "";
			} else {
				const command =
					kind === "struct"
						? `tsc ${name}`
						: kind === "union"
							? `tuc ${name}`
							: kind === "typedef"
								? `ttc ${name}`
								: `t ${name}`;
				declaration = (await active.engine.command(active.id, command)).trim();
			}
		} catch {
			declaration = "";
		}
		const usages: string[] = [];
		try {
			const raw = await active.engine.command(active.id, `tx ${name}`);
			for (const line of raw.split("\n")) {
				const usage = line.trim();
				if (usage.length > 0 && !usages.includes(`function:${usage}`)) usages.push(`function:${usage}`);
			}
		} catch {
			// aucun usage fonction
		}
		const globals = await this.#rzGlobals(active).catch(() => new Map<number, { name: string; type: string }>());
		for (const global of globals.values()) {
			const normalized = global.type.replace(/\b(struct|union|enum)\s+/, "").replace(/[^A-Za-z0-9_]/g, "");
			if (normalized === name && !usages.includes(`global:${global.name}`)) usages.push(`global:${global.name}`);
		}
		return { name, kind, declaration: declaration.length > 0 ? declaration : null, usages, exists: true };
	}

	/** `GET /api/uv/rizin/type?name=…` — définition, kind et usages. */
	async rizinTypeInfo(nameParam: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (!supports(this.#engineOf(activeId), "type", "info")) {
			return apiError("unsupported-for-engine", "Type definitions are only available for rizin projects.", 422);
		}
		const name = (nameParam ?? "").trim();
		if (!C_IDENTIFIER.test(name)) return apiError("invalid-name", "A valid type name is required.", 400);
		const active = this.#rzActive();
		if (active instanceof Response) return active;
		const info = await this.#rzTypeInfo(active, name);
		return json({
			name: info.name,
			kind: info.kind,
			exists: info.exists,
			declaration: info.declaration,
			usages: info.usages,
		});
	}

	/** `td` / `t-` : création, édition (remplacement) ou suppression de type. */
	async #rzApplyType(
		active: { id: string; path: string; engine: RizinEngine },
		action: RzTypeAction,
		target: string,
		name: string,
		value: string,
	): Promise<{ ok: true; entry: Omit<RzJournalEntry, "id" | "at"> } | { ok: false; code: string; message: string; status: number }> {
		const info = await this.#rzTypeInfo(active, name);
		const state: RzTypeState = {
			name: info.name,
			kind: info.kind || "struct",
			declaration: info.declaration,
			usages: info.usages,
		};
		if (action !== "delete-type") {
			const parsed = parseRzTypeDeclaration(value);
			if (!parsed.ok) return parsed;
			if (parsed.definition.name !== name) {
				return {
					ok: false,
					code: "wrong-type",
					message: `The declaration must define exactly "${name}".`,
					status: 400,
				};
			}
		}
		const result = await applyRzTypeEdit(
			{
				command: async (command) => {
					await active.engine.command(active.id, command);
				},
				readState: async (wanted) => {
					const after = await this.#rzTypeInfo(active, wanted);
					return { exists: after.exists, kind: after.exists ? after.kind : null, declaration: after.declaration };
				},
				invalidate: () => this.#rzInvalidateLists(active.id),
				persist: () => active.engine.persist(active.id),
			},
			action,
			state,
			value,
		);
		if (!result.ok) return result;
		return {
			ok: true,
			entry: {
				action,
				target,
				label: result.label,
				before: result.before,
				after: result.after,
				commands: result.commands,
			},
		};
	}

	/** `afs` : nom + arguments de la signature ; retour ignoré (étude T7). */
	async #rzApplySignature(
		active: { id: string; path: string; engine: RizinEngine },
		target: string,
		parsed: NonNullable<ReturnType<typeof parseRzTarget>>,
		value: string,
	): Promise<{ ok: true; entry: Omit<RzJournalEntry, "id" | "at"> } | { ok: false; code: string; message: string; status: number }> {
		if (parsed.kind === "var") {
			return { ok: false, code: "unsupported-target", message: `"${target}" is not a function.`, status: 422 };
		}
		const before = await this.#rzFunctionInfo(active, parsed.address);
		if (!before.state) {
			return { ok: false, code: "not-a-function", message: `${hexAddress(parsed.address)} is not a function.`, status: 409 };
		}
		const parsedSignature = parseRzSignature(value, await this.#rzTypeIndex(active));
		if (!parsedSignature.ok) return parsedSignature;
		const at = hexAddress(parsed.address);
		const commands = [`afs ${JSON.stringify(parsedSignature.signature.prototype)} @ ${at}`];
		await active.engine.command(active.id, commands[0]!);
		if (before.state.cc) {
			commands.push(`afc ${before.state.cc} @ ${at}`);
			await active.engine.command(active.id, commands[1]!);
		}
		if (before.state.noreturn) {
			const command = `tn ${at}`;
			commands.push(command);
			await active.engine.command(active.id, command);
		}
		this.#rzInvalidateLists(active.id);
		const after = await this.#rzFunctionInfo(active, parsed.address);
		const beforeState: RzSignatureState = {
			name: before.state.name,
			cc: before.state.cc,
			noreturn: before.state.noreturn,
			params: before.state.params ?? [],
		};
		const afterState: RzSignatureState = {
			name: after.state?.name ?? "",
			cc: after.state?.cc ?? null,
			noreturn: after.state?.noreturn ?? false,
			params: after.state?.params ?? [],
		};
		if (!signatureMatches(beforeState, afterState, parsedSignature.signature)) {
			// Rollback avant persist : ancienne signature + cc/noreturn.
			const inverse: string[] = [];
			const old = before.state.signature?.replace(/;\s*$/, "").trim();
			if (old) {
				const prototype = /^[A-Za-z_][A-Za-z0-9_]*\s*\(/.test(old) ? `int ${old}` : old;
				inverse.push(`afs ${JSON.stringify(prototype)} @ ${at}`);
			}
			if (before.state.cc) inverse.push(`afc ${before.state.cc} @ ${at}`);
			if (before.state.noreturn) inverse.push(`tn ${at}`);
			for (const command of inverse) {
				await active.engine.command(active.id, command).catch(() => undefined);
			}
			this.#rzInvalidateLists(active.id);
			return {
				ok: false,
				code: "signature-not-applied",
				message: "rizin did not apply the signature (or changed cc/noreturn); the previous signature was restored.",
				status: 400,
			};
		}
		await active.engine.persist(active.id);
		return {
			ok: true,
			entry: {
				action: "signature",
				target,
				label: `Edit signature ${parsedSignature.signature.name}`,
				before: before.state.signature,
				after: parsedSignature.signature.prototype,
				commands,
			},
		};
	}

	async #rzApplyFunction(
		active: { id: string; path: string; engine: RizinEngine },
		action: RzFunctionAction,
		target: string,
		parsed: NonNullable<ReturnType<typeof parseRzTarget>>,
		value: string,
	): Promise<{ ok: true; entry: Omit<RzJournalEntry, "id" | "at"> } | { ok: false; code: string; message: string; status: number }> {
		if (parsed.kind === "var") {
			return { ok: false, code: "unsupported-target", message: `"${target}" is not a function.`, status: 422 };
		}
		const { state, ccList } = await this.#rzFunctionInfo(active, parsed.address);
		if (!state) {
			return {
				ok: false,
				code: "not-a-function",
				message: `${hexAddress(parsed.address)} is not a function.`,
				status: 409,
			};
		}
		const plan = planRzFunctionEdit(action, state, value, ccList);
		if (!plan.ok) return plan;
		for (const command of plan.commands) {
			await active.engine.command(active.id, command);
		}
		await active.engine.persist(active.id);
		this.#rzInvalidateLists(active.id);
		const after = await this.#rzFunctionInfo(active, parsed.address);
		const afterValue =
			after.state === null
				? plan.after
				: action === "set-cc"
					? `cc:${after.state.cc}`
					: `noreturn:${after.state.noreturn}`;
		return {
			ok: true,
			entry: {
				action,
				target,
				label: plan.label,
				before: plan.before,
				after: afterValue,
				commands: plan.commands,
			},
		};
	}

	/** `avga` / `avgn` / `avgt` / `avgm` / `fr` : plan pur + état relu. */
	async #rzApplyGlobal(
		active: { id: string; path: string; engine: RizinEngine },
		action: RzGlobalAction,
		target: string,
		parsed: NonNullable<ReturnType<typeof parseRzTarget>>,
		value: string,
	): Promise<{ ok: true; entry: Omit<RzJournalEntry, "id" | "at"> } | { ok: false; code: string; message: string; status: number }> {
		if (parsed.kind === "var") {
			return { ok: false, code: "unsupported-target", message: `"${target}" is not an address.`, status: 422 };
		}
		const state = await this.#rzGlobalAt(active, parsed.address);
		const result = await applyRzGlobalEdit(
			{
				command: async (command) => {
					await active.engine.command(active.id, command);
				},
				readState: () => this.#rzGlobalAt(active, parsed.address),
				invalidate: () => this.#rzInvalidateLists(active.id),
				persist: () => active.engine.persist(active.id),
				address: parsed.address,
			},
			action,
			state,
			value,
			await this.#rzTypeIndex(active),
		);
		if (!result.ok) return result;
		return {
			ok: true,
			entry: {
				action,
				target,
				label: result.label,
				before: result.before,
				after: result.after,
				commands: result.commands,
			},
		};
	}

	async #rzApplyOne(
		active: { id: string; path: string; engine: RizinEngine },
		action: "rename" | "comment" | "retype" | RzStructureAction,
		target: string,
		value: string,
	): Promise<{ ok: true; entry: Omit<RzJournalEntry, "id" | "at"> } | { ok: false; code: string; message: string; status: number }> {
		const parsed = this.#rzParseTarget(target);
		if (!parsed) {
			return { ok: false, code: "unsupported-target", message: `"${target}" is not editable with the Rizin engine.`, status: 422 };
		}
		if (action === "create-function" || action === "delete-function" || action === "undefine" || action === "define-data" || action === "define-string") {
			return this.#rzApplyStructure(active, action, target, parsed, value);
		}
		if (action === "comment") {
			if (parsed.kind === "var") {
				return { ok: false, code: "unsupported-target", message: "A variable cannot carry a comment.", status: 422 };
			}
			const address = `0x${parsed.address.toString(16)}`;
			const before = (await active.engine.command(active.id, `CC. @ ${address}`)).trim();
			if (value.length === 0) await active.engine.command(active.id, `CC- @ ${address}`);
			else await active.engine.command(active.id, `CCu ${JSON.stringify(value)} @ ${address}`);
			await active.engine.persist(active.id);
			return {
				ok: true,
				entry: { action, target, label: value.length === 0 ? `Remove comment at ${address}` : `Comment ${address}`, before: before.length > 0 ? before : null, after: value.length === 0 ? null : value },
			};
		}
		if (parsed.kind === "var") {
			const functionAddress = `0x${parsed.functionAddress.toString(16)}`;
			const variables = await this.#rzVariables(active, parsed.functionAddress);
			const current = variables.get(parsed.name);
			if (current === undefined) {
				return { ok: false, code: "unsupported-target", message: `"${parsed.name}" is not a Rizin variable of ${functionAddress}.`, status: 422 };
			}
			if (action === "retype") {
				// Prouvé : `afvt` change bien la déclaration du C
				// (`double var_b8h;`), la vérification se fait sur `afvl`.
				const canonical = await this.#rzCanonicalType(active, value);
				if (canonical === null) {
					return {
						ok: false,
						code: "invalid-type",
						message: `"${value}" is not a type known by this engine.`,
						status: 400,
					};
				}
				await active.engine.command(active.id, `afvt ${parsed.name} ${canonical} @ ${functionAddress}`);
				const after = await this.#rzVariables(active, parsed.functionAddress);
				const actual = (after.get(parsed.name) ?? "").replace(/\s+/g, "");
				if (actual !== canonical.replace(/\s+/g, "")) {
					return { ok: false, code: "type-ignored", message: "rizin ignored the variable type.", status: 409 };
				}
				await active.engine.persist(active.id);
				this.#rzInvalidateLists(active.id);
				return { ok: true, entry: { action, target, label: `Retype ${parsed.name} → ${canonical}`, before: current, after: canonical } };
			}
			await active.engine.command(active.id, `afvn ${value} ${parsed.name} @ ${functionAddress}`);
			const after = await this.#rzVariables(active, parsed.functionAddress);
			if (!after.has(value)) {
				return { ok: false, code: "rename-ignored", message: "rz-ghidra ignored the variable rename.", status: 409 };
			}
			await active.engine.persist(active.id);
			this.#rzInvalidateLists(active.id);
			return { ok: true, entry: { action, target, label: `Rename ${parsed.name} → ${value}`, before: parsed.name, after: value } };
		}
		// Fonction : rename par `afn`, retype refusé (rz-ghidra ne suit pas `afs`
		// sans réécrire le prototype entier, ce qui renommerait la fonction).
		if (action === "retype") {
			return { ok: false, code: "type-ignored", message: "rz-ghidra keeps its own function types: the change was not applied.", status: 409 };
		}
		const address = `0x${parsed.address.toString(16)}`;
		const before = await this.#rzJson<Array<Record<string, unknown>>>(active, `afij @ ${address}`);
		const previous = typeof before[0]?.name === "string" ? (before[0].name as string) : null;
		await active.engine.command(active.id, `afn ${value} @ ${address}`);
		const after = await this.#rzJson<Array<Record<string, unknown>>>(active, `afij @ ${address}`);
		const applied = typeof after[0]?.name === "string" ? (after[0].name as string) : null;
		if (applied !== value) {
			return { ok: false, code: "rename-ignored", message: "rizin ignored the function rename.", status: 409 };
		}
		await active.engine.persist(active.id);
		this.#rzNames.delete(active.id);
		this.#rzModels.delete(`${active.id}:${this.#rzGeneration.get(active.id) ?? 0}`);
		this.#rzGeneration.set(active.id, (this.#rzGeneration.get(active.id) ?? 0) + 1);
		this.#rzCache.clear();
		return {
			ok: true,
			entry: { action, target, label: `Rename ${previous ?? address} → ${value}`, before: previous, after: value },
		};
	}

	#rzEditsFile(projectId: string): string {
		return `${this.#projectsDir}/${projectId}/rizin-edits.json`;
	}

	/** Ancien format `rizin-edits.json` (avant le journal), lu pour migration. */
	#rzEdits(projectId: string): { renames: Array<{ address: string; name: string }>; comments: Array<{ address: string; text: string }> } {
		try {
			const raw = readFileSync(this.#rzEditsFile(projectId), "utf8");
			const parsed = JSON.parse(raw) as { renames?: unknown; comments?: unknown };
			return {
				renames: Array.isArray(parsed.renames) ? (parsed.renames as Array<{ address: string; name: string }>) : [],
				comments: Array.isArray(parsed.comments) ? (parsed.comments as Array<{ address: string; text: string }>) : [],
			};
		} catch {
			return { renames: [], comments: [] };
		}
	}

	#rzStoreEdits(projectId: string, edits: { renames: Array<{ address: string; name: string }>; comments: Array<{ address: string; text: string }> }): void {
		mkdirSync(`${this.#projectsDir}/${projectId}`, { recursive: true });
		writeFileSync(this.#rzEditsFile(projectId), JSON.stringify(edits, null, "\t"));
	}

	/**
	 * Rejoue le plan du journal jusqu'à `cursor` sur l'analyse courante. Les
	 * commandes viennent de `replayPlan` : identiques au démarrage et après un
	 * undo/redo, d'où l'égalité « état live == état rejoué à froid ».
	 */
	async #rzReplay(projectId: string, cursor?: number): Promise<void> {
		const journal = this.#rzJournalLoad(projectId);
		const steps = replayPlan(journal, cursor ?? journal.cursor);
		if (steps.length === 0) return;
		const engine = this.#rizinEngine();
		for (const step of steps) {
			await engine.command(projectId, step.command);
		}
		this.#rzNames.delete(projectId);
		this.#rzCache.clear();
	}

	/**
	 * Reconstruit l'analyse du projet puis rejoue le journal jusqu'au curseur.
	 * Seul chemin d'undo/redo : il garantit que l'état chaud est exactement celui
	 * d'un rejeu à froid (le retype de variable n'a pas d'inverse exact).
	 */
	async #rzRebuild(projectId: string, cursor: number): Promise<void> {
		const project = this.#store.get(projectId);
		if (!project) throw new Error(`projet ${projectId} inconnu`);
		const engine = this.#rizinEngine();
		await engine.stop(projectId);
		await engine.start(projectId, `${this.#projectsDir}/${projectId}/${project.name}`);
		this.#rzOptionsApplied.delete(projectId);
		// Les patchs vivent dans le cache d'io : un redémarrage les perd, on les
		// réapplique **avant** le rejeu du journal (ordre du contrat).
		const binaryPath = `${this.#projectsDir}/${projectId}/${project.name}`;
		for (const patch of this.#patchesOf(projectId).patches) {
			await engine.command(projectId, `wx ${patch.patched} @ ${patch.address}`);
		}
		void binaryPath;
		await this.#rzReplay(projectId, cursor);
		this.#rzBump(projectId);
	}

	/** Rejeu au curseur courant (démarrage, ouverture d'un projet). */
	async #rzReplayEdits(projectId: string): Promise<void> {
		await this.#rzReplay(projectId);
	}

	/** Génération d'édition : invalide le cache du C après rename/comment. */
	#rzGeneration = new Map<string, number>();

	#rzBump(projectId: string): void {
		const current = this.#rzGeneration.get(projectId) ?? 0;
		this.#rzGeneration.set(projectId, current + 1);
		this.#rzNames.delete(projectId);
		for (const key of [...this.#rzCache.keys()]) {
			if (key.startsWith(`${projectId}:`)) this.#rzCache.delete(key);
		}
	}

	readonly #rzNames = new Map<string, Array<{ address: number; name: string; size: number }>>();
	/** Aide rizin par préfixe (`af?`), en cache pour la vie du service. */
	readonly #rzHelpCache = new Map<string, string | null>();
	/** Modèle Rizin (fonctions, imports, exports, segments, sections, chaînes). */
	readonly #rzModels = new Map<string, RzModel>();

	/** Exécute une commande Rizin et rend son JSON (objet ou tableau). */
	async #rzJson<T>(active: { id: string; engine: RizinEngine }, command: string): Promise<T> {
		const raw = await active.engine.command(active.id, command, { expectData: true });
		const candidates = [raw.indexOf("["), raw.indexOf("{")].filter((index) => index >= 0);
		const start = candidates.length > 0 ? Math.min(...candidates) : -1;
		if (start < 0) throw new Error(`rizin did not return JSON for ${command}: ${raw.slice(0, 120)}`);
		return JSON.parse(raw.slice(start)) as T;
	}

	/**
	 * Modèle Rizin du projet actif, construit à partir des commandes du moteur
	 * et mis en cache par génération (invalidé par un renommage/commentaire).
	 */
	async #rzModel(active: { id: string; path: string; engine: RizinEngine }): Promise<RzModel> {
		const key = `${active.id}:${this.#rzGeneration.get(active.id) ?? 0}`;
		const cached = this.#rzModels.get(key);
		if (cached) return cached;
		const run = <T>(command: string): Promise<T> => this.#rzJson<T>(active, command);
		const functions = parseRizinFunctions(await run<Array<Record<string, unknown>>>("aflj"));
		const context = this.#rzContext(
			functions.map((entry) => ({ address: entry.address, name: entry.name })),
			active.path,
			active.id,
		);
		let imports = parseRizinImports(await run<Array<Record<string, unknown>>>("iij"));
		// `iij` n'a pas toujours `plt` (cas réel de `free` sur `ls`) : `isj`
		// donne l'adresse du stub pour les symboles `is_imported`.
		const symbols = await run<Array<Record<string, unknown>>>("isj");
		const stubByImport = new Map<string, number>();
		for (const entry of symbols) {
			if (entry.is_imported !== true) continue;
			const name = typeof entry.realname === "string" ? entry.realname : typeof entry.name === "string" ? entry.name.replace(/^imp\./, "") : null;
			const vaddr = typeof entry.vaddr === "number" ? entry.vaddr : null;
			if (name && vaddr !== null) stubByImport.set(name, vaddr);
		}
		imports = imports.map((entry) => ({
			...entry,
			address: entry.address ?? stubByImport.get(entry.name) ?? null,
		}));
		const rawExports = parseRizinExports(await run<Array<Record<string, unknown>>>("iEj"));
		const sections = parseRizinSections(await run<Array<Record<string, unknown>>>("iSj"));
		const rawSegments = await run<Array<Record<string, unknown>>>("iSSj");
		// ELF : uniquement les `PT_LOAD`, nommés d'après leur section principale.
		let segments = loadedSegments(rawSegments, sections, functions);
		// PE : rizin n'expose pas de `PT_LOAD`, les sections **sont** les segments.
		if (segments.length === 0) segments = segmentsFromSections(sections, functions);
		let strings = this.#readReadCache(active.id)?.strings ?? [];
		if (strings.length === 0) {
			const parsed = await run<Array<Record<string, unknown>>>("izj");
			const map = buildAddressMap(readWholeFile(active.path));
			strings = formatStrings(parsed, (address) => address, (address) => map.toFileOffset(address));
		}
		// Un export hors de notre espace (PIE sans en-têtes de sections, `sample-stripped` :
		// `iEj` rend `0x4020`) est rebasé par son offset fichier.
		const addressMap = buildAddressMap(readWholeFile(active.path));
		const lowest = segments.length > 0 ? Math.min(...segments.map((entry) => entry.start)) : addressMap.base;
		const exports = rawExports
			.map((entry) => {
				if (entry.address >= lowest) return entry;
				const rebased = addressMap.toCanonicalFromOffset(entry.paddr);
				return rebased === null ? null : { ...entry, address: rebased };
			})
			.filter((entry): entry is NonNullable<typeof entry> => entry !== null);
		const model: RzModel = { functions, imports, exports, segments, sections, strings };
		this.#rzModels.set(key, model);
		return model;
	}
	readonly #rzCache = new Map<string, string>();
	/** Symboles `isj` par projet et génération (références en ligne, V5). */
	readonly #rzSymbols = new Map<string, Map<number, string>>();
	/** Drapeaux `fl` par projet et génération (références en ligne, V5). */
	readonly #rzFlags = new Map<string, Map<number, { name: string; kind: "data" | "function" }>>();
	/** Globales typées (`avglj`), par projet + génération. */
	readonly #rzGlobalsCache = new Map<string, Map<number, { name: string; type: string }>>();
	/** Types rizin (`tj`), par projet + génération. */
	readonly #rzTypes = new Map<string, Map<string, string>>();
	/** Options décompilateur déjà appliquées au moteur courant. */
	readonly #rzOptionsApplied = new Set<string>();

	/** Taille d'une fonction (`aflj` du modèle, ou `afij`). */
	async #rzSize(active: { id: string; engine: RizinEngine }, address: number): Promise<number | null> {
		try {
			const info = await this.#rzJson<Record<string, unknown>>(active, `afij @ 0x${address.toString(16)}`);
			return typeof info.size === "number" ? info.size : null;
		} catch {
			return null;
		}
	}

	/** Fonctions d'un projet rizin (`aflj`), noms compris — mis en cache. */
	async #rzFunctions(
		projectId: string,
		engine: RizinEngine,
	): Promise<Array<{ address: number; name: string; size: number }>> {
		const cached = this.#rzNames.get(projectId);
		if (cached) return cached;
		const raw = await engine.command(projectId, "aflj", { expectData: true });
		const start = raw.indexOf("[");
		if (start < 0) throw new Error(`rizin did not return JSON for aflj: ${raw.slice(0, 120)}`);
		const parsed = JSON.parse(raw.slice(start)) as Array<{ offset: number; name: string; size?: number }>;
		const entries = parsed.map((entry) => ({
			address: entry.offset,
			name: displayName(entry.name, entry.offset) ?? entry.name,
			size: typeof entry.size === "number" ? entry.size : 0,
		}));
		this.#rzNames.set(projectId, entries);
		return entries;
	}

	/** Fichier de cache de lecture (volume du projet) : `index/*` sans le moteur. */
	#readCacheFile(projectId: string): string {
		return `${this.#projectsDir}/${projectId}/read-cache.json`;
	}

	/**
	 * Version du cache de lecture. Un cache d'une autre version est **ignoré**
	 * et reconstruit, par numéro de version du format : sans cela, un
	 * `read-cache.json` écrit par un service antérieur sert des noms Rizin
	 * (`sym.imp.puts`) que la version courante nettoie.
	 */
	static readonly READ_CACHE_FORMAT = 1;

	#readReadCache(projectId: string): {
		functions: Array<{ id: string; address: string; name: string; size?: number }>;
		strings: Array<{ address: string; fileOffset: number; section?: string; encoding: "ascii" | "utf-16le"; value: string; length: number }>;
		registers: string[];
	} | null {
		try {
			const raw = JSON.parse(readFileSync(this.#readCacheFile(projectId), "utf8")) as {
				format?: unknown;
				functions?: unknown;
				strings?: unknown;
				registers?: unknown;
			};
			// Version différente (ou absente) : cache ignoré, on reconstruit.
			if (raw.format !== UltravioletService.READ_CACHE_FORMAT) return null;
			if (!Array.isArray(raw.functions) || !Array.isArray(raw.strings)) return null;
			return {
				functions: raw.functions as Array<{ id: string; address: string; name: string; size?: number }>,
				strings: raw.strings as Array<{ address: string; fileOffset: number; section?: string; encoding: "ascii" | "utf-16le"; value: string; length: number }>,
				registers: Array.isArray(raw.registers) ? (raw.registers as string[]) : [],
			};
		} catch {
			return null;
		}
	}

	#writeReadCache(projectId: string, payload: { functions: unknown; strings: unknown; registers: string[] }): void {
		try {
			mkdirSync(`${this.#projectsDir}/${projectId}`, { recursive: true });
			writeFileSync(
				this.#readCacheFile(projectId),
				JSON.stringify({
					format: UltravioletService.READ_CACHE_FORMAT,
					...payload,
					engine: "rizin",
					at: new Date().toISOString(),
				}),
			);
		} catch {
			// cache best-effort : une lecture doit marcher sans lui.
		}
	}

	/**
	 * Préchargement d'un projet Rizin (avenant 1) : analyse complète **à
	 * l'import**, en arrière-plan dans la file, puis cache de lecture sur le
	 * volume. Le processus reste vivant : la première ouverture trouve le
	 * moteur déjà chaud (mesuré dans `docs/smoke-rizin.md`).
	 */
	/**
	 * Construit (ou reconstruit) le cache de lecture d'un projet Rizin :
	 * fonctions, chaînes, registres. Utilisé par le préchargement à l'import et
	 * par `index/*` quand le cache est absent **ou d'une autre version**.
	 */
	async #warmReadCache(
		projectId: string,
		path: string,
	): Promise<{ functions: Array<{ id: string; address: string; name: string }> } | null> {
		try {
			const engine = this.#rizinEngine();
			const entries = await this.#rzFunctions(projectId, engine);
			const raw = await engine.command(projectId, "izj", { expectData: true });
			const start = raw.indexOf("[");
			const parsed = start < 0 ? [] : (JSON.parse(raw.slice(start)) as Array<Record<string, unknown>>);
			const map = buildAddressMap(readWholeFile(path));
			const strings = formatStrings(parsed, (address) => address, (address) => map.toFileOffset(address));
			const functions = entries.map((entry) => ({
				id: functionLocation(entry.address),
				address: `0x${entry.address.toString(16)}`,
				name: entry.name,
			}));
			this.#writeReadCache(projectId, { functions, strings, registers: [...engine.registers(projectId)] });
			return { functions };
		} catch (error) {
			console.error(`[rizin] cache de lecture indisponible pour ${projectId}: ${(error as Error).message}`);
			return null;
		}
	}

	#startRizinPreload(project: Project): AnalysisHandle {
		const engine = this.#rizinEngine();
		const path = `${this.#projectsDir}/${project.id}/${project.name}`;
		let cancelled = false;
		const done = (async (): Promise<AnalysisOutcome> => {
			try {
				await engine.start(project.id, path);
				if (cancelled) return { status: "cancelled" };
				const warmed = await this.#warmReadCache(project.id, path);
				if (warmed === null) {
					return { status: "failed", error: "Rizin analysis failed: the read cache could not be built." };
				}
				if (cancelled) return { status: "cancelled" };
				return { status: "ready" };
			} catch (error) {
				return { status: "failed", error: `Rizin analysis failed: ${(error as Error).message}` };
			}
		})();
		return { pid: 0, done, cancel: () => { cancelled = true; } };
	}

	/** Contexte de noms pour la mise en forme (un seul endroit). */

	/**
	 * Résolveur des références en ligne (V5) pour un projet **rizin** : table des
	 * chaînes du modèle (`izj`, déjà en cache et **jamais relancé par fonction**),
	 * symboles de données (`isj`, mis en cache une fois par génération) et entrées
	 * de fonction.
	 */
	async #rzRefResolver(active: { id: string; path: string; engine: RizinEngine }): Promise<{
		refAt: RefResolver;
		refNames: Map<string, number>;
	}> {
		const model = await this.#rzModel(active);
		const strings = new Map<number, string>();
		for (const entry of model.strings) {
			const address = Number.parseInt(entry.address.replace(/^0x/, ""), 16);
			// `izj` échappe déjà : décoder ici, `escapeRefText` ré-échappe une fois.
			if (Number.isFinite(address)) strings.set(address, decodeRefText(entry.value));
		}
		const functions = new Map<number, string>();
		const refNames = new Map<string, number>();
		for (const entry of model.functions) {
			functions.set(entry.address, entry.name);
			refNames.set(entry.name, entry.address);
			refNames.set(`sub_${entry.address.toString(16)}`, entry.address);
		}
		// Imports : le stub PLT donne l'adresse, et `pdj` les rend `reloc.<nom>`.
		for (const entry of model.imports) {
			if (entry.address === null) continue;
			functions.set(entry.address, entry.name);
			refNames.set(entry.name, entry.address);
			refNames.set(`reloc.${entry.name}`, entry.address);
			refNames.set(`sym.imp.${entry.name}`, entry.address);
		}
		const symbols = await this.#rzSymbolNames(active);
		for (const [address, name] of symbols) {
			refNames.set(name, address);
			refNames.set(`sym.${name}`, address);
			refNames.set(`data.${address.toString(16)}`, address);
		}
		// Drapeaux : dernier recours pour un opérande symbolisé sans adresse.
		const flags = await this.#rzFlagTable(active);
		for (const [address, flag] of flags) {
			refNames.set(flag.name, address);
			refNames.set(`data.${address.toString(16)}`, address);
		}
		// Relocations (`irj`) : `[reloc.__libc_start_main]` n'a pas d'adresse dans
		// le texte, le nom de la relocation la donne.
		try {
			const raw = await active.engine.command(active.id, "irj", { expectData: true });
			const start = raw.indexOf("[");
			if (start >= 0) {
				for (const entry of JSON.parse(raw.slice(start)) as Array<Record<string, unknown>>) {
					if (typeof entry.name !== "string" || typeof entry.vaddr !== "number") continue;
					refNames.set(`reloc.${entry.name}`, entry.vaddr);
					refNames.set(entry.name, entry.vaddr);
					if (!flags.has(entry.vaddr)) flags.set(entry.vaddr, { name: entry.name, kind: "data" });
				}
			}
		} catch {
			// Sans relocations, les flags et les fonctions suffisent.
		}
		return { refAt: stringRefResolver({ strings, names: symbols, functions, flags }), refNames };
	}

	/**
	 * Drapeaux du projet (`fl`, une seule fois par génération) : c'est la seule
	 * source qui donne **le nom** d'un emplacement pointé par un opérande
	 * symbolisé (`qword data_10017c0`). `fj` ne rend rien dans ce rizin 0.9.1.
	 */
	async #rzFlagTable(active: { id: string; path: string; engine: RizinEngine }): Promise<Map<number, { name: string; kind: "data" | "function" }>> {
		const key = `${active.id}:${this.#rzGeneration.get(active.id) ?? 0}`;
		const cached = this.#rzFlags.get(key);
		if (cached) return cached;
		const flags = new Map<number, { name: string; kind: "data" | "function" }>();
		try {
			const raw = await active.engine.command(active.id, "fl", { expectData: true });
			for (const line of raw.split("\n")) {
				// `0x01000000 64 segment.ehdr` → adresse, taille, nom
				const match = /^(0x[0-9a-fA-F]+)\s+(\d+)\s+(\S+)/.exec(line.trim());
				if (!match) continue;
				const address = Number.parseInt(match[1]!.slice(2), 16);
				if (!Number.isFinite(address)) continue;
				const cleaned = cleanSymbolName(match[3]!, { nameAt: () => null, functionAt: () => null });
				// Segments et sections ne désignent pas une cible d'opérande : ce sont
				// des bornes, pas des symboles (`section..got` masquait le reloc).
				if (/^(segment|section)\./.test(match[3]!)) continue;
				const kind = /^(sym|fcn|loc|bb|method)[._]/.test(match[3]!) ? "function" : "data";
				if (!flags.has(address)) flags.set(address, { name: cleaned, kind });
			}
		} catch {
			// Sans flags, les chaînes et les fonctions restent utilisables.
		}
		this.#rzFlags.set(key, flags);
		return flags;
	}

	/** Symboles **non-importés** (`isj`), en cache par projet et génération. */
	async #rzSymbolNames(active: { id: string; path: string; engine: RizinEngine }): Promise<Map<number, string>> {
		const key = `${active.id}:${this.#rzGeneration.get(active.id) ?? 0}`;
		const cached = this.#rzSymbols.get(key);
		if (cached) return cached;
		const names = new Map<number, string>();
		try {
			const raw = await active.engine.command(active.id, "isj", { expectData: true });
			const start = raw.indexOf("[");
			if (start >= 0) {
				for (const entry of JSON.parse(raw.slice(start)) as Array<Record<string, unknown>>) {
					if (typeof entry.name !== "string" || typeof entry.vaddr !== "number") continue;
					if (entry.is_imported === true) continue;
					// `flagname` porte le nom sans préfixe ; `name` en a un (`sym.`, `obj.`…).
					const source = typeof entry.flagname === "string" ? entry.flagname : entry.name;
					names.set(entry.vaddr, source.replace(/^(sym|obj|str|loc)\./, ""));
				}
			}
		} catch {
			// Sans symboles, les chaînes et les fonctions suffisent.
		}
		this.#rzSymbols.set(key, names);
		return names;
	}

	#rzContext(entries: Array<{ address: number; name: string }>, path: string, projectId?: string): RzNameContext {
		const byAddress = new Map(entries.map((entry) => [entry.address, entry.name]));
		return {
			nameAt: (address: number) => byAddress.get(address) ?? null,
			functionAt: (address: number) => (byAddress.has(address) ? functionLocation(address) : null),
			// Registres du **profil Rizin** (`drpj` + `arj`), jamais une liste à la main.
			registers: projectId ? this.#rizinEngine().registers(projectId) : undefined,
		};
	}

	/** Arrête le moteur du projet (rizin) : appelé à la suppression/fermeture. */
	async closeProjectEngine(projectId: string): Promise<void> {
		// Ghidra : la session persistante verrouille le `.gpr`, elle part avec le projet
		// (changement de projet actif, suppression).
		if (this.#engineOf(projectId) === "ghidra") {
			// Un run en cours part avec la session : il ne peut plus aboutir.
			this.#analysisTasks.get(projectId)?.stop();
			this.#scriptRuns.abandon(projectId);
			await this.#ghidra?.closeSession(projectId);
			return;
		}
		if (this.#engineOf(projectId) !== "rizin") return;
		await this.#rizin?.stop(projectId);
		if (this.#activeProjectId === projectId) this.#activeProjectId = null;
	}

	async open(id: string): Promise<Response> {
		const project = this.#store.get(id);
		if (!project) return apiError("project-not-found", "Project not found", 404);
		if (isRemovedEngine(project)) {
			return apiError("engine-removed", ENGINE_REMOVED, 409);
		}
		if (project.status !== "ready") {
			return apiError("project-not-ready", `Project is ${project.status}; only a ready project can be opened`, 409);
		}

		// Changement de projet : le moteur du projet quitté est arrêté (un
		// processus rizin ne doit pas survivre à la fermeture de son projet).
		if (this.#activeProjectId !== id) {
			const previous = this.#activeProjectId;
			if (previous) await this.closeProjectEngine(previous);
		}
		// Projet rizin : c'est le processus rizin qui sert.
		if (this.#engineOf(id) === "rizin") {
			this.#activeProjectId = id;
			try {
				await this.#rizinEngine().start(id, `${this.#projectsDir}/${id}/${project.name}`);
				await this.#rzReplayEdits(id);
			} catch (error) {
				this.#activeProjectId = null;
				return apiError("engine-down", `The rizin engine did not start: ${(error as Error).message}`, 503);
			}
			return json({ engine: "rizin" });
		}
		// Ghidra n'a pas de daemon : le `model.json` est déjà sur le volume et
		// les routes du bloc répondent `501` (sauf `index/functions`).
		if (this.#engineOf(id) === "ghidra") {
			const ghidraProject = this.#store.get(id);
			if (!ghidraProject) return apiError("project-not-found", "Project not found", 404);
			const binaryPath = `${this.#projectsDir}/${id}/${ghidraProject.name}`;
			const engine = this.#ghidraEngine();
			if (!engine.healthSync(id, binaryPath)) {
				// Modèle absent → analyse jamais terminée (comportement d'avant),
				// sauf si le `.gpr` existe : c'est un **modèle périmé** (migration
				// de version). On déclenche alors la ré-export par réouverture
				// (`-process -noanalysis`, jamais une ré-analyse) et on attend un
				// délai borné ; au-delà, l'état d'attente est explicite et
				// réessayable, jamais un `engine-down` permanent.
				if (!engine.needsMigration(id, binaryPath)) {
					return apiError("engine-down", "The Ghidra analysis is not finished for this project.", 503);
				}
				// Réouverture (jamais une ré-analyse) : la profondeur n'a pas
				// d'effet ici, mais on la transmet pour rester cohérent.
				await engine.start(id, binaryPath, ghidraProject.analysis ?? "default");
				const migrated = await Promise.race([
					engine.completion(id),
					new Promise<false>((resolve) => setTimeout(() => resolve(false), GHIDRA_MIGRATION_WAIT_MS)),
				]);
				if (!migrated) {
					return apiError(
						"engine-restarting",
						"The Ghidra model is being re-exported for this project; retry shortly.",
						503,
					);
				}
			}
			this.#activeProjectId = id;
			// Session persistante (docs/CONTRACT-ghidra-session.md) : elle démarre à
			// l'ouverture du projet (~9 s, en tâche de fond), jamais à la première édition.
			void engine.openSession(id, binaryPath).catch((error: Error) => console.error(`[ghidra] session non démarrée pour ${id} : ${error.message}`));
			return json({ engine: "ghidra" });
		}
		return apiError("invalid-engine", "This project has no engine.", 409);
	}

	// ---------------------------------------------------------------- relais



	// -------------------------------------------------------------- lecture

	/** `GET /api/uv/index/status` */
	async indexStatus(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		// Ghidra : pas d'index de lecture différé, le modèle est déjà sur le
		// volume — `status` est donc immédiatement `ready`.
		if (this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const total = context.model.functions.length;
			// `decompiled` : avancement du C à la demande (préchauffage). La SPEC G10 (bandeau
			// « Partial results ») et la ligne « Decompiling N/M » en dépendent : noms figés.
			// G11 : `epoch` = celui du journal (`GET /edits`), `analysis` = progression d'un run relancé.
			return json({
				epoch: this.#ghidraEpochs.get(context.id) ?? 0,
				state: "ready",
				done: total,
				total,
				decompiled: decompileProgress(context.model),
				analysis: this.#analysisTasks.get(context.id)?.status() ?? IDLE_STATUS,
			});
		}

	// Le moteur retiré servait cet index ; rizin et ghidra répondent
	// directement (branches ci-dessus), donc il n'y a plus rien à construire.
	return apiError(
		"not-implemented-for-engine",
		"This route is served directly by the rizin and ghidra engines; there is no deferred index.",
		501,
	);
	}

	/** `GET /api/uv/index/functions` — immédiat, depuis le modèle. */
	async indexFunctions(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const project = this.#store.get(activeId);
			if (!project) return apiError("project-not-found", "Project not found", 404);
			try {
				const functions = await this.#ghidraEngine().functions(
					activeId,
					`${this.#projectsDir}/${activeId}/${project.name}`,
				);
				return json({ epoch: 0, engine: "ghidra", functions });
			} catch (error) {
				return apiError("engine-down", `The ghidra engine is not answering: ${(error as Error).message}`, 503);
			}
		}
		if (activeId && this.#engineOf(activeId) === "rizin") {
			// Cache de lecture (avenant 1) : `index/functions` répond sans le
			// moteur, donc sans attendre un `aaa` après un redémarrage.
			const cached = this.#readReadCache(activeId);
			if (cached) return json({ epoch: 0, engine: "rizin", functions: cached.functions });
			// Cache absent ou d'une autre version : on le reconstruit, puis on
			// sert des noms nettoyés (jamais ceux du cache périmé).
			const activeProject = this.#rzActive();
			if (!(activeProject instanceof Response)) {
				const warmed = await this.#warmReadCache(activeProject.id, activeProject.path);
				if (warmed) return json({ epoch: 0, engine: "rizin", functions: warmed.functions });
			}
			try {
				const functions = await this.#rizinEngine().functions(activeId);
				return json({ epoch: 0, engine: "rizin", functions });
			} catch (error) {
				return apiError("engine-down", `The rizin engine is not answering: ${(error as Error).message}`, 503);
			}
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** `GET /api/uv/index/imports` — immédiat, depuis le modèle. */
	async indexImports(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			return json({ epoch: 0, engine: "ghidra", imports: ghidraImports(context.model) });
		}
		if (activeId && this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const model = await this.#rzModel(active);
			return json({
				epoch: 0,
				engine: "rizin",
				imports: model.imports.map((entry) => ({ id: `/dynamic-function/${entry.name}`, name: entry.name })),
			});
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** `GET /api/uv/index/strings` — 202 tant que l'index n'est pas prêt. */
	async indexStrings(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			return json({
				epoch: 0,
				engine: "ghidra",
				strings: withRefCounts(ghidraStrings(context.model, context.map), ghidraRefCounts(context.model, context.map)),
			});
		}
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		// Projet Rizin : `izj`, au format du contrat (`rizin-4`).
		if (this.#engineOf(activeId) === "rizin") {
			const cached = this.#readReadCache(activeId);
			if (cached) {
				const active = this.#rzActive();
				if (active instanceof Response) return json({ epoch: 0, engine: "rizin", strings: cached.strings });
				return json({
					epoch: 0,
					engine: "rizin",
					strings: withRefCounts(cached.strings as StringEntry[], await this.#rzStringRefCounts(active)),
				});
			}
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const raw = await active.engine.command(active.id, "izj", { expectData: true });
			const start = raw.indexOf("[");
			if (start < 0) return apiError("engine-down", `rizin did not return JSON for izj: ${raw.slice(0, 120)}`, 503);
			const map = buildAddressMap(readWholeFile(active.path));
			// Les adresses sortent déjà dans notre espace (`-B`) : seule la
			// conversion vers l'offset fichier passe par l'adaptateur.
			const strings = formatStrings(
				JSON.parse(raw.slice(start)) as Array<Record<string, unknown>>,
				(address) => address,
				(address) => map.toFileOffset(address),
			);
			return json({ epoch: 0, engine: "rizin", strings: withRefCounts(strings, await this.#rzStringRefCounts(active)) });
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/**
	 * Un seul `axlj` par génération d'édition, mis en cache (jamais un `axtj` par
	 * chaîne). La liste n'attend pas plus de 1,5 s : sans comptes, pas de `refs`.
	 */
	readonly #rzRefCounts: RefCountCache;

	#rzStringRefCounts(active: { id: string; engine: RizinEngine }) {
		return this.#rzRefCounts.get(
			active.id,
			this.#rzGeneration.get(active.id) ?? 0,
			async () => countRizinRefs(await this.#rzJson<Array<Record<string, unknown>>>(active, "axlj")),
			1500,
		);
	}

	/** Projet actif et chemin de son binaire, ou une réponse d'erreur. */
	#activeBinary(): { id: string; project: Project; path: string } | Response {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const project = this.#store.get(activeId);
		if (!project) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const path = join(this.#projectsDir, activeId, project.name);
		if (!existsSync(path)) return apiError("binary-missing", "The project binary is missing on disk.", 404);
		return { id: activeId, project, path };
	}

	// ------------------------------------------------------------- émulation

	/**
	 * `uv emu …` : chaque verbe passe par **les mêmes** méthodes que les routes
	 * (`/api/uv/emu/*`), donc par le démon — rien n'est exécuté à côté.
	 */
	async #emuCommandBar(
		activeId: string,
		line: string,
		command: Extract<Command, { kind: "emu" }>,
	): Promise<Response> {
		const effects = { reload: false, functionsChanged: false, navigate: null, navigateAddress: null };
		const done = (output: string, extra: Record<string, unknown> = {}): Response =>
			json({ ok: true, command: line, output, effects, ...extra });

		if (command.action === "start") {
			const response = await this.emuStartBody(command.stdin === undefined ? {} : { stdin: command.stdin });
			const payload = (await response.json()) as { state?: { pc: string; pcSymbol?: string | null } };
			if (!response.ok || !payload.state) return response;
			const symbol = payload.state.pcSymbol ? ` (${payload.state.pcSymbol})` : "";
			return done(`paused at ${payload.state.pc}${symbol}`);
		}

		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const session = active.session;
		try {
			switch (command.action) {
				case "step": {
					const reply = await session.command({ cmd: "step", count: command.count ?? 1 });
					const state = (await this.#emuEnrich(activeId, reply.state as EmuState)) as EmuState;
					const symbol = state.pcSymbol ? ` (${state.pcSymbol})` : "";
					return done(`${state.pc}${symbol}`);
				}
				case "cont": {
					const state = await session.continueAsync();
					return done(`running from ${state.pc}`);
				}
				case "bp": {
					const reply = await session.command({
						cmd: "bpSet",
						address: command.target,
						...(command.condition ? { condition: command.condition } : {}),
					});
					return done(`breakpoint ${command.target}${command.condition ? ` if ${command.condition}` : ""}`, {
						breakpoints: reply.breakpoints ?? [],
					});
				}
				case "bc": {
					const reply = await session.command({ cmd: "bpDel", address: command.target });
					return done(`breakpoint ${command.target} removed`, { breakpoints: reply.breakpoints ?? [] });
				}
				case "regs": {
					const state = session.state;
					const lines = Object.entries(state.regs).map(([name, value]) => `${name.padEnd(5)} ${value}`);
					lines.push(`flags ${Object.entries(state.flags).map(([name, value]) => `${name}=${value}`).join(" ")}`);
					return done(lines.join("\n"));
				}
				case "set": {
					const raw = command.value ?? "0";
					const parsedValue = parseValue(command.register ?? "", raw);
					if (!parsedValue.ok) return apiError("emu_bad_value", parsedValue.message, 400);
					await session.command({ cmd: "regSet", name: command.register, value: parsedValue.value });
					return done(`${command.register} = ${raw}`);
				}
				case "x": {
					const count = command.count ?? 8;
					const address = Number.parseInt((command.target ?? "0x0").replace(/^0x/i, ""), 16);
					if (!Number.isFinite(address)) return apiError("invalid-command", "An address is required.", 400);
					const reply = await session.command({ cmd: "memRead", address: command.target, size: count * 8 });
					const bytes = Buffer.from(String(reply.bytes ?? ""), "base64");
					const lines: string[] = [];
					for (let index = 0; index + 8 <= bytes.length; index += 8) {
						const value = bytes.readBigUInt64LE(index);
						lines.push(`0x${(address + index).toString(16)}  0x${value.toString(16)}`);
					}
					return done(lines.join("\n"));
				}
				case "stop": {
					const stopped = await this.emu().stop(activeId);
					return done(stopped ? "session stopped" : "no session");
				}
				default:
					return apiError("invalid-command", "Unknown emulation verb.", 400);
			}
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** Gestionnaire de sessions, créé à la première utilisation. */
	emu(): EmuManager {
		if (!this.#emu) {
			this.#emu = new EmuManager({
				emuDir: this.#emuDir,
				...(this.#emuOptions?.python ? { python: this.#emuOptions.python } : {}),
				...(this.#emuOptions?.daemon ? { daemon: this.#emuOptions.daemon } : {}),
				...(this.#emuOptions?.rootfs ? { rootfs: this.#emuOptions.rootfs } : {}),
				...(this.#emuOptions?.commandTimeoutMs ? { commandTimeoutMs: this.#emuOptions.commandTimeoutMs } : {}),
				...(this.#emuOptions?.stateTimeoutMs ? { stateTimeoutMs: this.#emuOptions.stateTimeoutMs } : {}),
				...(this.#emuOptions?.maxSessions ? { maxSessions: this.#emuOptions.maxSessions } : {}),
			});
		}
		return this.#emu;
	}

	/** Arrête toutes les sessions (arrêt du service, changement de projet). */
	async stopEmulation(): Promise<void> {
		await this.#emu?.stopAll();
	}

	/** Index de noms de l'émulation, dans la forme uniforme `EmuSymbol[]`. */
	async #emuSymbolTable(projectId: string): Promise<EmuSymbol[]> {
		if (this.#emuSymbolsOverride) return this.#emuSymbolsOverride(projectId);
		const engine = this.#engineOf(projectId);
		if (engine === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return [];
			const model = await this.#rzModel(active);
			return symbolsFromRizin(model.functions);
		}
		if (engine === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return [];
			return symbolsFromGhidra(context.model.functions, (address) => context.map.toCanonical(address));
		}
		return [];
	}

	/** Ajoute `pcSymbol` à un état et `symbol` aux entrées de pile. */
	async #emuEnrich(projectId: string, state: EmuState): Promise<EmuState> {
		const symbols = await this.#emuSymbolTable(projectId);
		const parsed = Number.parseInt(state.pc.replace(/^0x/i, ""), 16);
		const session = this.emu().session(projectId);
		return {
			...state,
			pcSymbol: Number.isFinite(parsed) ? pcSymbolFor(symbols, parsed) : null,
			// binaire émulé ≠ binaire patché actuel : l'interface propose de relancer
			patchesStale: session ? session.patchSignature !== patchSignature(this.#patchesOf(projectId).patches) : false,
		};
	}

	#emuError(error: unknown): Response {
		if (error instanceof EmuError) {
			const status = error.status >= 400 && error.status <= 599 ? error.status : 409;
			return apiError(error.code, error.message, status);
		}
		return apiError("emu_fault", error instanceof Error ? error.message : String(error), 500);
	}

	/** Session active du projet courant, ou la réponse d'erreur du contrat. */
	#emuSession(): { id: string; session: EmuSession } | Response {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const session = this.emu().session(activeId);
		if (!session) return apiError("emu_not_running", "No emulation session is running for this project.", 409);
		return { id: activeId, session };
	}

	async #emuBody(request: Request): Promise<Record<string, unknown> | Response> {
		try {
			const body = (await request.json()) as unknown;
			if (typeof body !== "object" || body === null) {
				return apiError("invalid-request", "The body must be a JSON object.", 400);
			}
			return body as Record<string, unknown>;
		} catch {
			return apiError("invalid-request", "The body must be a JSON object.", 400);
		}
	}

	/** `POST /api/uv/emu/start` — charge le binaire **patché** et s'arrête à l'entrée. */
	async emuStart(request: Request): Promise<Response> {
		const body = (await this.#emuBody(request)) as Record<string, unknown> | Response;
		if (body instanceof Response) return body;
		return this.emuStartBody(body);
	}

	/** Démarrage, sans `Request` : partagé par la route et par `uv emu start`. */
	async emuStartBody(body: Record<string, unknown>): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const project = this.#store.get(activeId);
		if (!project) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		// G5 : Qiling n'émule que de l'x86 ; la table des capacités le dit, le refus la consulte.
		if (!supports(this.#engineOf(activeId), "emulator", "debug", this.#projectLanguage(activeId))) {
			return apiError(
				"unsupported-for-engine",
				"The emulator only supports x86 programs; this project uses another processor.",
				422,
			);
		}
		const binaryPath = join(this.#projectsDir, activeId, basename(project.name));
		if (!existsSync(binaryPath)) {
			return apiError("binary-missing", "The project binary is missing on disk.", 404);
		}
		// `stdinMode` : `tty` (défaut, une ligne par `read`) ou `pipe`.
		const stdinMode = body.stdinMode === undefined ? "tty" : String(body.stdinMode).toLowerCase();
		if (stdinMode !== "tty" && stdinMode !== "pipe") {
			return apiError("emu_bad_value", 'stdinMode must be "tty" or "pipe".', 400);
		}

		const binary = readFileSync(binaryPath);
		const patches = this.#patchesOf(activeId).patches;
		try {
			const session = await this.emu().start({
				projectId: activeId,
				projectName: basename(project.name),
				binary,
				patches,
				...(typeof body.stdin === "string" ? { stdin: body.stdin } : {}),
				stdinMode,
				...(Array.isArray(body.argv) ? { argv: body.argv.map(String) } : {}),
				...(body.env && typeof body.env === "object" ? { env: body.env as Record<string, string> } : {}),
				...(body.mode === "function" ? { mode: "function" as const } : { mode: "process" as const }),
				...(typeof body.entry === "string" ? { entry: body.entry } : {}),
				// Les arguments sont **des objets** `{type, value}` : surtout pas
				// `map(String)`, qui en ferait « [object Object] ».
				...(Array.isArray(body.args) ? { args: body.args } : {}),
			});
			return json({ state: await this.#emuEnrich(activeId, session.state) });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `POST /api/uv/emu/stop` — `quit`, kill du groupe, dossier supprimé. */
	async emuStop(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const stopped = await this.emu().stop(activeId);
		return json({ ok: true, stopped });
	}

	/** `GET /api/uv/emu/state?after=` — long-poll (25 s, réglable). */
	async emuState(url: URL): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const raw = url.searchParams.get("after");
		const after = raw === null ? -1 : Number.parseInt(raw, 10);
		if (Number.isNaN(after)) return apiError("invalid-request", "\"after\" must be an integer.", 400);
		const state = await active.session.waitForState(after);
		return json({ state: await this.#emuEnrich(active.id, state) });
	}

	/** Commande synchrone du contrat (`step`, `regSet`, `bpSet`, …). */
	async emuCommand(request: Request, command: string): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const body = (await this.#emuBody(request)) as Record<string, unknown> | Response;
		if (body instanceof Response) return body;
		try {
			const reply = await active.session.command({ cmd: command, ...body });
			const state = reply.state as EmuState | undefined;
			return json({
				...(reply.breakpoints ? { breakpoints: reply.breakpoints } : {}),
				...(reply.watchpoints ? { watchpoints: reply.watchpoints } : {}),
				...(typeof reply.written === "number" ? { written: reply.written } : {}),
				...(reply.bytes ? { address: reply.address, bytes: reply.bytes } : {}),
				...(state ? { state: await this.#emuEnrich(active.id, state) } : { ok: true }),
			});
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `POST /api/uv/emu/continue` — asynchrone : la réponse dit `running`. */
	async emuContinue(request: Request): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		let body: Record<string, unknown> = {};
		const parsed = await this.#emuBody(request);
		if (!(parsed instanceof Response)) body = parsed;
		try {
			const state = await active.session.continueAsync(
				typeof body.limit === "number" ? { limit: body.limit } : {},
			);
			return json({ state: await this.#emuEnrich(active.id, state) });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/**
	 * `POST /api/uv/emu/registers {name, value}` — un drapeau n'accepte que
	 * 0/1 (`0`, `1`, `0x0`, `0x1`, `true`, `false`) ; toute autre valeur est
	 * `emu_bad_value` (400), jamais un échec silencieux.
	 */
	async emuRegister(request: Request): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const body = (await this.#emuBody(request)) as Record<string, unknown> | Response;
		if (body instanceof Response) return body;
		if (typeof body.name !== "string" || body.name === "") {
			return apiError("emu_bad_value", "A register name is required.", 400);
		}
		const parsed = parseValue(body.name, body.value);
		if (!parsed.ok) return apiError("emu_bad_value", parsed.message, 400);
		try {
			const reply = await active.session.command({ cmd: "regSet", name: body.name, value: parsed.value });
			const state = reply.state as EmuState | undefined;
			return json({ ...(state ? { state: await this.#emuEnrich(active.id, state) } : { ok: true }) });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `POST /api/uv/emu/run-to` : `address` en corps. */
	async emuRunTo(request: Request): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const body = (await this.#emuBody(request)) as Record<string, unknown> | Response;
		if (body instanceof Response) return body;
		if (typeof body.address !== "string") return apiError("emu_bad_address", "An address is required.", 400);
		try {
			const reply = await active.session.command({ cmd: "runTo", address: body.address });
			const state = reply.state as EmuState;
			return json({ state: await this.#emuEnrich(active.id, state) });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `GET /api/uv/emu/breakpoints` et `DELETE …/breakpoints/<address>`. */
	async emuBreakpoints(): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		try {
			const reply = await active.session.command({ cmd: "bpList" });
			return json({ breakpoints: reply.breakpoints ?? [] });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	async emuBreakpointDelete(address: string): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		try {
			const reply = await active.session.command({ cmd: "bpDel", address });
			return json({ breakpoints: reply.breakpoints ?? [] });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/**
	 * `POST /api/uv/emu/watchpoints {address, size, access}` — même validation
	 * que le démon : `access` vaut `r`, `w` ou `rw`, `size` est un entier > 0.
	 */
	async emuWatchSet(request: Request): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const body = (await this.#emuBody(request)) as Record<string, unknown> | Response;
		if (body instanceof Response) return body;
		if (typeof body.address !== "string" || body.address === "") {
			return apiError("emu_bad_address", "An address is required.", 400);
		}
		const size = typeof body.size === "number" ? body.size : Number.parseInt(String(body.size ?? "8"), 10);
		if (!Number.isInteger(size) || size <= 0) {
			return apiError("emu_bad_address", "A watchpoint size must be a positive integer.", 400);
		}
		const access = String(body.access ?? "w").toLowerCase();
		if (access !== "r" && access !== "w" && access !== "rw") {
			return apiError("emu_bad_value", 'A watchpoint access is "r", "w" or "rw".', 400);
		}
		try {
			const reply = await active.session.command({ cmd: "watchSet", address: body.address, size, access });
			const state = reply.state as EmuState | undefined;
			return json({
				watchpoints: reply.watchpoints ?? [],
				...(state ? { state: await this.#emuEnrich(active.id, state) } : {}),
			});
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `GET /api/uv/emu/watchpoints` → `{watchpoints: [{address, size, access}]}`. */
	async emuWatchpoints(): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		try {
			const reply = await active.session.command({ cmd: "watchList" });
			return json({ watchpoints: reply.watchpoints ?? [] });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	async emuWatchpointDelete(address: string): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		try {
			const reply = await active.session.command({ cmd: "watchDel", address });
			return json({ watchpoints: reply.watchpoints ?? [] });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `GET /api/uv/emu/memory?address=&size=` — lecture bornée. */
	async emuMemoryRead(url: URL): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const address = url.searchParams.get("address");
		const size = Number.parseInt(url.searchParams.get("size") ?? "16", 10);
		if (!address) return apiError("emu_bad_address", "An address is required.", 400);
		if (!Number.isFinite(size) || size <= 0 || size > 65536) {
			return apiError("emu_bad_address", "Size must be between 1 and 65536.", 400);
		}
		try {
			const reply = await active.session.command({ cmd: "memRead", address, size });
			const bytes = String(reply.bytes ?? "");
			// `bytes` reste en base64 (forme du démon), `hex` est ajouté pour les
			// clients qui n'ont pas à décoder — même convention que les patchs.
			return json({
				address: reply.address ?? address,
				bytes,
				hex: Buffer.from(bytes, "base64").toString("hex"),
			});
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/**
	 * `POST /api/uv/emu/stdin {text}` — le texte est encodé en base64 pour le
	 * démon (`stdinWrite {b64}`). Sans cela, `body.text` partait tel quel et le
	 * démon n'écrivait rien (`written: 0`).
	 */
	async emuStdin(request: Request): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const body = (await this.#emuBody(request)) as Record<string, unknown> | Response;
		if (body instanceof Response) return body;
		const text = typeof body.text === "string" ? body.text : "";
		if (typeof body.text !== "string") {
			return apiError("emu_bad_value", "A `text` string is required.", 400);
		}
		try {
			const reply = await active.session.command({
				cmd: "stdinWrite",
				b64: Buffer.from(text, "utf8").toString("base64"),
			});
			const state = reply.state as EmuState | undefined;
			return json({
				...(typeof reply.written === "number" ? { written: reply.written } : {}),
				...(state ? { state: await this.#emuEnrich(active.id, state) } : { ok: true }),
			});
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `GET /api/uv/emu/stack?count=` — entrées enrichies de `symbol`. */
	async emuStack(url: URL): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const count = Number.parseInt(url.searchParams.get("count") ?? "32", 10);
		try {
			const reply = await active.session.command({ cmd: "stack", count: Number.isFinite(count) ? count : 32 });
			const symbols = await this.#emuSymbolTable(active.id);
			const entries = ((reply.entries ?? []) as Array<{ address: string; value: string }>).map((entry) => {
				const value = Number.parseInt(entry.value.replace(/^0x/i, ""), 16);
				return {
					...entry,
					symbol: Number.isFinite(value) ? pointerSymbol(symbols, value) : null,
				};
			});
			return json({ sp: reply.sp, entries });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `GET /api/uv/emu/maps`, `/output`, `/events`, `/coverage`. */
	async emuSimple(command: "maps" | "coverage", argument?: string): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		try {
			const reply = await active.session.command({ cmd: command });
			if (command === "maps") return json({ regions: reply.regions ?? [] });
			return json({
				addresses: reply.addresses ?? [],
				limit: reply.limit ?? 200000,
				truncated: reply.truncated === true,
			});
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `POST /api/uv/emu/trace {on}` — active/désactive la trace. */
	async emuTrace(request: Request): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const body = (await this.#emuBody(request)) as Record<string, unknown> | Response;
		if (body instanceof Response) return body;
		try {
			const reply = await active.session.command({ cmd: "trace", on: body.on === true });
			return json({ on: reply.on, lines: reply.lines ?? 0, limit: reply.limit ?? 1_000_000 });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `GET /api/uv/emu/trace.csv` — `address,instruction,changed` (E5). */
	async emuTraceCsv(): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		try {
			const reply = await active.session.command({ cmd: "traceLines", after: 0 });
			const rows = (reply.rows ?? []) as Array<{ address: string; instruction?: string; changed: string[] }>;
			const lines = ["address,instruction,changed"];
			for (const row of rows) {
				// L'instruction vient du démon (capstone sur la mémoire émulée) ;
				// on l'échappe pour ne pas casser le CSV.
				const instruction = (row.instruction ?? "").replace(/"/g, '""').replace(/,/g, "\u002c");
				const changed = row.changed.join(";");
				lines.push(`"${row.address}","${instruction}","${changed}"`);
			}
			return new Response(lines.join("\n") + "\n", {
				status: 200,
				headers: { "content-type": "text/csv; charset=utf-8" },
			});
		} catch (error) {
			return this.#emuError(error);
		}
	}

	async emuChunks(kind: "output" | "events", url: URL): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const after = Number.parseInt(url.searchParams.get("after") ?? "0", 10);
		try {
			const reply = await active.session.command({ cmd: kind, after: Number.isFinite(after) ? after : 0 });
			return kind === "output" ? json({ chunks: reply.chunks ?? [] }) : json({ events: reply.events ?? [] });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/** `POST /api/uv/emu/snapshots` et `POST /api/uv/emu/snapshots/<nom>/restore`. */
	async emuSnapshot(request: Request, name?: string): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		let snapshot = name;
		if (!snapshot) {
			const body = await this.#emuBody(request);
			if (!(body instanceof Response) && typeof body.name === "string") snapshot = body.name;
		}
		try {
			const reply = await active.session.command({ cmd: "snapshot", ...(snapshot ? { name: snapshot } : {}) });
			return json({ ok: true, snapshot: reply.snapshot ?? snapshot ?? "default" });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	async emuRestore(name: string): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		try {
			const reply = await active.session.command({ cmd: "restore", name });
			const state = reply.state as EmuState | undefined;
			return json({ ...(state ? { state: await this.#emuEnrich(active.id, state) } : {}), ok: true });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	/**
	 * `POST /api/uv/emu/to-patch {address, size}` : la mémoire émulée devient un
	 * patch du projet, par la **couche de patchs existante** (`mergePatch`).
	 */
	async emuToPatch(request: Request): Promise<Response> {
		const active = this.#emuSession();
		if (active instanceof Response) return active;
		const body = (await this.#emuBody(request)) as Record<string, unknown> | Response;
		if (body instanceof Response) return body;
		if (typeof body.address !== "string") return apiError("emu_bad_address", "An address is required.", 400);
		const size = typeof body.size === "number" ? body.size : Number.parseInt(String(body.size ?? "1"), 10);
		if (!Number.isFinite(size) || size <= 0 || size > MAX_PATCH_BYTES) {
			return apiError("emu_bad_address", `Size must be between 1 and ${MAX_PATCH_BYTES}.`, 400);
		}
		try {
			const reply = await active.session.command({ cmd: "memRead", address: body.address, size });
			const bytes = Uint8Array.from(Buffer.from(String(reply.bytes ?? ""), "base64"));
			const project = this.#store.get(active.id);
			if (!project) return apiError("no-active-project", "No project is open. Open a project first.", 409);
			const binaryPath = join(this.#projectsDir, active.id, basename(project.name));
			if (!existsSync(binaryPath)) {
				return apiError("binary-missing", "The project binary is missing on disk.", 404);
			}
			const file = new Uint8Array(readFileSync(binaryPath));
			const address = Number.parseInt(body.address.replace(/^0x/i, ""), 16);
			const map = this.#addressMapOf(active.id, binaryPath, file);
			const offset = map.toFileOffset(address);
			if (offset === null || offset < 0 || offset + size > file.length) {
				return apiError("unmapped-address", `Address ${body.address} is not mapped in the file.`, 404);
			}
			const existing = this.#patchesOf(active.id);
			const merged = mergePatch(file, existing.patches, {
				offset,
				bytes,
				address,
				kind: "manual",
				source: "emu",
			});
			if (merged.patch) writePatchFile(this.#patchPath(active.id), { format: 1, patches: merged.patches });
			return json({ patch: merged.patch, patches: merged.patches });
		} catch (error) {
			return this.#emuError(error);
		}
	}

	// ---------------------------------------------------------------- patchs

	#patchPath(projectId: string): string {
		return `${this.#projectsDir}/${projectId}/patches.json`;
	}

	/** Patchs du projet (liste vide si le fichier n'existe pas). */
	#patchesOf(projectId: string): PatchFile {
		return readPatchFile(this.#patchPath(projectId));
	}

	/** Patchs du projet, triés par offset. */
	#patchView(projectId: string): { patches: Patch[] } {
		const file = this.#patchesOf(projectId);
		return {
			patches: [...file.patches].sort((left, right) => left.offset - right.offset),
		};
	}

	/**
	 * Nombre de fonctions du projet, pour `effects.functionsChanged` : un patch
	 * d'octets ne change pas l'analyse, donc ce champ doit valoir `false` — il
	 * valait `true` en dur, ce que la revue de P1 a relevé.
	 */
	async #functionCount(activeId: string): Promise<number | null> {
		const engine = this.#engineOf(activeId);
		if (engine === "ghidra") {
			const context = await this.#ghidraContext();
			return context instanceof Response ? null : context.model.functions.length;
		}
		if (engine === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return null;
			try {
				const model = await this.#rzModel(active);
				return model.functions.length;
			} catch {
				return null;
			}
		}
		return null;
	}

	/** `GET /api/uv/patches`. */
	async patches(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		return json(this.#patchView(activeId));
	}

	/**
	 * Traduit un corps de `POST /patches` en octets concrets, avec l'offset de
	 * fichier, les instructions recouvertes et le complément en NOP.
	 */
	async #planPatch(
		activeId: string,
		body: Record<string, unknown>,
	): Promise<
		| { offset: number; address: number; bytes: Uint8Array; original: Uint8Array; kind: PatchKind; source: string; overwritten: string[] }
		| { code: string; message: string; status: number }
	> {
		const project = this.#store.get(activeId);
		if (!project) return { code: "no-active-project", message: "No project is open.", status: 409 };
		const path = join(this.#projectsDir, activeId, project.name);
		const addressParam = body.address;
		if (typeof addressParam !== "string" || !/^0x[0-9a-fA-F]+$/.test(addressParam)) {
			return { code: "invalid-request", message: "`address` must look like 0x10017c0.", status: 400 };
		}
		const address = Number.parseInt(addressParam.slice(2), 16);
		const file = readWholeFile(path);
		const offset = this.#addressMapOf(activeId, path, file).toFileOffset(address);
		if (offset === null) {
			return { code: "unmapped-address", message: `no file bytes are mapped at ${addressParam}.`, status: 404 };
		}
		const kind = body.kind;
		if (kind !== "bytes" && kind !== "asm" && kind !== "nop" && kind !== "invert") {
			return { code: "invalid-request", message: '`kind` must be "bytes", "asm", "nop" or "invert".', status: 400 };
		}
		const linear = this.#linearDisassembler(activeId);
		let bytes: Uint8Array;
		let overwritten: string[] = [];
		let source = "";
		if (kind === "bytes") {
			const parsed = parseHexBytes(typeof body.bytes === "string" ? body.bytes : "");
			if (parsed === null) {
				return { code: "invalid-bytes", message: "bytes must be an even-length hex string (1 to 4096 bytes).", status: 400 };
			}
			bytes = parsed;
			source = typeof body.bytes === "string" ? body.bytes : "";
			overwritten = (await this.#patchInstructions(linear, activeId, path, address, bytes.length)).map((entry) => entry.text);
		} else if (kind === "asm") {
			const text = typeof body.asm === "string" ? body.asm.trim() : "";
			if (text === "") return { code: "invalid-request", message: "`asm` is required.", status: 400 };
			if (typeof linear.assemble !== "function") {
				return { code: "unsupported-for-engine", message: "The assembler is not available.", status: 503 };
			}
			const assembled = await linear.assemble(activeId, path, address, text);
			if (!assembled.ok) return { code: "assemble-failed", message: assembled.message, status: 400 };
			if (assembled.bytes.length > MAX_PATCH_BYTES) {
				return { code: "invalid-bytes", message: "assembled bytes exceed 4096.", status: 400 };
			}
			// P0.1 : `pa` encode au plus court, donc le patch est presque toujours
			// plus court que l'instruction recouverte — on complète en NOP jusqu'à
			// la fin de la **dernière** instruction recouverte.
			const covered = await this.#patchInstructions(linear, activeId, path, address, assembled.bytes.length);
			const coveredSize = covered.reduce((total, entry) => total + entry.size, 0);
			const padded = new Uint8Array(Math.max(assembled.bytes.length, coveredSize));
			padded.set(assembled.bytes, 0);
			for (let index = assembled.bytes.length; index < padded.length; index++) padded[index] = 0x90;
			bytes = padded;
			source = text;
			overwritten = covered.map((entry) => entry.text);
		} else if (kind === "nop") {
			const count = typeof body.count === "number" ? body.count : 1;
			if (!Number.isInteger(count) || count < 1 || count > 16) {
				return { code: "invalid-request", message: "`count` must be an integer between 1 and 16.", status: 400 };
			}
			const covered = (await this.#patchInstructions(linear, activeId, path, address, Number.MAX_SAFE_INTEGER)).slice(0, count);
			const size = covered.reduce((total, entry) => total + entry.size, 0);
			if (size === 0) return { code: "unmapped-address", message: `no instruction at ${addressParam}.`, status: 404 };
			bytes = new Uint8Array(size).fill(0x90);
			source = "nop";
			overwritten = covered.map((entry) => entry.text);
		} else {
			const covered = (await this.#patchInstructions(linear, activeId, path, address, 1)).slice(0, 1);
			if (covered.length === 0) return { code: "unmapped-address", message: `no instruction at ${addressParam}.`, status: 404 };
			const size = covered[0]!.size;
			const inverted = invertJcc(file.slice(offset, offset + size));
			if (inverted === null) {
				return { code: "not-a-jump", message: `${covered[0]!.text} is not a conditional jump.`, status: 400 };
			}
			bytes = inverted;
			source = "invert";
			overwritten = [covered[0]!.text];
		}
		if (bytes.length === 0) return { code: "invalid-bytes", message: "empty patch.", status: 400 };
		if (offset + bytes.length > file.length) {
			return { code: "invalid-bytes", message: "the patch runs past the end of the file.", status: 400 };
		}
		return { offset, address, bytes, original: file.slice(offset, offset + bytes.length), kind, source, overwritten };
	}

	/** Instructions couvertes par une plage (pour `overwritten`). */
	async #patchInstructions(
		linear: Partial<LinearDisassembler> & Pick<LinearDisassembler, "lines">,
		projectId: string,
		path: string,
		address: number,
		minBytes: number,
	): Promise<Array<{ address: number; size: number; text: string }>> {
		if (typeof linear.instructionsAt !== "function") return [];
		// Le listing linéaire peut ne pas être disponible (pas de rizin, cache
		// absent) : `overwritten` est alors vide, mais le patch reste possible.
		try {
			return await linear.instructionsAt(projectId, path, address, minBytes);
		} catch {
			return [];
		}
	}

	/**
	 * Applique des octets dans le programme Ghidra (`ApplyEdit.java`,
	 * action `patch-bytes`), puis ré-exporte le modèle — coût mesuré ~10 s
	 * (P0.3). Échec du script → `409 edit-not-applied`, **sans** toucher au
	 * store.
	 */
	async #ghidraPatch(activeId: string, address: string, hex: string): Promise<Response | null> {
		const context = await this.#ghidraContext();
		if (context instanceof Response) return context;
		const imageBase = imageBaseOf(context.model);
		if (imageBase === null) return apiError("invalid-model", "model.json has no imageBase", 500);
		const converted = toGhidraTarget(`/address/${address}`, imageBase, context.map);
		if (!converted) return apiError("unsupported-target", `The location "${address}" is not supported by the ghidra engine.`, 422);
		const result = await this.#ghidraEngine().applyEdit(activeId, context.path, {
			action: "patch-bytes",
			target: converted.target,
			value: hex,
		});
		if (!result.ok) {
			const detail = lastScriptError(result.log);
			const coded = /(invalid-bytes|invalid-address|edit-not-applied): (.+)$/.exec(detail);
			if (coded) return apiError(coded[1]!, coded[2]!, coded[1] === "edit-not-applied" ? 409 : 400);
			return apiError("edit-not-applied", `Ghidra did not apply the patch: ${detail}`, 409);
		}
		// Ré-export complet (réouverture, jamais une réanalyse) : c'est ce qui fait
		// voir les octets patchés au modèle, donc au C et aux index.
		await this.#ghidraEngine().reexport(activeId, context.path);
		this.#rzBump(activeId);
		return null;
	}

	/** Écrit le patch : moteur d'abord, puis listing linéaire, puis disque. */
	async #commitPatch(
		activeId: string,
		planned: { offset: number; address: number; bytes: Uint8Array; kind: PatchKind; source: string },
		revertOf: Patch | null,
	): Promise<Response> {
		const project = this.#store.get(activeId);
		if (!project) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const path = join(this.#projectsDir, activeId, project.name);
		const file = readWholeFile(path);
		const store = this.#patchesOf(activeId);
		const before = await this.#functionCount(activeId);
		const merged = mergePatch(file, store.patches, {
			offset: planned.offset,
			bytes: planned.bytes,
			address: planned.address,
			kind: planned.kind,
			source: planned.source,
		});
		const list = revertOf === null ? merged.patches : merged.patches.filter((entry) => entry.id !== revertOf.id);
		if (merged.patch !== null) {
			const applied = await this.#syncEngine(activeId, merged.patch.address, merged.patch.patched);
			if (applied instanceof Response) return applied;
		}
		const linear = this.#linearDisassembler(activeId);
		if (typeof linear.applyBytes === "function") {
			await linear.applyBytes(activeId, path, planned.address, Buffer.from(planned.bytes).toString("hex")).catch(() => undefined);
		}
		writePatchFile(this.#patchPath(activeId), { format: 1, patches: list });
		const view = this.#patchView(activeId);
		const after = await this.#functionCount(activeId);
		return json({
			patch: merged.patch,
			patches: view.patches,
			effects: { reload: true, functionsChanged: before !== null && after !== null && before !== after },
		});
	}

	/** `GET /api/uv/patches/export` — binaire patché, ou `.dif`. */
	async patchExport(format: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const project = this.#store.get(activeId);
		if (!project) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const path = join(this.#projectsDir, activeId, project.name);
		const { patches } = this.#patchesOf(activeId);
		if (format === "dif") {
			return new Response(toDif(project.name, patches), {
				headers: {
					"content-type": "text/plain; charset=utf-8",
					"content-disposition": `attachment; filename="${project.name}.dif"`,
				},
			});
		}
		const bytes = applyOverlay(readWholeFile(path), 0, patches);
		return new Response(bytes, {
			headers: {
				"content-type": "application/octet-stream",
				"content-disposition": `attachment; filename="${project.name}.patched"`,
			},
		});
	}

	/**
	 * `POST /api/uv/patches` — planifie puis applique. `dryRun` renvoie seulement
	 * l'aperçu, rien n'est écrit (ni disque, ni moteur).
	 */
	async patchCreate(request: Request): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		let body: unknown;
		try {
			body = await request.json();
		} catch {
			return apiError("invalid-request", "The body must be a JSON object.", 400);
		}
		if (typeof body !== "object" || body === null) return apiError("invalid-request", "The body must be a JSON object.", 400);
		const planned = await this.#planPatch(activeId, body as Record<string, unknown>);
		if ("code" in planned) return apiError(planned.code, planned.message, planned.status);
		if ((body as { dryRun?: unknown }).dryRun === true) {
			return json({
				preview: {
					address: `0x${planned.address.toString(16)}`,
					original: Buffer.from(planned.original).toString("hex"),
					patched: Buffer.from(planned.bytes).toString("hex"),
					size: planned.bytes.length,
					overwritten: planned.overwritten,
				},
			});
		}
		return this.#commitPatch(activeId, planned, null);
	}

	/** `DELETE /api/uv/patches/<id>` (un patch) ou `/patches` (tous). */
	async patchDelete(id: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const file = this.#patchesOf(activeId);
		if (id === null) {
			const before = await this.#functionCount(activeId);
			let document: Patch[] = [];
			for (const patch of file.patches) {
				const reverted = await this.#revertPatch(activeId, patch);
				if (reverted instanceof Response) return reverted;
				document = reverted.filter((entry) => entry.id !== patch.id);
			}
			const after = await this.#functionCount(activeId);
			return json({
				patches: [],
				effects: { reload: true, functionsChanged: before !== null && after !== null && before !== after },
			});
		}
		const wanted = file.patches.find((patch) => patch.id === id);
		if (!wanted) return apiError("patch-not-found", `Unknown patch "${id}".`, 404);
		const before = await this.#functionCount(activeId);
		const remaining = await this.#revertPatch(activeId, wanted);
		if (remaining instanceof Response) return remaining;
		const after = await this.#functionCount(activeId);
		return json({
			patch: wanted,
			patches: remaining,
			effects: { reload: true, functionsChanged: before !== null && after !== null && before !== after },
		});
	}


	/**
	 * Applique tous les patchs du projet au processus du listing linéaire (cache
	 * d'io). Idempotent : `wx` réécrit les mêmes octets.
	 */
	async #syncLinear(activeId: string, binaryPath: string): Promise<void> {
		const linear = this.#linearDisassembler(activeId);
		if (typeof linear.applyBytes !== "function") return;
		for (const patch of this.#patchesOf(activeId).patches) {
			await linear.applyBytes(activeId, binaryPath, Number.parseInt(patch.address, 16), patch.patched).catch(() => undefined);
		}
	}

	/** Rétablit les octets d'origine d'un patch et rend la liste restante. */
	async #revertPatch(activeId: string, patch: Patch): Promise<Patch[] | Response> {
		const project = this.#store.get(activeId);
		if (!project) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const path = join(this.#projectsDir, activeId, project.name);
		const applied = await this.#syncEngine(activeId, patch.address, patch.original);
		if (applied instanceof Response) return applied;
		const linear = this.#linearDisassembler(activeId);
		if (typeof linear.applyBytes === "function") {
			await linear.applyBytes(activeId, path, Number.parseInt(patch.address, 16), patch.original).catch(() => undefined);
		}
		const file = this.#patchesOf(activeId);
		const remaining = file.patches.filter((entry) => entry.id !== patch.id);
		writePatchFile(this.#patchPath(activeId), { format: 1, patches: remaining });
		this.#rzBump(activeId);
		return remaining;
	}

	/**
	 * Répercute des octets dans le moteur actif.
	 * rizin : `wx` puis rebuild (l'index et le redémarrage rejouent les patchs) ;
	 * ghidra : pas encore (P2).
	 */
	async #syncEngine(activeId: string, address: string, hex: string): Promise<Response | null> {
		const engine = this.#engineOf(activeId);
		if (engine === "ghidra") return this.#ghidraPatch(activeId, address, hex);
		if (engine !== "rizin") return null;
		const active = this.#rzActive();
		if (active instanceof Response) return active;
		await active.engine.command(active.id, `wx ${hex} @ ${address}`);
		const journal = this.#rzJournalLoad(activeId);
		await this.#rzRebuild(activeId, journal.cursor);
		this.#rzInvalidateLists(activeId);
		return null;
	}

	/** `GET /api/uv/binary/info` — format, sections (en-têtes), segments (modèle). */
	async binaryInfo(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const project = this.#store.get(activeId);
			if (!project) return apiError("project-not-found", "Project not found", 404);
			const bytes = readWholeFile(context.path);
			const segments = ghidraSegments(context.model, context.map);
			return json({
				name: project.name,
				size: bytes.byteLength,
				sha256: project.sha256,
				format: context.model.format ?? "unknown",
				...(context.model.language ? { language: context.model.language } : {}),
				imageBase: context.model.imageBase,
				sections: segments.map((segment) => ({
					name: segment.name,
					fileOffset: segment.fileOffset ?? 0,
					fileSize: segment.fileSize,
					address: segment.start,
					perms: segment.perms,
				})),
				segments: segments.map((segment) => ({
					address: segment.start,
					memorySize: segment.virtualSize,
					fileOffset: segment.fileOffset ?? 0,
					fileSize: segment.fileSize,
					flags: segment.perms,
				})),
			});
		}
		if (activeId && this.#engineOf(activeId) === "rizin") {
			const rzActive = this.#rzActive();
			if (rzActive instanceof Response) return rzActive;
			const model = await this.#rzModel(rzActive);
			const project = this.#store.get(activeId)!;
			const bytes = readWholeFile(rzActive.path);
			return json({
				name: project.name,
				size: bytes.byteLength,
				sha256: project.sha256,
				format: detectFormat(bytes),
				sections: model.sections.map((entry) => ({
					name: entry.name,
					fileOffset: entry.fileOffset,
					fileSize: entry.fileSize,
					...(entry.address === null ? {} : { address: `0x${entry.address.toString(16)}` }),
					perms: entry.perms,
				})),
				segments: model.segments.map((entry) => ({
					address: `0x${entry.start.toString(16)}`,
					memorySize: entry.memorySize,
					fileOffset: entry.fileOffset,
					fileSize: entry.fileSize,
					flags: entry.perms,
				})),
			});
		}
		const active = this.#activeBinary();
		if (active instanceof Response) return active;
		const bytes = readWholeFile(active.path);
		const format = detectFormat(bytes);
		const sections = parseSections(bytes);

		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/**
	 * `GET /api/uv/binary/bytes?offset&length` — lecture directe du fichier,
	 * hors de la file du moteur, tronquée à la fin du fichier.
	 */
	binaryBytes(offsetParam: string | null, lengthParam: string | null, addressParam: string | null = null): Response {
		const active = this.#activeBinary();
		if (active instanceof Response) return active;
		const size = statSync(active.path).size;
		let offset = offsetParam === null ? 0 : Number(offsetParam);
		// Ghidra (et les autres) : une **adresse** peut être donnée à la place de
		// l'offset ; on la traduit par l'`AddressMap`, la seule source d'offsets.
		if (addressParam !== null) {
			const address = parseAddress(addressParam);
			if (address === null) return apiError("invalid-range", "address must look like 0x401000.", 400);
			const mapped = this.#addressMapOf(active.id, active.path, readWholeFile(active.path)).toFileOffset(address);
			if (mapped === null) {
				return apiError("unmapped-address", `no file bytes are mapped at ${hex(address)}.`, 404);
			}
			offset = mapped;
		}
		const length = lengthParam === null ? MAX_BYTES_RANGE : Number(lengthParam);
		if (!Number.isInteger(offset) || offset < 0 || offset >= size) {
			return apiError("invalid-range", `offset must be an integer between 0 and ${size - 1}.`, 400);
		}
		if (!Number.isInteger(length) || length <= 0 || length > MAX_BYTES_RANGE) {
			return apiError("invalid-range", `length must be an integer between 1 and ${MAX_BYTES_RANGE}.`, 400);
		}
		// Le Hex et `x` voient les patchs : la couche commune superpose à la lecture,
		// le fichier n'est jamais modifié.
		const bytes = applyOverlay(readRange(active.path, offset, length), offset, this.#patchesOf(active.id).patches);
		return new Response(bytes, {
			headers: { "content-type": "application/octet-stream", "content-length": String(bytes.byteLength) },
		});
	}

	/**
	 * `GET /api/uv/binary/locate?address=0x…` ou `?offset=<n>` — correspondance
	 * adresse ↔ offset par les segments, avec section, fonction et chaîne.
	 */
	async binaryLocate(addressParam: string | null, offsetParam: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			if (addressParam === null && offsetParam === null) {
				return apiError("invalid-range", "address or offset is required.", 400);
			}
			const size = statSync(context.path).size;
			let address: number | null = null;
			let offset: number | null = null;
			if (addressParam !== null) {
				const wanted = parseAddress(addressParam);
				if (wanted === null) return apiError("invalid-range", "address must look like 0x401000.", 400);
				offset = context.map.toFileOffset(wanted);
				if (offset === null) return apiError("unmapped-address", `no file bytes are mapped at ${hex(wanted)}.`, 404);
				address = wanted;
			} else {
				const parsed = Number(offsetParam);
				if (!Number.isInteger(parsed) || parsed < 0 || parsed >= size) {
					return apiError("invalid-range", `offset must be an integer between 0 and ${size - 1}.`, 400);
				}
				offset = parsed;
				address = context.map.toCanonicalFromOffset(parsed);
			}
			const segment = address === null ? null : ghidraSegmentAt(context.model, context.map, address);
			const owner = address === null ? null : ghidraFunctionAt(context.model, context.map, address);
			const string = address === null ? null : ghidraStringAt(context.model, context.map, address);
			return json({
				offset,
				address: address === null ? null : hex(address),
				section: segment ? segment.name : null,
				function: owner ? { id: owner.id, name: owner.name } : null,
				string: string ? { address: string.address, value: string.value } : null,
			});
		}
		if (activeId && this.#engineOf(activeId) === "rizin") {
			const rzActive = this.#rzActive();
			if (rzActive instanceof Response) return rzActive;
			if (addressParam === null && offsetParam === null) {
				return apiError("invalid-range", "address or offset is required.", 400);
			}
			const model = await this.#rzModel(rzActive);
			const size = statSync(rzActive.path).size;
			let offset: number | null = null;
			let address: number | null = null;
			if (addressParam !== null) {
				const wanted = parseAddress(addressParam);
				if (wanted === null) return apiError("invalid-range", "address must look like 0x401000.", 400);
				const segment = model.segments.find((entry) => wanted >= entry.start && wanted < entry.start + entry.fileSize);
				if (!segment) return apiError("unmapped-address", `no file bytes are mapped at ${hex(wanted)}.`, 404);
				address = wanted;
				offset = segment.fileOffset + (wanted - segment.start);
			} else {
				const parsed = Number(offsetParam);
				if (!Number.isInteger(parsed) || parsed < 0 || parsed >= size) {
					return apiError("invalid-range", `offset must be an integer between 0 and ${size - 1}.`, 400);
				}
				offset = parsed;
				const segment = model.segments.find(
					(entry) => parsed >= entry.fileOffset && parsed < entry.fileOffset + entry.fileSize,
				);
				address = segment ? segment.start + (parsed - segment.fileOffset) : null;
			}
			const section = model.sections.find(
				(entry) => offset !== null && offset >= entry.fileOffset && offset < entry.fileOffset + entry.fileSize,
			);
			const owner = address === null ? null : containingFunction(model.functions, address);
			const string = address === null
				? null
				: model.strings.find((entry) => {
						const base = Number.parseInt(entry.address, 16);
						return address! >= base && address! < base + Math.max(entry.length, 1);
					}) ?? null;
			return json({
				offset,
				address: address === null ? null : hex(address),
				section: section ? section.name : null,
				function: owner ? { id: functionLocation(owner.address), name: owner.name } : null,
				string: string ? { address: string.address, value: string.value } : null,
			});
		}
		const active = this.#activeBinary();
		if (active instanceof Response) return active;
		if (addressParam === null && offsetParam === null) {
			return apiError("invalid-range", "address or offset is required.", 400);
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** `GET /api/uv/xrefs?target=<location>` */
	async xrefs(target: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (!target) return apiError("invalid-target", "The `target` query parameter is required.", 400);
		// Projet Ghidra : appelants calculés depuis `model.calls` / `model.xrefs`
		// (bloc C), adresses déjà rebasées par le modèle.
		if (this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			if (target.startsWith("/string/")) {
				const address = parseAddress(target.slice("/string/".length));
				if (address === null) return apiError("invalid-target", "target must be /string/<address>", 400);
				return json({
					epoch: 0,
					engine: "ghidra",
					target,
					callers: ghidraStringUses(context.model, context.map, address),
				});
			}
			if (target.startsWith("/dynamic-function/")) {
				// Les imports n'ont pas de site d'appel modèle chez Ghidra.
				return json({ epoch: 0, engine: "ghidra", target, callers: [] });
			}
			const address = functionAddress(target);
			if (address === null) {
				return apiError("invalid-target", "target must be a /function/<address> location.", 400);
			}
			return json({ epoch: 0, engine: "ghidra", target, callers: ghidraCallers(context.model, context.map, address) });
		}
		// Projet Rizin : `axtj`, au format du contrat (`rizin-4`).
		if (this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			if (target.startsWith("/string/") || target.startsWith("/dynamic-function/")) {
				// Les chaînes et les imports n'ont pas d'appelants indexés côté
				// Rizin : la réponse reste vide, comme le contrat le tolère.
				return json({ epoch: 0, engine: "rizin", target, callers: [] });
			}
			const model = await this.#rzModel(active);
			const wanted = Number.parseInt(normalizeFunctionId(target), 16);
			const raw = await this.#rzJson<Array<Record<string, unknown>>>(active, `axtj @ 0x${wanted.toString(16)}`);
			return json({ epoch: 0, engine: "rizin", target, callers: namedCallers(raw, model.functions) });
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	// ------------------------------------------------------------------ recherche multi-modes (G10)
	// Contrat : `docs/CONTRACT-search.md`. Logique pure : `engines/ghidra-search.ts`. Session : `search.*` (lecture seule,
	// ni transaction ni journal).

	/** Les 8 derniers calculs (projet + epoch + requête) : changer de page ne relance pas la session. */
	readonly #searchCache = new SearchCache();

	/**
	 * `POST /api/uv/search` avec `mode` : bytes, instruction, scalar, text, strings. Le `GET` historique (`search`) ne change pas.
	 * `body` est le JSON de la requête (l'appelant a vérifié que `mode` y figure).
	 */
	async searchModes(body: Record<string, unknown>): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const engine = this.#engineOf(activeId);
		if (!SEARCH_MODES.some((mode) => supports(engine, "search", mode))) {
			return apiError("unsupported-for-engine", "Search modes are only available for ghidra projects.", 422);
		}
		const parsed = parseSearchRequest(body);
		if (!parsed.ok) return apiError(parsed.code, parsed.message, parsed.status);
		const { request } = parsed;
		if (!supports(engine, "search", request.mode)) {
			return apiError("unsupported-for-engine", `The ${request.mode} search is not available for this engine.`, 422);
		}
		const context = await this.#ghidraContext();
		if (context instanceof Response) return context;
		const imageBase = imageBaseOf(context.model);
		if (imageBase === null) return apiError("invalid-model", "model.json has no imageBase", 500);

		const progress = decompileProgress(context.model);
		const epoch = this.#ghidraEpochs.get(context.id) ?? 0;
		const key = cacheKey(context.id, epoch, request, progress.done);
		let computation: SearchComputation | undefined = this.#searchCache.get(key);
		if (!computation) {
			const { op, payload } = sessionPayload(request);
			const result = await this.#symbolsCall(context, op, payload, SEARCH_ERROR_STATUS);
			if (result instanceof Response) return result;
			const addresses = { model: context.model, mapBase: context.map.base, imageBase };
			const results = convertHits(result.hits, request.mode, addresses);
			// `text` : le C vient du service (fonctions déjà décompilées), avant commentaires, labels et listing.
			if (request.mode === "text") results.push(...searchDecompiledC(context.model, context.map.base, request, 5001));
			computation = finishComputation(results, result.truncated === true);
			this.#searchCache.set(key, computation);
		}
		const page = pageOf(computation, request.offset, request.limit);
		if (!page) return apiError("invalid-cursor", "The cursor is not valid.", 400);
		const text = request.mode === "text";
		return json({
			mode: request.mode,
			engine: "ghidra",
			query: request.query,
			results: page.results,
			truncated: page.truncated,
			partial: text && progress.done < progress.total,
			...(text ? { decompiledDone: progress.done, decompiledTotal: progress.total } : {}),
			...(page.nextCursor === undefined ? {} : { nextCursor: page.nextCursor }),
			total: page.total,
		});
	}

	/** `GET /api/uv/search?q=<texte>&limit=200` */
	async search(query: string | null, limitParam: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);

		const wanted = (query ?? "").trim();
		if (wanted.length < 2) {
			return apiError("query-too-short", "The `q` query parameter must be at least 2 characters long.", 400);
		}
		const limit = Math.min(Math.max(Number.parseInt(limitParam ?? "200", 10) || 200, 1), MAX_SEARCH_LIMIT);
		if (this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const results = searchGhidraModel(context.model, context.map, wanted, limit);
			// La recherche n'opère que sur le C déjà décompilé : `partial` le dit, jamais caché.
			const progress = decompileProgress(context.model);
			return json({
				epoch: 0,
				engine: "ghidra",
				query: wanted,
				results,
				truncated: results.length >= limit,
				partial: progress.done < progress.total,
			});
		}
		if (this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const model = await this.#rzModel(active);
			const results = searchRizinModel(model, wanted, limit);
			return json({ epoch: 0, engine: "rizin", q: wanted, results, truncated: results.length >= limit });
		}

		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** Type tel que le C l'écrit dans la déclaration de `name`, ou `null`. */
	#declaredType(page: string, name: string): string | null {
		const text = ptmlToText(page);
		const pattern = new RegExp(`^\\s*(.+?)\\s*\\b${name.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\$&")}\\b\\s*[;=]`, "m");
		const match = pattern.exec(text);
		return match ? match[1]!.replace(/\s+/g, " ").trim() : null;
	}

	// --------------------------------------------------------------- édition

	/**
	 * `GET /api/uv/capabilities` — ce que le moteur du projet actif sait faire
	 * (`docs/CONTRACT-capabilities.md`). Une copie de `CAPABILITIES`, jamais la table partagée.
	 */
	capabilities(): Response {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		return json(capabilitiesFor(this.#engineOf(activeId), this.#projectLanguage(activeId)));
	}

	/**
	 * Langage Ghidra d'un projet : celui qu'on a demandé à l'import, sinon celui du modèle déjà exporté.
	 * `undefined` pour rizin et pour un projet dont le modèle n'est pas (encore) lisible.
	 */
	#projectLanguage(projectId: string): string | undefined {
		const project = this.#store.get(projectId);
		if (!project || this.#engineOf(projectId) !== "ghidra") return undefined;
		if (project.language) return project.language;
		return this.#ghidraEngine().peekModel(projectId, `${this.#projectsDir}/${projectId}/${project.name}`)?.language;
	}

	/**
	 * `GET /api/uv/languages` — langages de l'installation Ghidra (`.ldefs`), `tested` d'abord. Indépendant
	 * du projet actif : la page d'import l'appelle avant tout projet.
	 */
	languages(): Response {
		const list = this.#languages.list();
		if (!list) return apiError("languages-unavailable", "The Ghidra language definitions (.ldefs) were not found.", 503);
		return json(list);
	}

	/** `GET /api/uv/edits` — état de l'historique pour le projet actif. */
	async editState(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (this.#engineOf(activeId) === "rizin") return json(this.#rzEditState(activeId));
		if (this.#engineOf(activeId) === "ghidra") {
			// Le journal ghidra est déjà sur disque (`edits.json`) : aucun daemon à
			// interroger. Sans cette branche, l'ouverture d'un projet ghidra déjà
			// édité répondait 503 et les boutons Undo/Redo étaient faux.
			return json(this.#ghidraState(activeId));
		}

		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** `POST /api/uv/edits` — applique une intention (rename / comment). */
	async applyEdit(request: Request): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);

		let body: unknown;
		try {
			body = await request.json();
		} catch {
			return apiError("invalid-request", "The body must be a JSON object.", 400);
		}
		if (typeof body !== "object" || body === null) {
			return apiError("invalid-request", "The body must be a JSON object.", 400);
		}
		const { action, target, value, token, constant, kind } = body as {
			action?: unknown;
			target?: unknown;
			value?: unknown;
			token?: unknown;
			constant?: unknown;
			kind?: unknown;
		};
		const decompilerAction = typeof action === "string" && isDecompilerAction(action);
		const structuralAction = typeof action === "string" && isStructureAction(action);
		const functionAction = typeof action === "string" && isFunctionAttributeAction(action);
		const globalAction =
			action === "create-global" ||
			action === "convert-global" ||
			action === "rename-global" ||
			action === "retype-global" ||
			action === "delete-global" ||
			action === "rename-flag";
		const typeAction = action === "create-type" || action === "edit-type" || action === "delete-type";
		// G9 : `create-name` / `delete-name` (labels). Les signets et les références ont leurs routes (`/bookmarks`, `/references`).
		const labelAction = action === "create-name" || action === "delete-name";
		if (action === "bookmark-add" || action === "bookmark-delete" || action === "reference-add" || action === "reference-delete") {
			return apiError("unsupported-target", `Action "${action}" goes through /api/uv/${action.startsWith("bookmark") ? "bookmarks" : "references"}, not /api/uv/edits.`, 422);
		}
		if (action !== "rename" && action !== "comment" && action !== "retype" && action !== "signature" && !structuralAction && !functionAction && !globalAction && !typeAction && !decompilerAction && !labelAction) {
			return apiError(
				"unsupported-target",
				`Action "${String(action)}" is not supported in this release (rename, comment, retype, signature, create-function, delete-function, disassemble, undefine, define-data, define-string, set-cc, noreturn, clear-noreturn, inline, varargs, create-global, convert-global, rename-global, retype-global, delete-global, rename-flag, create-type, edit-type, delete-type, convert, equate, split-var, merge-vars, call-override, create-name, delete-name).`,
				422,
			);
		}
		// Commentaire typé (G9) : `kind` n'existe que pour ghidra ; rizin ne connaît que `eol`.
		let commentKind: CommentKind = "eol";
		if (action === "comment" && kind !== undefined) {
			const parsedKind = parseCommentKind(kind);
			if (parsedKind === null) return apiError("invalid-kind", `The comment kind must be one of eol, pre, post, plate, repeatable.`, 400);
			if (parsedKind !== "eol" && !supports(this.#engineOf(activeId), "symbols", "comment-kinds")) {
				return apiError("unsupported-for-engine", `Comment kind "${parsedKind}" is not available for the ${this.#engineOf(activeId)} engine.`, 422);
			}
			commentKind = parsedKind;
		}
		if (labelAction) {
			const engine = this.#engineOf(activeId);
			if (!supports(engine, "address", action)) {
				return apiError("unsupported-for-engine", `"${action}" is not available for the ${engine} engine.`, 422);
			}
			if (typeof target !== "string" || target.length === 0) return apiError("invalid-request", "A target is required.", 400);
			const name = value === undefined && action === "delete-name" ? "" : value;
			if (typeof name !== "string") return apiError("invalid-request", "A value is required.", 400);
			return this.#symbolsLabelEdit(action, target, name);
		}
		// Opérations structurelles : par moteur, selon ce que le moteur sait faire.
		// Ce que chaque moteur accepte : `CAPABILITIES` (`capabilities.ts`). Aujourd'hui, rizin
		// accepte tout sauf `disassemble`, ghidra tout.
		if (structuralAction) {
			const engine = this.#engineOf(activeId);
			const family = action === "create-function" || action === "delete-function" ? "function" : "address";
			if (!supports(engine, family, action)) {
				return apiError("unsupported-for-engine", `"${action}" is not available for the ${engine} engine.`, 422);
			}
		}
		if (decompilerAction) {
			const engine = this.#engineOf(activeId);
			const family = action === "split-var" || action === "merge-vars" ? "local-variable" : "address";
			if (!supports(engine, family, action)) {
				return apiError("unsupported-for-engine", `"${action}" is not available for the ${engine} engine.`, 422);
			}
			if (typeof target !== "string" || target.length === 0) {
				return apiError("invalid-request", "The target must be a PTML location string.", 400);
			}
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
			return this.#decompilerEdit(action, target, value, { token, constant });
		}
		if (functionAction) {
			const functionEngine = this.#engineOf(activeId);
			if (!supports(functionEngine, "function", action)) {
				// `inline` et `varargs` sont propres à ghidra (G7) ; les trois autres, historiquement à rizin.
				return apiError(
					"unsupported-for-engine",
					action === "inline" || action === "varargs"
						? `"${action}" is not available for the ${functionEngine} engine.`
						: "\"set-cc\", \"noreturn\" and \"clear-noreturn\" are only available for rizin projects.",
					422,
				);
			}
			if (typeof target !== "string" || target.length === 0) {
				return apiError("invalid-request", "The target must be a PTML location string.", 400);
			}
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
			if (functionEngine === "ghidra") return this.#functionEdit(action as FunctionAttributeAction, target, value);
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const parsed = this.#rzParseTarget(target);
			if (!parsed || parsed.kind === "var") {
				return apiError("unsupported-target", `"${target}" is not a function or an address.`, 422);
			}
			const applied = await this.#rzApplyFunction(active, action as RzFunctionAction, target, parsed, value);
			if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
			const journal = journalRecord(this.#rzJournalLoad(activeId), applied.entry);
			this.#rzJournalSave(activeId, journal);
			this.#rzInvalidateLists(activeId);
			return json(this.#rzEditState(activeId));
		}
		if (globalAction) {
			if (!supports(this.#engineOf(activeId), "global", action)) {
				return apiError("unsupported-for-engine", "Global/data edits are only available for rizin projects.", 422);
			}
			if (typeof target !== "string" || target.length === 0) {
				return apiError("invalid-request", "The target must be a PTML location string.", 400);
			}
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
			// ghidra (G9) : `rename-global` / `rename-flag` renomment le label (`symbols.labelRename`).
			if (this.#engineOf(activeId) === "ghidra" && (action === "rename-global" || action === "rename-flag")) {
				return this.#symbolsLabelEdit(action, target, value);
			}
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const parsed = this.#rzParseTarget(target);
			if (!parsed || parsed.kind === "var") {
				return apiError("unsupported-target", `"${target}" is not an address.`, 422);
			}
			const applied = await this.#rzApplyGlobal(active, action as RzGlobalAction, target, parsed, value);
			if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
			const journal = journalRecord(this.#rzJournalLoad(activeId), applied.entry);
			this.#rzJournalSave(activeId, journal);
			this.#rzInvalidateLists(activeId);
			return json(this.#rzEditState(activeId));
		}
		if (typeAction) {
			if (!supports(this.#engineOf(activeId), "type", action)) {
				return apiError("unsupported-for-engine", "Type edits are not available for this engine.", 422);
			}
			if (typeof target !== "string" || target.length === 0) {
				return apiError("invalid-request", "A target is required.", 400);
			}
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
			// Ghidra : même logique que `POST /types` / `DELETE /types/<path>` (`docs/CONTRACT-types.md`).
			if (this.#engineOf(activeId) === "ghidra") {
				return this.#typesEdit(action as "create-type" | "edit-type" | "delete-type", target, value);
			}
			const nameMatch = /^\/type\/([A-Za-z_][A-Za-z0-9_]*)$/.exec(target);
			if (!nameMatch) return apiError("unsupported-target", `"${target}" is not a /type/<name> target.`, 422);
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const applied = await this.#rzApplyType(active, action as RzTypeAction, target, nameMatch[1]!, value);
			if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
			const journal = journalRecord(this.#rzJournalLoad(activeId), applied.entry);
			this.#rzJournalSave(activeId, journal);
			this.#rzInvalidateLists(activeId);
			return json(this.#rzEditState(activeId));
		}
		if (action === "signature" && this.#engineOf(activeId) === "rizin") {
			if (typeof target !== "string" || target.length === 0) {
				return apiError("invalid-request", "A target is required.", 400);
			}
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const parsed = this.#rzParseTarget(target);
			if (!parsed || parsed.kind === "var") {
				return apiError("unsupported-target", `"${target}" is not a function or an address.`, 422);
			}
			const applied = await this.#rzApplySignature(active, target, parsed, value);
			if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
			const journal = journalRecord(this.#rzJournalLoad(activeId), applied.entry);
			this.#rzJournalSave(activeId, journal);
			this.#rzInvalidateLists(activeId);
			return json(this.#rzEditState(activeId));
		}
		if (this.#engineOf(activeId) === "ghidra") {
			if (typeof target !== "string" || target.length === 0) {
				return apiError("invalid-request", "A target is required.", 400);
			}
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
			// Commentaire d'adresse : toujours via `symbols.comment` (G9) — le vrai commentaire d'avant, tous les `kind`.
			if (action === "comment" && target.startsWith("/address/")) {
				return this.#symbolsCommentEdit(target, value, commentKind);
			}
			if (action === "comment" && commentKind !== "eol") {
				return apiError("unsupported-target", `Comment kind "${commentKind}" only applies to /address/0x… targets.`, 422);
			}
			return this.#ghidraApply(activeId, action, target, value);
		}
		if (typeof target !== "string" || target.length === 0) {
			return apiError("invalid-request", "The target must be a PTML location string.", 400);
		}
		// Inatteignable : la signature a déjà répondu plus haut (ghidra seul).
		// Ce garde ne sert qu'à rétrécir le type pour la suite.
		if (action === "signature" && !supports(this.#engineOf(activeId), "function", "signature")) {
			return apiError("not-implemented-for-engine", "Full signature editing is only available for the ghidra engine.", 501);
		}
		// Actions structurelles : rizin et ghidra (journal + rejeu).
		if (structuralAction) {
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const applied = await this.#rzApplyOne(active, action as RzStructureAction, target, value);
			if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
			const journal = journalRecord(this.#rzJournalLoad(activeId), applied.entry);
			this.#rzJournalSave(activeId, journal);
			this.#rzInvalidateLists(activeId);
			return json(this.#rzEditState(activeId));
		}
		const validation = action === "rename" ? validateRename(value) : validateComment(value);
		if (!validation.ok) return apiError(validation.code, validation.message, 400);
		const wanted = value as string;

		if (this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			// `signature` a répondu plus haut pour les deux moteurs (la table l'accorde à tous les deux)
			const applied = await this.#rzApplyOne(active, action as Exclude<typeof action, "signature">, target, wanted);
			if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
			const journal = journalRecord(this.#rzJournalLoad(activeId), applied.entry);
			this.#rzJournalSave(activeId, journal);
			this.#rzInvalidateLists(activeId);
			return json(this.#rzEditState(activeId));
		}

		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/**
	 * `POST /api/uv/command` — barre de commandes : langage `uv` (tous moteurs)
	 * ou rizin natif (projet rizin, sous garde). Le parseur et la garde sont purs ;
	 * ici on résout les cibles et on réutilise les chemins existants (`applyEdit`,
	 * undo/redo, `resolve`) pour ne pas dupliquer validations ni historique.
	 */
	async command(request: Request): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);

		let body: unknown;
		try {
			body = await request.json();
		} catch {
			return apiError("invalid-request", "The body must be a JSON object.", 400);
		}
		if (typeof body !== "object" || body === null) {
			return apiError("invalid-request", "The body must be a JSON object.", 400);
		}
		const { line, mode } = body as { line?: unknown; mode?: unknown };
		if (typeof line !== "string") return apiError("invalid-request", "A `line` string is required.", 400);
		const wantedMode = mode === undefined ? "uv" : mode;
		if (wantedMode !== "uv" && wantedMode !== "rizin" && wantedMode !== "rz") {
			return apiError("invalid-request", '`mode` must be "uv", "rizin" or "rz".', 400);
		}

		// `rz>` : commande rizin brute, lecture seule, liste blanche stricte.
		if (wantedMode === "rz") {
			if (!supports(this.#engineOf(activeId), "command", "rz")) {
				return apiError("unsupported-for-engine", "The rz> mode is only available for rizin projects.", 422);
			}
			const raw = guardRizinRaw(line);
			if (!raw.ok) return apiError("forbidden-command", raw.message, 403);
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const out = await active.engine
				.command(active.id, raw.command)
				.catch((error: Error) => `error: ${error.message}`);
			const cut = truncateRzOutput(out);
			return json({
				ok: true,
				command: "native",
				output: cut.output,
				truncated: cut.truncated,
				effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null },
			});
		}

		const parsed = parseCommand(line, wantedMode);
		if (!parsed.ok) return apiError("invalid-command", parsed.message, 400);
		const command = parsed.command;
		const engine = this.#engineOf(activeId);

		if (command.kind === "emu") {
			return this.#emuCommandBar(activeId, line, command);
		}

		if (command.kind === "script") return this.#scriptCommand(activeId, command);

		if (command.kind === "native") {
			if (!supports(engine, "command", "native")) {
				return apiError("unsupported-for-engine", "Native commands are only available for rizin projects.", 422);
			}
			// `?v <expr>` / `? <expr>` : la famille `?` de ce rizin ne calcule plus
			// (mesuré : « Error while parsing command ») ; l'équivalent est `%`.
			const translated = translateQuestionMath(command.line);
			// Les écritures ne sont **jamais** exécutées brutes : elles passent par
			// le store de patchs, comme l'UI, pour que l'export et l'historique
			// voient la même chose.
			const write = rewriteRizinWrite(translated);
			if (write !== null) {
				if ("error" in write) return apiError("invalid-command", write.error, 400);
				const applied = await this.#patchFromCommand(activeId, write);
				if (applied instanceof Response) return applied;
				return json({
					ok: true,
					command: "patch",
					output: applied.output,
					effects: { reload: true, functionsChanged: false, navigate: null, navigateAddress: null, edit: this.#rzEditState(activeId) },
				});
			}
			const guarded = guardRizin(translated);
			if (!guarded.ok) return apiError(guarded.code, guarded.message, guarded.code === "forbidden-command" ? 403 : 400);
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			// `pdg`/`pdf` hors fonction : rizin ne renvoie rien, on le dit.
			const outside = await this.#rzFunctionRequired(active, guarded.commands);
			if (outside !== null) return outside;
			if (!guarded.mutating) {
				const output = await this.#rzCommandOutput(active, guarded.commands);
				return json({ ok: true, command: "native", output, effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null } });
			}
			// Mutation : sous le même verrou que les éditions, puis journalisée pour
			// que l'undo repasse par `#rzRebuild` (aucun second mécanisme).
			await active.engine.persist(active.id);
			const output = await this.#rzCommandOutput(active, guarded.commands);
			const journal = journalRecord(this.#rzJournalLoad(activeId), {
				action: "native",
				target: `/address/${command.line.match(/@\s*(0x[0-9a-fA-F]+)/)?.[1]?.toLowerCase() ?? "0x0"}`,
				label: `rizin: ${command.line}`,
				before: null,
				after: command.line,
				commands: guarded.commands,
			});
			this.#rzJournalSave(activeId, journal);
			this.#rzInvalidateLists(activeId);
			await active.engine.persist(active.id);
			return json({
				ok: true,
				command: "native",
				output,
				effects: { reload: true, functionsChanged: true, navigate: null, navigateAddress: null, edit: this.#rzEditState(activeId) },
			});
		}

		if (
			command.kind === "patch" ||
			command.kind === "asm" ||
			command.kind === "nop" ||
			command.kind === "invert"
		) {
			const resolved = await this.#commandResolve(command.target);
			if (resolved instanceof Response) return resolved;
			const body =
				command.kind === "patch"
					? { kind: "bytes", address: resolved.address, bytes: command.bytes }
					: command.kind === "asm"
						? { kind: "asm", address: resolved.address, asm: command.asm }
						: command.kind === "nop"
							? { kind: "nop", address: resolved.address, count: command.count }
							: { kind: "invert", address: resolved.address };
			const applied = await this.#patchFromCommand(activeId, body);
			if (applied instanceof Response) return applied;
			return json({
				ok: true,
				command: command.kind,
				output: applied.output,
				effects: { reload: true, functionsChanged: false, navigate: null, navigateAddress: null, edit: this.#rzEditState(activeId) },
			});
		}

		if (command.kind === "unpatch") {
			const all = command.target === "all";
			let response: Response;
			if (all) {
				response = await this.patchDelete(null);
			} else {
				const resolved = await this.#commandResolve(command.target);
				if (resolved instanceof Response) return resolved;
				// Le patch qui **contient** l'adresse : `invert` en couvre deux.
				const wanted = Number.parseInt(resolved.address, 16);
				const store = this.#patchesOf(activeId);
				const covering = store.patches.find((patch) => {
					const start = Number.parseInt(patch.address, 16);
					return wanted >= start && wanted < start + patch.patched.length / 2;
				});
				if (!covering) {
					return apiError("patch-not-found", `No patch covers ${resolved.address}.`, 404);
				}
				response = await this.patchDelete(covering.id);
			}
			if (response.status !== 200) return response;
			const payload = (await response.clone().json()) as { patches?: Patch[] };
			return json({
				ok: true,
				command: "unpatch",
				output: all ? "All patches removed." : `Patch removed. ${payload.patches?.length ?? 0} left.`,
				effects: { reload: true, functionsChanged: false, navigate: null, navigateAddress: null, edit: this.#rzEditState(activeId) },
			});
		}

		if (command.kind === "patches") {
			const store = this.#patchesOf(activeId);
			const lines = store.patches.map(
				(patch) => `${patch.address}  ${patch.original} -> ${patch.patched}  ${patch.kind}  ${patch.source}`,
			);
			return json({
				ok: true,
				command: "patches",
				output: lines.length === 0 ? "No patches." : lines.join("\n"),
				effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null },
			});
		}

		if (command.kind === "export") {
			const url = command.format === "dif" ? "/api/uv/patches/export?format=dif" : "/api/uv/patches/export";
			return json({
				ok: true,
				command: "export",
				output: url,
				effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null },
			});
		}

		if (command.kind === "help") {
			const commands = commandHelp();
			const wanted = command.topic;
			const found = wanted === null ? null : commands.find((entry) => entry.name === wanted || entry.aliases.includes(wanted));
			const output =
				wanted !== null && found
					? `${found.name}${found.aliases.length > 0 ? ` (${found.aliases.join(", ")})` : ""}: ${found.usage}`
					: commands.map((entry) => `${entry.name}${entry.aliases.length > 0 ? ` (${entry.aliases.join(", ")})` : ""} — ${entry.usage}`).join("\n");
			return json({ ok: true, command: "help", output, effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null } });
		}

		if (command.kind === "undo" || command.kind === "redo") {
			const response = command.kind === "undo" ? await this.undoEdit() : await this.redoEdit();
			if (response.status !== 200) return response;
			const payload = (await response.clone().json()) as unknown;
			return json({
				ok: true,
				command: command.kind,
				output: `History: ${command.kind}.`,
				effects: { reload: true, functionsChanged: true, navigate: null, navigateAddress: null, edit: payload },
			});
		}

		if (command.kind === "reload") {
			return json({
				ok: true,
				command: "reload",
				output: "reloaded",
				effects: { reload: true, functionsChanged: false, navigate: null, navigateAddress: null },
			});
		}

		if (command.kind === "hexdump") {
			const resolved = await this.#commandResolve(command.target);
			if (resolved instanceof Response) return resolved;
			const length = command.length === null ? 64 : command.length;
			if (!Number.isFinite(length) || length <= 0 || length > 4096) {
				return apiError("invalid-command", "Usage: x <address> [length] (1 to 4096 bytes).", 400);
			}
			const project = this.#store.get(activeId);
			if (!project) return apiError("project-not-found", "Project not found", 404);
			const binaryPath = `${this.#projectsDir}/${activeId}/${project.name}`;
			try {
				const disassembler = this.#linearDisassembler(activeId);
				if (typeof disassembler.hexdump !== "function") {
					return apiError("not-implemented-for-engine", "The hexdump process is not available.", 503);
				}
				await this.#syncLinear(activeId, binaryPath);
				const output = await disassembler.hexdump(activeId, binaryPath, Number.parseInt(resolved.address, 16), length);
				return json({
					ok: true,
					command: "hexdump",
					output: output.trimEnd(),
					effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null },
				});
			} catch (error) {
				return apiError("engine-down", `The hexdump process failed: ${(error as Error).message}`, 503);
			}
		}

		if (command.kind === "goto") {
			const resolved = await this.#commandResolve(command.target);
			if (resolved instanceof Response) return resolved;
			const navigate = resolved.function ?? `/address/${resolved.address}`;
			// `navigate` = la vue à ouvrir ; `navigateAddress` = l'adresse visée,
			// sinon l'UI ne peut pas sélectionner l'instruction (`g 0x1001846`
			// retombait sur le début de `main`).
			return json({
				ok: true,
				command: "goto",
				output: navigate,
				effects: {
					reload: false,
					functionsChanged: false,
					navigate,
					navigateAddress: `0x${Number.parseInt(resolved.address, 16).toString(16)}`,
				},
			});
		}

		if (command.kind === "xrefs") {
			const response = await this.xrefs(command.target);
			if (response.status !== 200) return response;
			const payload = (await response.clone().json()) as { xrefs?: Array<{ from?: string; kind?: string; function?: string }> };
			const output = (payload.xrefs ?? [])
				.map((xref) => `${(xref.kind ?? "ref").padEnd(6)} ${xref.from ?? "?"}  ${xref.function ?? ""}`.trim())
				.join("\n");
			return json({
				ok: true,
				command: "xrefs",
				output: output === "" ? "No cross-reference." : output,
				effects: { reload: false, functionsChanged: false, navigate: null, navigateAddress: null },
			});
		}

		// Actions d'édition : même chemin que `/edits` (validations, historique,
		// erreurs relayées telles quelles).
		const edit = await this.#commandEditTarget(command as CommandEdit);
		if (edit instanceof Response) return edit;
		const structural = command.kind === "create-function" || command.kind === "delete-function" || command.kind === "disassemble" || command.kind === "undefine" || command.kind === "define-data" || command.kind === "define-string";
		const target = structural ? `/address/${edit.address}` : (edit.function ?? `/address/${edit.address}`);
		const value =
			command.kind === "create-function"
				? command.name
				: command.kind === "define-data"
					? command.type
					: command.kind === "rename" || command.kind === "comment" || command.kind === "signature"
						? command.value
						: "";
		const action = command.kind;
		const request2 = new Request("http://127.0.0.1/api/uv/edits", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ action, target, value }),
		});
		const response = await this.applyEdit(request2);
		if (response.status !== 200) return response;
		const payload = (await response.clone().json()) as unknown;
		// Après une création, la fonction est **à l'adresse demandée** : son id se
		// déduit sans relire l'index (une résolution immédiate pouvait encore voir
		// l'ancien modèle, d'où un `navigate: null` mesuré sur ghidra et rizin).
		const navigate = action === "create-function" ? await this.#createdFunctionId(edit.address) : null;
		return json({
			ok: true,
			command: action,
			output: `${action} at ${edit.address}`,
			effects: {
				reload: true,
				functionsChanged:
					action === "create-function" ||
					action === "delete-function" ||
					action === "disassemble" ||
					action === "undefine" ||
					action === "define-data" ||
					action === "define-string" ||
					action === "rename" ||
					action === "signature",
				navigate,
				edit: payload,
			},
		});
	}

	/**
	 * `GET /api/uv/command/complete?line=&mode=` — autocomplétion expliquée.
	 *
	 * Mode `uv` : table statique (aucun moteur interrogé, réponse immédiate).
	 * Mode `rizin` : aide native `<préfixe>?` (préfixe de 1 à 2 caractères),
	 * mise en cache pour la vie du service, filtrée par la **même** garde que
	 * `/command` — une entrée interdite n'est jamais proposée.
	 */
	async completeCommand(line: string | null, mode: string | null): Promise<Response> {
		const wantedMode = mode ?? "uv";
		if (wantedMode !== "uv" && wantedMode !== "rizin") {
			return apiError("invalid-request", '`mode` must be "uv" or "rizin".', 400);
		}
		const text = line ?? "";
		const { segment, word, inArguments } = splitLine(text);

		if (wantedMode === "uv") {
			// `script <nom>` : les noms de la bibliothèque (Ghidra seulement ; rien pour un projet Rizin).
			const scriptStart = scriptWord(text);
			if (scriptStart !== null) {
				const activeId = this.#activeProjectId;
				const allowed = !activeId || supports(this.#engineOf(activeId), "scripts", "run");
				return json({ items: allowed ? completeScripts(scriptStart, this.scriptNames()) : [], current: currentUv("script") });
			}
			const items = word === "" || inArguments ? [] : completeUv(word);
			return json({ items, current: inArguments ? currentUv(segment) : null });
		}

		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (this.#engineOf(activeId) !== "rizin") {
			// L'aide native n'existe pas hors rizin : on ne propose rien plutôt
			// que d'inventer, et `current` décrit quand même la ligne tapée.
			return json({ items: [], current: inArguments ? currentFromHelp(segment, null) : null });
		}
		// Le **mot tapé** commande : `afn?` pour `afn`, repli sur le parent
		// (`af?`) seulement si l'aide du mot est vide.
		const allowed = (head: string): boolean => guardRizin(`${head} @ 0x10017c0`).ok || guardRizin(head).ok;
		let items: Array<{ insert: string; usage: string; description: string; allowed: boolean }> = [];
		let help: string | null = null;
		if (!inArguments && word !== "") {
			help = await this.#rzHelp(activeId, word);
			items = help === null ? [] : completeRizin(help, word, allowed, MAX_ITEMS);
			if (items.length === 0 && word.length > 2) {
				// Parent : on garde le mot comme filtre, on ne propose jamais plus
				// large que ce qui est tapé.
				const parent = await this.#rzHelp(activeId, word.slice(0, 2));
				if (parent !== null) {
					items = completeRizin(parent, word, allowed, MAX_ITEMS);
					help = help ?? parent;
				}
			}
		} else if (inArguments) {
			help = await this.#rzHelp(activeId, word);
		}
		return json({ items, current: inArguments ? currentFromHelp(segment, help) : null });
	}

	/**
	 * Sortie de `<mot>?`, en cache pour la vie du service. La clé est la chaîne
	 * interrogée ; le cache est borné pour qu'une frappe longue ne le fasse pas
	 * grossir sans fin (les entrées d'aide pèsent quelques Ko).
	 */
	async #rzHelp(projectId: string, prefix: string): Promise<string | null> {
		const cached = this.#rzHelpCache.get(prefix);
		if (cached !== undefined) return cached;
		if (this.#rzHelpCache.size >= 64) this.#rzHelpCache.clear();
		const active = this.#rzActive();
		if (active instanceof Response) return null;
		try {
			const output = await active.engine.command(projectId, `${prefix}?`);
			this.#rzHelpCache.set(prefix, output);
			return output;
		} catch {
			this.#rzHelpCache.set(prefix, null);
			return null;
		}
	}

	/**
	 * `pdg`/`pdf` sur une adresse **hors fonction** : rizin renvoie une sortie
	 * vide, ce qui laisse croire à un bug. On répond `400 not-a-function` avec
	 * la marche à suivre.
	 */
	async #rzFunctionRequired(
		active: { id: string; engine: RizinEngine },
		commands: string[],
	): Promise<Response | null> {
		for (const command of commands) {
			const match = /^p(df|dg|dc)(\s|$)/.exec(command);
			if (!match) continue;
			const address = /@\s*(0x[0-9a-fA-F]+)/.exec(command)?.[1];
			if (!address) continue;
			const numeric = Number.parseInt(address.slice(2), 16);
			const state = await this.#rzUnitState(active, numeric);
			if (state.startsWith("function:")) continue;
			return apiError(
				"not-a-function",
				`No function at ${address}. Create one first (P, \`func <addr>\` or \`af @ <addr>\`).`,
				400,
			);
		}
		return null;
	}

	/** `GET /api/uv/command/help` — aide et autocomplétion. */
	commandHelpList(): Response {
		return json({ commands: commandHelp(), rizin: RZ_READONLY_COMMANDS });
	}

	/** Sorties concaténées des commandes rizin, tronquées à 256 Kio. */
	async #rzCommandOutput(
		active: { id: string; engine: RizinEngine },
		commands: string[],
	): Promise<string> {
		const parts: string[] = [];
		for (const command of commands) {
			parts.push(await active.engine.command(active.id, command).catch((error: Error) => `error: ${error.message}`));
		}
		let output = parts.join("\n");
		if (output.length > COMMAND_OUTPUT_LIMIT) output = `${output.slice(0, COMMAND_OUTPUT_LIMIT)}\n… (output truncated)`;
		return output;
	}

	/**
	 * Cible d'une commande : `0x…` est une adresse, tout le reste passe par la
	 * **même** résolution que `/api/uv/resolve` (aucune logique dupliquée).
	 */
	/**
	 * Applique un patch depuis la barre de commandes : même chemin que
	 * `POST /api/uv/patches` (`#planPatch` puis `#commitPatch`), donc mêmes
	 * erreurs, même store, même resynchronisation.
	 */
	async #patchFromCommand(
		activeId: string,
		body: Record<string, unknown>,
	): Promise<Response | { output: string }> {
		const planned = await this.#planPatch(activeId, body);
		if ("code" in planned) return apiError(planned.code, planned.message, planned.status);
		const response = await this.#commitPatch(activeId, planned, null);
		if (response.status !== 200) return response;
		const payload = (await response.clone().json()) as { patch: Patch | null };
		if (payload.patch === null) return { output: "Nothing to patch: the bytes are already the same." };
		const patch = payload.patch;
		return {
			output: `${patch.address}  ${patch.original} -> ${patch.patched}  ${patch.kind} (${patch.patched.length / 2} bytes)`,
		};
	}

	async #commandResolve(target: string): Promise<Response | { address: string; function: string | null }> {
		const address = /^0x[0-9a-f]+$/i.test(target) ? target.toLowerCase() : null;
		if (address !== null) {
			// Une adresse est utilisable **même** quand l'index se construit : la
			// résolution ne sert qu'à savoir si elle tombe dans une fonction.
			const response = await this.resolve(address);
			if (response.status !== 200) return { address, function: null };
			const payload = (await response.clone().json()) as { function?: string | null; address?: string };
			return { address: payload.address ?? address, function: payload.function ?? null };
		}
		const response = await this.resolve(target);
		if (response.status !== 200) return response;
		const payload = (await response.clone().json()) as { function?: string | null; address?: string | null; name?: string };
		if (!payload.address) {
			return apiError("invalid-target", `Cannot resolve "${target}".`, 400);
		}
		return { address: payload.address, function: payload.function ?? null };
	}

	/** Identifiant de la fonction qu'on vient de créer à `address` : suffixe du moteur actif (Ghidra : espace du modèle). */
	async #createdFunctionId(address: string): Promise<string> {
		const value = Number.parseInt(address.replace(/^0x/i, ""), 16);
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (!(context instanceof Response)) return serviceFunctionId(context.model, value);
		}
		return functionLocation(value);
	}

	/** Résolution pour une action d'édition : adresse normalisée + fonction éventuelle. */
	async #commandEditTarget(command: CommandEdit): Promise<Response | { address: string; function: string | null }> {
		const resolved = await this.#commandResolve(command.target);
		if (resolved instanceof Response) return resolved;
		return resolved;
	}

	async undoEdit(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") return this.#ghidraStep(activeId, "undo");
		return this.#stepHistory("undo");
	}

	async redoEdit(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") return this.#ghidraStep(activeId, "redo");
		return this.#stepHistory("redo");
	}

	/** Annule ou rétablit la dernière entrée, après vérification de l'état réel du modèle. */
	async #stepHistory(direction: "undo" | "redo"): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const journal = this.#rzJournalLoad(activeId);
			if (direction === "undo" && journal.cursor === 0) {
				return apiError("nothing-to-undo", "There is nothing to undo.", 409);
			}
			if (direction === "redo" && journal.cursor >= journal.entries.length) {
				return apiError("nothing-to-redo", "There is nothing to redo.", 409);
			}
			if (!journalStep(journal, direction)) {
				return apiError(`nothing-to-${direction}`, `There is nothing to ${direction}.`, 409);
			}
			const cursor = direction === "undo" ? journal.cursor - 1 : journal.cursor + 1;
			// Undo/redo = reconstruction + rejeu au nouveau curseur : l'état obtenu
			// est identique à un rejeu à froid au même curseur, retype compris.
			try {
				await this.#rzRebuild(activeId, cursor);
			} catch (error) {
				return apiError("engine-down", `The rizin engine did not rebuild: ${(error as Error).message}`, 503);
			}
			this.#rzJournalSave(activeId, { entries: journal.entries, cursor });
			this.#rzInvalidateLists(activeId);
			return json(this.#rzEditState(activeId));
		}

		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}


	// ------------------------------------------------------------- navigation

	/** `GET /api/uv/xrefs/from?function=` — ce que la fonction appelle et référence. */
	async xrefsFrom(functionParam: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
			const address = functionAddress(functionParam);
			if (address === null) return apiError("invalid-function", `Unknown function "${functionParam}".`, 404);
			const known = context.model.functions.some((fn) => {
				const raw = Number.parseInt(fn.entry, 16);
				return Number.isFinite(raw) && address === raw - (Number.parseInt(context.model.imageBase, 16) || 0) + context.map.base;
			});
			if (!known) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
			const { callees, data } = ghidraCallees(context.model, context.map, functionParam);
			return json({
				epoch: 0,
				engine: "ghidra",
				function: `/function/${functionParam.replace(/^\/function\//, "")}`,
				callees,
				data,
			});
		}
		if (activeId && this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
			const model = await this.#rzModel(active);
			const address = Number.parseInt(normalizeFunctionId(functionParam), 16);
			const entry = model.functions.find((candidate) => candidate.address === address);
			if (!entry) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
			const pdf = await this.#rzJson<{ ops?: Array<Record<string, unknown>> }>(
				active,
				`pdfj @ 0x${address.toString(16)}`,
			);
			const context = this.#rzContext(
				model.functions.map((fn) => ({ address: fn.address, name: fn.name })),
				active.path,
				active.id,
			);
			const { callees, data: references, indirectSites } = calleesFromDisassembly({
				ops: pdf.ops ?? [],
				functions: model.functions,
				strings: model.strings,
				context,
				imports: model.imports,
			});
			return json({
				epoch: 0,
				engine: "rizin",
				function: functionLocation(address),
				callees,
				data: references,
				// Sites d'appel indirect : aucune cible publiée (pas de pseudo-
				// localisation `"indirect"`), ils sont comptés ici.
				indirectSites,
			});
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** `GET /api/uv/callgraph?function=&direction=&depth=` — arbre d'appels. */
	async callgraph(url: URL): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const functionParam = url.searchParams.get("function");
			if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
			const direction = url.searchParams.get("direction") ?? "callees";
			if (direction !== "callers" && direction !== "callees") {
				return apiError("invalid-request", 'direction must be "callers" or "callees".', 400);
			}
			const depth = Number.parseInt(url.searchParams.get("depth") ?? "1", 10);
			if (!Number.isFinite(depth) || depth < 1 || depth > CALLGRAPH_MAX_DEPTH) {
				return apiError("invalid-request", `depth must be between 1 and ${CALLGRAPH_MAX_DEPTH}.`, 400);
			}
			const root = ghidraCallNode(context.model, context.map, functionParam, direction, depth);
			return json({ epoch: 0, engine: "ghidra", root });
		}
		if (activeId && this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const functionParam = url.searchParams.get("function");
			if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
			const direction = url.searchParams.get("direction") ?? "callees";
			if (direction !== "callers" && direction !== "callees") {
				return apiError("invalid-request", 'direction must be "callers" or "callees".', 400);
			}
			const depthParam = Number.parseInt(url.searchParams.get("depth") ?? "1", 10);
			if (!Number.isFinite(depthParam) || depthParam < 1 || depthParam > CALLGRAPH_MAX_DEPTH) {
				return apiError("invalid-request", `depth must be between 1 and ${CALLGRAPH_MAX_DEPTH}.`, 400);
			}
			const model = await this.#rzModel(active);
			const wanted = Number.parseInt(normalizeFunctionId(functionParam), 16);
			const entry = model.functions.find((candidate) => candidate.address === wanted);
			if (!entry) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
			const context = this.#rzContext(
				model.functions.map((fn) => ({ address: fn.address, name: fn.name })),
				active.path,
				active.id,
			);
			const cache = new Map<string, Array<{ target: string; name: string; kind: "function" | "import" }>>();
			const neighbours = async (id: string, name: string) => {
				const cachedEntry = cache.get(id);
				if (cachedEntry) return cachedEntry;
				let list: Array<{ target: string; name: string; kind: "function" | "import" }> = [];
				if (direction === "callees") {
					const address = Number.parseInt(id.replace(/^\/function\//, "").split(":")[0] ?? "", 16);
					const pdf = await this.#rzJson<{ ops?: Array<Record<string, unknown>> }>(active, `pdfj @ 0x${address.toString(16)}`);
					const { callees } = calleesFromDisassembly({
						ops: pdf.ops ?? [],
						functions: model.functions,
						strings: model.strings,
						context,
						imports: model.imports,
					});
					list = callees
						.filter((callee) => callee.kind === "function" && !callee.indirect)
						.map((callee) => ({ target: callee.target, name: callee.name, kind: callee.kind }));
				} else {
					const raw = await this.#rzJson<Array<Record<string, unknown>>>(active, `axtj @ 0x${Number.parseInt(id.replace(/^\/function\//, "").split(":")[0] ?? "", 16).toString(16)}`);
					list = namedCallers(raw, model.functions).map((caller) => ({
						target: caller.function,
						name: caller.name,
						kind: "function" as const,
					}));
				}
				void name;
				cache.set(id, list);
				return list;
			};
			const build = async (
				target: string,
				name: string,
				remaining: number,
				seen: Set<string>,
			): Promise<Record<string, unknown>> => {
				const node: Record<string, unknown> = { target, name };
				if (seen.has(target)) return { ...node, cycle: true };
				if (remaining <= 0) return { ...node, truncated: true };
				const next = await neighbours(target, name);
				const nested: Array<Record<string, unknown>> = [];
				for (const child of next) {
					nested.push(await build(child.target, child.name, remaining - 1, new Set([...seen, target])));
				}
				return { ...node, children: nested };
			};
			const rootId = functionLocation(wanted);
			return json({
				epoch: 0,
				engine: "rizin",
				direction,
				depth: depthParam,
				root: await build(rootId, entry.name, depthParam, new Set()),
			});
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** `GET /api/uv/rz/disasm?function=` — désassemblage au format du contrat. */
	async rzDisasm(functionParam: string | null): Promise<Response> {
		if (this.activeEngine() === "ghidra") {
			if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const disasm = ghidraDisasm(context.model, context.map, functionParam);
			if (!disasm) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
			// G9 : commentaires d'adresse (cinq champs distincts), lus en direct ; session absente → champs absents.
			const overlay = await this.#commentsOverlay(
				context,
				disasm.instructions.map((instruction) => ({
					address: Number.parseInt(instruction.address.replace(/^0x/, ""), 16),
					referenced: referencedAddresses(`${instruction.operands} ${instruction.target ?? ""}`),
				})),
			);
			if (overlay.size === 0) return json(disasm);
			return json({
				...disasm,
				instructions: disasm.instructions.map((instruction) => {
					const extra = overlay.get(Number.parseInt(instruction.address.replace(/^0x/, ""), 16));
					return extra ? { ...instruction, ...extra } : instruction;
				}),
			});
		}
		const active = this.#rzActive();
		if (active instanceof Response) return active;
		if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
		const functions = await this.#rzFunctions(active.id, active.engine);
		const wanted = normalizeFunctionId(functionParam);
		const address = Number.parseInt(wanted, 16);
		const entry = functions.find((candidate) => candidate.address === address);
		if (!entry) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
		const raw = await active.engine.command(active.id, `pdfj @ 0x${address.toString(16)}`, { expectData: true });
		const start = raw.indexOf("{");
		if (start < 0) return apiError("engine-down", `rizin did not return JSON for pdfj: ${raw.slice(0, 120)}`, 503);
		const disassembly = formatDisassembly(
			JSON.parse(raw.slice(start)) as Record<string, unknown>,
			functionLocation(address),
			entry.name,
			{
				...this.#rzContext(functions, active.path, active.id),
				...(await this.#rzRefResolver(active)),
			},
			// Bornes de la fonction : au-delà, une cible n'est pas un bloc local.
			{ start: address, end: address + Math.max(entry.size ?? 0, 1) },
		);
		return json(disassembly);
	}

	/** `GET /api/uv/rz/decompile?function=` — C de rz-ghidra, cache par génération. */
	async rzDecompile(functionParam: string | null): Promise<Response> {
		if (this.activeEngine() === "ghidra") {
			if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			// Export allégé (G2) : le C d'une fonction pas encore décompilée est demandé à la session.
			const wanted = ghidraFunction(context.model, context.map, functionParam);
			if (wanted && !(await this.#ghidraEnsureDecompiled(context, wanted.fn.entry))) {
				return apiError("engine-down", "The Ghidra decompiler did not answer for this function.", 503);
			}
			const decompile = ghidraDecompile(context.model, context.map, functionParam);
			if (!decompile) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
			return json(decompile);
		}
		const active = this.#rzActive();
		if (active instanceof Response) return active;
		if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
		const functions = await this.#rzFunctions(active.id, active.engine);
		const wanted = normalizeFunctionId(functionParam);
		const address = Number.parseInt(wanted, 16);
		const entry = functions.find((candidate) => candidate.address === address);
		if (!entry) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
		await this.#rzEnsureOptions(active);
		const key = `${active.id}:${address}:${this.#rzGeneration.get(active.id) ?? 0}`;
		const cached = this.#rzCache.get(key);
		if (cached) return new Response(cached, { headers: { "content-type": "application/json" } });
		let raw: string;
		try {
			raw = await withTimeoutEither(
				active.engine.command(active.id, `pdgj @ 0x${address.toString(16)}`, { expectData: true }),
				RZ_DECOMPILE_TIMEOUT_MS,
			);
		} catch (error) {
			return apiError("engine-timeout", `The decompiler did not answer in ${RZ_DECOMPILE_TIMEOUT_MS / 1000} s: ${(error as Error).message}`, 504);
		}
		const start = raw.indexOf("{");
		if (start < 0) return apiError("engine-down", `rizin did not return JSON for pdgj: ${raw.slice(0, 120)}`, 503);
		// Variables Rizin de la fonction : seules celles-là portent une cible
		// d'édition `/rz-var/…` (les noms inventés par rz-ghidra n'en ont pas).
		const rzVars = await this.#rzVariables(active, address).catch(() => new Map<string, string>());
		const context = this.#rzContext(functions, active.path, active.id);
		context.varTarget = makeVarTarget(address, rzVars);
		const globals = await this.#rzGlobals(active).catch(() => new Map<number, { name: string; type: string }>());
		const flags = await this.#rzFlagTable(active).catch(() => new Map<number, { name: string; kind: "data" | "function" }>());
		const byName = new Map<string, number>();
		for (const [globalAddress, global] of globals) {
			byName.set(global.name, globalAddress);
			byName.set(`_${global.name}`, globalAddress);
		}
		for (const [flagAddress, flag] of flags) {
			byName.set(flag.name, flagAddress);
			byName.set(`_${flag.name}`, flagAddress);
			const short = flag.name.replace(/^(data|str)_/, "");
			if (short !== flag.name) byName.set(short, flagAddress);
		}
		context.globalTarget = (text: string, offset: number | null) => {
			if (offset !== null && offset > 0) return `/address/${hexAddress(offset)}`;
			if (/^0x[0-9a-f]+$/i.test(text)) return `/address/${text.toLowerCase()}`;
			const short = text.replace(/^_/, "");
			const plain = short.replace(/^(obj|data|str|sym)\./, "");
			const found = byName.get(text) ?? byName.get(short) ?? byName.get(plain);
			return found === undefined ? null : `/address/${hexAddress(found)}`;
		};
		const typeIndex = await this.#rzTypeIndex(active).catch(() => new Map<string, string>());
		const namedTypes = new Set(
			[...typeIndex.entries()]
				.filter(([, kind]) => kind === "struct" || kind === "union" || kind === "enum" || kind === "typedef")
				.map(([name]) => name),
		);
		context.typeTarget = (text: string) => {
			const name = text
				.replace(/^_/, "")
				.replace(/^(struct|union|enum)\s+/, "")
				.replace(/[*\s]+$/, "");
			return namedTypes.has(name) ? `/type/${name}` : null;
		};
		const decompile = formatDecompile(
			JSON.parse(raw.slice(start)) as Record<string, unknown>,
			functionLocation(address),
			context,
		);
		const body = JSON.stringify(decompile);
		this.#rzCache.set(key, body);
		return new Response(body, { headers: { "content-type": "application/json" } });
	}

	/** `POST /api/uv/rz/rename` — renomme une fonction (persisté par `Ps`). */
	async rzRename(request: Request): Promise<Response> {
		const active = this.#rzActive();
		if (active instanceof Response) return active;
		const body = await readJson(request);
		if (body instanceof Response) return body;
		const functionParam = typeof body.function === "string" ? body.function : null;
		const name = typeof body.name === "string" ? body.name.trim() : null;
		if (!functionParam) return apiError("invalid-request", "`function` is required.", 400);
		if (!name || !C_IDENTIFIER.test(name)) {
			return apiError("invalid-name", "The name must be a C identifier ([A-Za-z_][A-Za-z0-9_]*).", 400);
		}
		const functions = await this.#rzFunctions(active.id, active.engine);
		const address = Number.parseInt(normalizeFunctionId(functionParam), 16);
		const entry = functions.find((candidate) => candidate.address === address);
		if (!entry) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
		if (functions.some((candidate) => candidate.name === name && candidate.address !== address)) {
			return apiError("name-taken", `The name "${name}" is already used by another function.`, 409);
		}
		const applied = await this.#rzApplyOne(
			active,
			"rename",
			functionLocation(address),
			name,
		);
		if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
		this.#rzJournalSave(active.id, journalRecord(this.#rzJournalLoad(active.id), applied.entry));
		await active.engine.persist(active.id);
		this.#rzBump(active.id);
		this.#rzInvalidateLists(active.id);
		return json({ function: functionLocation(address), name });
	}

	/** `PUT /api/uv/rz/comment` — commentaire utilisateur, `text: ""` supprime. */
	async rzComment(request: Request): Promise<Response> {
		const active = this.#rzActive();
		if (active instanceof Response) return active;
		const body = await readJson(request);
		if (body instanceof Response) return body;
		const addressParam = typeof body.address === "string" ? body.address : null;
		const text = typeof body.text === "string" ? body.text : null;
		if (!addressParam) return apiError("invalid-request", "`address` is required.", 400);
		if (text === null) return apiError("invalid-request", "`text` is required (empty string deletes).", 400);
		const address = parseAddress(addressParam);
		if (address === null) return apiError("invalid-address", `"${addressParam}" is not an address.`, 400);
		const target = `0x${address.toString(16)}`;
		// Une donnée est une cible valide : le commentaire vit dans rizin (`CC`).
		const applied = await this.#rzApplyOne(active, "comment", `/address/${target}`, text);
		if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
		this.#rzJournalSave(active.id, journalRecord(this.#rzJournalLoad(active.id), applied.entry));
		await active.engine.persist(active.id);
		this.#rzBump(active.id);
		return json({ address: target, text });
	}

	/** Vrai si l'adresse tombe dans une fonction connue (bornes `aflj`). */
	async #rzWithinCode(active: { id: string; engine: RizinEngine }, address: number): Promise<boolean> {
		const functions = await this.#rzFunctions(active.id, active.engine);
		// Les tailles viennent de `aflj` : on les redemande en une passe courte.
		const raw = await active.engine.command(active.id, "aflj", { expectData: true });
		const start = raw.indexOf("[");
		if (start < 0) return false;
		const parsed = JSON.parse(raw.slice(start)) as Array<{ offset: number; size: number }>;
		return parsed.some((entry) => address >= entry.offset && address < entry.offset + Math.max(entry.size, 1)) ||
			functions.some((entry) => entry.address === address);
	}

	/** `GET /api/uv/index/names` — fonctions, imports et chaînes. */
	async indexNames(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			return json({ epoch: 0, engine: "ghidra", names: ghidraNames(context.model, context.map) });
		}
		if (activeId && this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const model = await this.#rzModel(active);
			return json({ epoch: 0, engine: "rizin", names: buildRizinNames(model) });
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** `GET /api/uv/index/exports` — peut être vide (c'est le cas de `ls`). */
	async indexExports(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			return json({ epoch: 0, engine: "ghidra", exports: ghidraExports(context.model, context.map) });
		}
		if (activeId && this.#engineOf(activeId) === "rizin") {
			const rzActive = this.#rzActive();
			if (rzActive instanceof Response) return rzActive;
			const model = await this.#rzModel(rzActive);
			return json({
				epoch: 0,
				engine: "rizin",
				exports: model.exports.map((entry) => ({
					name: entry.name,
					address: `0x${entry.address.toString(16)}`,
					...(entry.type === "FUNC" ? { target: functionLocation(entry.address) } : {}),
				})),
			});
		}
		const active = this.#activeBinary();
		if (active instanceof Response) return active;
		const bytes = readWholeFile(active.path);
		const exports = parsePeExports(bytes).map((entry) => ({
			name: entry.name,
			address: hex(entry.address),
			...(entry.target ? { target: entry.target } : {}),
		}));
		// Les exports viennent du fichier lui-même, pas d'un moteur.
		return json({ epoch: 0, exports });
	}

	/** `GET /api/uv/index/segments` — segments avec permissions réelles. */
	async indexSegments(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (activeId && this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			return json({ epoch: 0, engine: "ghidra", segments: ghidraSegments(context.model, context.map) });
		}
		if (activeId && this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const model = await this.#rzModel(active);
			return json({
				epoch: 0,
				engine: "rizin",
				segments: model.segments.map((entry) => ({
					name: entry.name,
					start: `0x${entry.start.toString(16)}`,
					end: `0x${entry.end.toString(16)}`,
					fileOffset: entry.fileOffset,
					fileSize: entry.fileSize,
					virtualSize: entry.memorySize,
					perms: entry.perms,
					functions: entry.functions,
				})),
			});
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** `GET /api/uv/disasm/lines?function=` — instructions, octets réels, commentaires. */
	/**
	 * Repli quand le désassembleur injecté n'expose pas `mapped` (tests) : les
	 * sections ELF rebasées par `buildAddressMap().base`. Le vrai désassembleur
	 * répond, lui, depuis rizin.
	 */
	#linearMappedFromSections(path: string, address: number): boolean {
		const bytes = readWholeFile(path);
		const base = buildAddressMap(bytes).base;
		const sections = parseSections(bytes)
			.map((section) => {
				if (section.address === null) return null;
				const start = Number.parseInt(section.address.replace(/^0x/, ""), 16) + base;
				return { start, end: start + section.fileSize };
			})
			.filter((entry): entry is { start: number; end: number } => entry !== null && Number.isFinite(entry.start));
		return sections.length === 0 || sections.some((section) => address >= section.start && address < section.end);
	}

	/** Noms de l'index du moteur actif : `Map<adresse hex, nom>`. */
	async #linearNames(): Promise<Map<number, string>> {
		const names = new Map<number, string>();
		const response = await this.indexNames();
		if (response.status !== 200) return names;
		const body = (await response.json()) as { names?: Array<{ address?: string; name?: string }> };
		for (const entry of body.names ?? []) {
			if (!entry.address || !entry.name) continue;
			const address = entry.address.startsWith("0x")
				? Number.parseInt(entry.address.slice(2), 16)
				: Number.parseInt(entry.address, 16);
			if (Number.isFinite(address)) names.set(address, entry.name);
		}
		return names;
	}

	/**
	 * Plages des fonctions du moteur actif, **par moteur** : `[première adresse,
	 * dernière adresse]` (bornes incluses).
	 *
	 * `size` ne suffit pas : l'index rizin n'en donne pas
	 * toujours, et `entry0` de rizin n'en a pas du tout — d'où des instructions
	 * du milieu de fonction sans propriétaire. rizin répond par ses **blocs**
	 * (`afbj`, ce qui gère aussi les fonctions non contiguës), ghidra par
	 * `entry + size`.
	 */
	async #linearRanges(activeId: string): Promise<Array<{ id: string; ranges: Array<[number, number]> }>> {
		const engine = this.#engineOf(activeId);
		if (this.#linearRangesInjected) return this.#linearRangesInjected(engine);
		if (engine === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return [];
			try {
				return (await active.engine.functionRanges(activeId)).map((entry) => ({
					id: entry.id,
					ranges: entry.ranges.map(([start, end]) => [start, end - 1] as [number, number]),
				}));
			} catch {
				return [];
			}
		}
		if (engine === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return [];
			return context.model.functions
				.map((fn) => {
					const raw = parseHex(fn.entry);
					if (raw === null) return null;
					const start = toServiceAddress(context.model, context.map, raw);
					return {
						id: serviceFunctionId(context.model, start),
						ranges: [[start, start + Math.max(fn.size, 1) - 1] as [number, number]],
					};
				})
				.filter((entry): entry is { id: string; ranges: Array<[number, number]> } => entry !== null);
		}
		// Moteur retiré : rizin et ghidra ont répondu plus haut.
		return [];
	}

	/**
	 * `GET /api/uv/disasm/linear?address=0x…&before=&after=`
	 *
	 * Listing **linéaire** à n'importe quelle adresse, valable pour les trois
	 * moteurs : rizin désassemble autour de l'adresse (sans analyse), et les
	 * noms/fonctions viennent de l'index du moteur actif.
	 */
	async disasmLinear(params: URLSearchParams): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const project = this.#store.get(activeId);
		if (!project) return apiError("project-not-found", "Project not found", 404);
		const raw = params.get("address");
		if (!raw || !/^0x[0-9a-fA-F]+$/.test(raw)) {
			return apiError("invalid-address", "The address must be hexadecimal, like 0x10017c0.", 400);
		}
		const address = Number.parseInt(raw.slice(2), 16);
		if (!Number.isFinite(address)) {
			return apiError("invalid-address", "The address must be hexadecimal, like 0x10017c0.", 400);
		}
		const clamp = (value: string | null, fallback: number, max: number): number => {
			if (value === null || value.length === 0) return fallback;
			const parsed = Number.parseInt(value, 10);
			if (!Number.isFinite(parsed) || parsed < 0) return fallback;
			return Math.min(parsed, max);
		};
		const before = clamp(params.get("before"), 0, 200);
		const after = clamp(params.get("after"), 20, 2000);
		const path = `${this.#projectsDir}/${activeId}/${project.name}`;

		// Hors segment chargé : 404, sans lancer quoi que ce soit.
		// Adresse chargée ? Le moteur du projet répond : `iSj` de rizin pour un projet rizin, la session
		// Ghidra (`mapped`) pour un projet Ghidra — aucun processus rizin n'est lancé pour ce dernier. Même
		// réponse quel que soit le moteur.
		const disassembler = this.#linearDisassembler(activeId);
		const mapped = disassembler.mapped
			? await disassembler.mapped(activeId, path, address)
			: this.#linearMappedFromSections(path, address);
		if (!mapped) {
			return apiError("address-not-mapped", `0x${address.toString(16)} is not in a loaded segment.`, 404);
		}

		let rawLines: LinearRawLine[];
		try {
			rawLines = await this.#linearDisassembler(activeId).lines(activeId, path, address, before, after);
		} catch (error) {
			return apiError("engine-down", `The linear disassembler did not answer: ${(error as Error).message}`, 503);
		}
		const names = await this.#linearNames();
		const functions = await this.#linearRanges(activeId);
		// G9 : commentaires d'adresse (ghidra seulement) ; contexte ou session indisponibles → aucun champ ajouté.
		let overlay = new Map<number, LineComments>();
		if (this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext().catch(() => null);
			if (context && !(context instanceof Response)) {
				overlay = await this.#commentsOverlay(
					context,
					rawLines.map((line) => ({
						address: Number.parseInt(line.address.replace(/^0x/, ""), 16),
						referenced: referencedAddresses(line.disasm),
					})),
				);
			}
		}
		const lines = rawLines.map((line) => {
			const lineAddress = Number.parseInt(line.address.replace(/^0x/, ""), 16);
			// Bornes **incluses** : une fonction couvre ses instructions, pas un
			// intervalle vide quand la taille manque.
			const owner = functions.find((entry) =>
				entry.ranges.some(([start, end]) => lineAddress >= start && lineAddress <= end));
			// Superposition des noms : même source que `/index/names`, pour que
			// `call 0x1001a10` se lise `call printf` hors fonction aussi.
			const disasm = line.disasm.replace(/0x([0-9a-fA-F]+)/g, (match, hex: string) => {
				const name = names.get(Number.parseInt(hex, 16));
				return name ?? match;
			});
			return {
				address: line.address,
				section: line.section,
				bytes: line.bytes,
				disasm,
				function: owner?.id ?? null,
				kind: line.kind ?? (line.code ? "code" : "undefined"),
				...(overlay.get(lineAddress) ?? {}),
			};
		});
		return json({ epoch: 0, engine: this.#engineOf(activeId), address: raw, lines });
	}


	async disasmLines(functionParam: string | null): Promise<Response> {
		const activeLinesId = this.#activeProjectId;
		if (activeLinesId && this.#engineOf(activeLinesId) === "ghidra") {
			// Contrat `DisasmLines` (adresse, section, octets) : le modèle Ghidra
			// le fournit directement, sans index de lecture.
			if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const disasm = ghidraDisasm(context.model, context.map, functionParam);
			if (!disasm) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
			const overlay = await this.#commentsOverlay(
				context,
				disasm.instructions.map((instruction) => ({
					address: Number.parseInt(instruction.address.replace(/^0x/, ""), 16),
					referenced: referencedAddresses(`${instruction.operands} ${instruction.target ?? ""}`),
				})),
			);
			const lines = disasm.instructions.map((instruction) => {
				const address = Number.parseInt(instruction.address.replace(/^0x/, ""), 16);
				return {
					address: instruction.address,
					section: ghidraSectionAt(context.model, context.map, address),
					bytes: instruction.bytes,
					...(overlay.get(address) ?? {}),
				};
			});
			return json({ epoch: 0, engine: "ghidra", function: disasm.function, lines });
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** `GET /api/uv/resolve?q=` — adresse ou nom vers fonction / instruction / donnée. */
	async resolve(query: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (!query || query.trim().length === 0) return apiError("invalid-request", "A query is required.", 400);
		if (this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			return json({ engine: "ghidra", ...ghidraResolve(context.model, context.map, query) });
		}
		if (this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const model = await this.#rzModel(active);
			return json({ engine: "rizin", ...resolveRizinModel(model, query) });
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	/** `GET /api/uv/xrefs/address?address=` — références call / jump / data. */
	async xrefsAddress(addressParam: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (!addressParam) return apiError("invalid-request", "An address is required.", 400);
		const parsed = parseAddress(addressParam);
		if (parsed === null) return apiError("invalid-address", `"${addressParam}" is not an address.`, 400);
		if (this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const model = await this.#rzModel(active);
			const raw = await this.#rzJson<Array<Record<string, unknown>>>(active, `axtj @ 0x${parsed.toString(16)}`);
			const refs = addressRefs(raw, model.functions, { instructionText: () => "" });
			// Texte réel de l'instruction référente (`pdj` par site, sites peu nombreux).
			for (const ref of refs) {
				try {
					const instruction = await this.#rzJson<Array<Record<string, unknown>>>(
						active,
						`pdj 1 @ ${ref.address}`,
					);
					const text = typeof instruction[0]?.disasm === "string" ? (instruction[0].disasm as string) : "";
					ref.text = cleanRizinSymbols(text, {
						nameAt: (address) =>
							model.functions.find((entry) => entry.address === address)?.name ?? null,
						functionAt: () => null,
					});
				} catch {
					// texte indisponible : la référence reste valide.
				}
			}
			return json({ epoch: 0, engine: "rizin", address: `0x${parsed.toString(16)}`, refs });
		}
		if (this.#engineOf(activeId) === "ghidra") {
			// Même contrat `AddressRef` que rizin : le panneau Xrefs de
			// l'interface n'a rien à savoir du moteur.
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const refs = ghidraAddressRefs(context.model, context.map, parsed);
			// G9 : commentaire repeatable de l'adresse demandée, répété sur chaque ligne (session absente : champ absent).
			const repeatable = refs.length === 0 ? undefined : (await this.#commentsOverlay(context, [{ address: parsed, referenced: [] }])).get(parsed)?.comments?.repeatable;
			return json({
				epoch: 0,
				engine: "ghidra",
				address: `0x${parsed.toString(16)}`,
				refs: repeatable === undefined ? refs : refs.map((ref) => ({ ...ref, comment: repeatable })),
			});
		}
		// rizin et ghidra ont répondu plus haut : il ne reste que le cas sans projet ouvert.
		return apiError("no-active-project", "No project is open. Open a project first.", 409);
	}

	#rzStoredOptions(projectId: string): Record<string, boolean | number> {
		return this.#readProjectJson<Record<string, boolean | number>>(projectId, "rizin-options.json") ?? {};
	}

	/** Applique les options stockées au premier C après (re)démarrage du moteur. */
	async #rzEnsureOptions(active: { id: string; engine: RizinEngine }): Promise<void> {
		if (this.#rzOptionsApplied.has(active.id)) return;
		const stored = this.#rzStoredOptions(active.id);
		for (const command of optionCommands(stored)) {
			await active.engine.command(active.id, command).catch(() => undefined);
		}
		this.#rzOptionsApplied.add(active.id);
	}

	/** `GET /api/uv/rizin/options` — valeurs effectives + bornes. */
	async rizinOptions(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		// Ghidra a aussi des options (`/decompiler/options`, G8) : cette route-ci reste propre à Rizin.
		if (this.#engineOf(activeId) !== "rizin" || !supports(this.#engineOf(activeId), "decompiler", "options")) {
			return apiError("unsupported-for-engine", "Decompiler options are only available for rizin projects.", 422);
		}
		const stored = this.#rzStoredOptions(activeId);
		return json({
			options: RZ_OPTION_SPECS.map((spec) => ({
				...spec,
				value: stored[spec.key] ?? spec.default,
			})),
		});
	}

	/** `PUT /api/uv/rizin/options` — `{ key, value }`, allowlist + bornes. */
	async setRizinOption(request: Request): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		// Ghidra a aussi des options (`/decompiler/options`, G8) : cette route-ci reste propre à Rizin.
		if (this.#engineOf(activeId) !== "rizin" || !supports(this.#engineOf(activeId), "decompiler", "options")) {
			return apiError("unsupported-for-engine", "Decompiler options are only available for rizin projects.", 422);
		}
		let body: unknown;
		try {
			body = await request.json();
		} catch {
			return apiError("invalid-request", "The body must be a JSON object.", 400);
		}
		const { key, value } = (body ?? {}) as { key?: unknown; value?: unknown };
		const validated = validateRzOption(key, value);
		if (!validated.ok) return apiError(validated.code, validated.message, validated.status);
		const active = this.#rzActive();
		if (active instanceof Response) return active;
		await active.engine.command(active.id, validated.command);
		const stored = { ...this.#rzStoredOptions(activeId), [validated.key]: validated.value };
		this.#writeProjectJson(activeId, "rizin-options.json", stored);
		this.#rzOptionsApplied.add(activeId);
		this.#rzBump(activeId);
		this.#rzInvalidateLists(activeId);
		return this.rizinOptions();
	}

	/** `GET /api/uv/display` — formats d'opérandes par projet. */
	async displayState(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		return json({ operands: this.#readProjectJson<Record<string, string>>(activeId, "display.json") ?? {} });
	}

	/** `PUT /api/uv/display` — `{ key, format }`, `format: null` revient au défaut. */
	async setDisplay(request: Request): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		let body: unknown;
		try {
			body = await request.json();
		} catch {
			return apiError("invalid-request", "The body must be a JSON object.", 400);
		}
		const { key, format } = (body ?? {}) as { key?: unknown; format?: unknown };
		if (typeof key !== "string" || key.length === 0) {
			return apiError("invalid-request", "key is required.", 400);
		}
		if (format !== null && format !== "hex" && format !== "dec" && format !== "char") {
			return apiError("invalid-request", 'format must be "hex", "dec", "char" or null.', 400);
		}
		const operands = this.#readProjectJson<Record<string, string>>(activeId, "display.json") ?? {};
		if (format === null) delete operands[key];
		else operands[key] = format;
		this.#writeProjectJson(activeId, "display.json", operands);
		return json({ operands });
	}

	/** Lit un petit fichier JSON du projet actif (`null` s'il n'existe pas). */
	#readProjectJson<T>(projectId: string, name: string): T | null {
		const path = join(this.#projectsDir, projectId, name);
		if (!existsSync(path)) return null;
		try {
			return JSON.parse(readFileSync(path, "utf8")) as T;
		} catch {
			return null;
		}
	}

	/** Écriture atomique (fichier temporaire puis renommage). */
	#writeProjectJson(projectId: string, name: string, value: unknown): void {
		const directory = join(this.#projectsDir, projectId);
		mkdirSync(directory, { recursive: true });
		const path = join(directory, name);
		const temporary = `${path}.tmp`;
		writeFileSync(temporary, JSON.stringify(value));
		renameSync(temporary, path);
	}

	/** `GET /api/uv/types` — primitifs et types nommés, pour l'autocomplétion. */
	async types(query: URLSearchParams = new URLSearchParams()): Promise<Response> {
		const activeTypes = this.#activeProjectId;
		if (activeTypes && this.#engineOf(activeTypes) === "ghidra") {
			// Ghidra : la vraie liste du gestionnaire de types (`types.list`), `name`/`kind`/`size` en tête
			// de chaque entrée pour l'autocomplétion historique ; `GET /types` reste lisible sans analyse C.
			const context = await this.#typesContext("list");
			if (context instanceof Response) return context;
			const payload: Record<string, unknown> = {};
			for (const key of ["category", "q", "kind"]) {
				const value = query.get(key);
				if (value) payload[key] = value;
			}
			const result = await this.#typesCall(context, "types.list", payload);
			if (result instanceof Response) return result;
			return json({
				epoch: this.#ghidraEpochs.get(context.id) ?? 0,
				engine: "ghidra",
				types: result.types ?? [],
				categories: result.categories ?? ["/"],
			});
		}
		const activeIdForTypes = this.#activeProjectId;
		if (activeIdForTypes && this.#engineOf(activeIdForTypes) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const primitives = [
				"void", "char", "short", "int", "long", "long long", "int8_t", "int16_t", "int32_t",
				"int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "ssize_t",
				"float", "double", "bool", "char *",
			];
			let declared: Array<{ name: string; kind: TypeEntry["kind"]; size?: number }> = [];
			try {
				const list = await this.#rzJson<Array<Record<string, unknown>>>(active, "tj");
				declared = list
					.filter((entry) => typeof entry.type === "string")
					.map((entry) => {
						const kind =
							entry.kind === "struct" || entry.kind === "union" || entry.kind === "enum"
								? entry.kind
								: entry.kind === "typedef"
									? "typedef"
									: "primitive";
						return {
							name: entry.type as string,
							kind: kind as TypeEntry["kind"],
							...(typeof entry.size === "number" && entry.size > 0 ? { size: entry.size / 8 } : {}),
						};
					});
			} catch {
				declared = [];
			}
			const seen = new Set<string>();
			const types: TypeEntry[] = [];
			for (const entry of declared) {
				if (seen.has(entry.name)) continue;
				seen.add(entry.name);
				types.push(entry);
			}
			for (const name of primitives) {
				if (seen.has(name)) continue;
				seen.add(name);
				types.push({ name, kind: "primitive" });
			}
			types.sort((left, right) => left.name.localeCompare(right.name));
			return json({ epoch: 0, engine: "rizin", types });
		}
		return apiError("not-implemented-for-engine", "Not implemented for this engine.", 501);
	}

/** `GET /api/uv/edits/current?target=…` — nom et type courants d'une cible. */
	async editCurrent(target: string | null): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (!target) return apiError("invalid-target", "A target is required.", 400);
		if (this.#engineOf(activeId) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			// `/function/0x…/return` porte un **type**, pas un nom : la cible se lit
			// comme une variable (c'est ce que l'éditeur de type attend).
			// Globale, type de retour : ce sont des **valeurs** (`Variable`), pas
			// une fonction — l'éditeur de type lit `type`, pas `name`.
			const isValueTarget = /\/(return|global)\/|\/global$/.test(target) || /\/return$/.test(target);
			const isReturn = isValueTarget;
			const kind = isReturn
				? "variable"
				: /\/local\//.test(target)
					? "variable"
					: /\/param\//.test(target)
						? "argument"
						: "function";
			const value = this.#ghidraValueOf(
				context.model,
				imageBaseOf(context.model) ?? 0,
				context.map.base,
				kind === "function" ? "rename" : "retype",
				target,
			);
			if (value === null) return apiError("unsupported-target", `"${target}" is not known in this engine.`, 422);
			// Une fonction expose aussi son **commentaire** : l'interface préremplit
			// « Comment function… » avec. Forme stable : `""` quand il n'y en a pas,
			// pour toutes les écritures de cible (avec ou sans suffixe d'espace).
			if (kind === "function") {
				const wantedFunction = Number.parseInt((/0x([0-9a-fA-F]+)/.exec(target) ?? ["", "0"])[1]!, 16);
				const owner = context.model.functions.find((candidate) => {
					const raw = parseHex(candidate.entry);
					return raw !== null && raw - (imageBaseOf(context.model) ?? 0) + context.map.base === wantedFunction;
				});
				// `signature` : chaîne canonique, préremplissage de « Edit signature… ».
				return json({
					target,
					kind,
					name: value,
					comment: owner?.comment ?? "",
					signature: owner?.signature ?? "",
				});
			}
			return json({ target, kind, type: value });
		}
		if (this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const parsed = this.#rzParseTarget(target);
			if (!parsed) return apiError("unsupported-target", `The location "${target}" is not supported by the Rizin engine.`, 422);
			if (parsed.kind === "var") {
				const variables = await this.#rzVariables(active, parsed.functionAddress);
				const type = variables.get(parsed.name);
				if (type === undefined) return apiError("unsupported-target", `"${parsed.name}" is not a Rizin variable.`, 422);
				return json({ target, name: parsed.name, type, kind: "variable" });
			}
			if (parsed.kind === "address") {
				const comment = (await active.engine.command(active.id, `CC. @ 0x${parsed.address.toString(16)}`)).trim();
				return json({ target, kind: "address", comment: comment.length > 0 ? comment : null });
			}
			const info = await this.#rzJson<Array<Record<string, unknown>>>(active, `afij @ 0x${parsed.address.toString(16)}`);
			const name = typeof info[0]?.name === "string" ? (info[0].name as string) : null;
			const rawSignature = typeof info[0]?.signature === "string" ? (info[0].signature as string) : "";
			const prototype = rawSignature.replace(/;\s*$/, "").trim();
			// afij n'a pas de type de retour : on ne l'invente pas (le client le lit dans le C)
			const signature = prototype.length === 0 ? null : prototype;
			return json({ target, name: displayName(name, parsed.address), kind: "function", ...(signature ? { signature } : {}) });
		}
		return apiError("not-implemented-for-engine", "Not implemented for this engine.", 501);
	}




	// --------------------------------------------------------------- interne

	#newId(): string {
		for (;;) {
			const id = randomUUID().replace(/-/g, "").slice(0, 10);
			if (!this.#store.has(id)) return id;
		}
	}

	/** Vue renvoyée par l'API : `elapsedMs` est recalculé tant que l'analyse tourne. */
	#view(project: Project): Project {
		// Projet d'un moteur retiré : on ne migre pas, on le montre en échec. La
		// vue est calculée, jamais écrite dans le store.
		if (isRemovedEngine(project)) {
			return {
				...project,
				engine: "rizin",
				status: "failed",
				error: ENGINE_REMOVED,
				analysis: "default",
			};
		}
		// `engine` est toujours `rizin` ou `ghidra` : l'interface n'a pas à deviner.
		const engine = project.engine === "ghidra" ? "ghidra" : "rizin";
		// `analysis` n'a de sens que pour ghidra : les autres moteurs n'en
		// portent pas, et l'interface lit `default` comme « comme avant ».
		const analysis: AnalysisMode =
			engine !== "ghidra" ? "default" : project.analysis === "full" ? "full" : "default";
		// G5 : un projet ghidra expose toujours son `loader` (`auto` pour ceux d'avant) ; rizin n'en porte pas.
		const base: Project = {
			...project,
			engine,
			analysis,
			// G11 : les surcharges d'analyseurs de l'import, `{}` si aucune (et toujours pour les autres moteurs).
			analyzers: engine === "ghidra" ? (project.analyzers ?? {}) : {},
			...(engine === "ghidra" ? { loader: project.loader ?? "auto" } : {}),
		};
		if (project.status === "analyzing" && project.startedAt) {
			return { ...base, elapsedMs: Date.now() - Date.parse(project.startedAt) };
		}
		return base;
	}

	#finish(project: Project, status: Project["status"], error?: string, code?: string): void {
		project.status = status;
		project.finishedAt = new Date().toISOString();
		project.elapsedMs = project.startedAt ? Date.parse(project.finishedAt) - Date.parse(project.startedAt) : 0;
		if (error) project.error = error;
		if (code) project.code = code;
		this.#store.put(project);
	}

	/** Démarre l'analyse suivante si la file est libre. */
	#pump(): void {
		if (this.#current) return;
		const id = this.#queue.shift();
		if (id === undefined) return;

		const project = this.#store.get(id);
		// Projet supprimé ou annulé pendant qu'il attendait : on passe au suivant.
		if (!project || project.status !== "queued") {
			this.#pump();
			return;
		}

		project.status = "analyzing";
		project.startedAt = new Date().toISOString();
		this.#store.put(project);

		// Deux moteurs : rizin (analyse complète en arrière-plan puis cache de
		// lecture sur le volume) et ghidra (`model.json` sur le volume).
		const handle =
			project.engine === "rizin"
				? this.#rizinStarter
					? this.#rizinStarter({
							id,
							name: project.name,
							path: `${this.#projectsDir}/${id}/${project.name}`,
							timeoutMs: project.timeoutMs,
						})
					: this.#startRizinPreload(project)
				: this.#startGhidraAnalysis(project);
		this.#current = { id, handle };

		void handle.done.then((outcome) => {
			const fresh = this.#store.get(id);
			this.#current = null;
			if (fresh) {
				if (outcome.status === "ready") this.#finish(fresh, "ready");
				else if (outcome.status === "cancelled") this.#finish(fresh, "cancelled");
				else this.#finish(fresh, "failed", outcome.error, outcome.code);
			}
			this.#pump();
		});
	}

	/** Arrêt propre : analyse en cours annulée, moteurs arrêtés. */
	async shutdown(): Promise<void> {
		// Moteurs Rizin : aucun processus ne doit survivre à l'arrêt du service.
		await this.#rizin?.stopAll();
		for (const task of this.#analysisTasks.values()) task.stop();
		this.#scriptRuns.abandon();
		this.#diffRuns.abandon();
		await this.#ghidra?.closeSession();
		if (this.#current) {
			this.#current.handle.cancel();
			await this.#current.handle.done;
		}
	}

	get activeProjectId(): string | null {
		return this.#activeProjectId;
	}
}

/** Installation de Ghidra : `UV_GHIDRA_HOME`, sinon déduite d'`analyzeHeadless` (`<home>/support/analyzeHeadless`). */
function ghidraHomeFromEnv(): string {
	if (process.env.UV_GHIDRA_HOME) return process.env.UV_GHIDRA_HOME;
	return dirname(dirname(process.env.UV_GHIDRA_ANALYZE ?? "/ghidra/support/analyzeHeadless"));
}

/** Options d'import validées → champs du projet (rien d'autre que ce qui a été demandé, `loader` toujours). */
function importOptionsRecord(options: ImportOptions): Pick<Project, "language" | "compiler" | "loader" | "baseAddress"> {
	return {
		loader: options.loader,
		...(options.language ? { language: options.language } : {}),
		...(options.compiler ? { compiler: options.compiler } : {}),
		...(options.baseAddress ? { baseAddress: options.baseAddress } : {}),
	};
}

/** Le chemin inverse : ce que le projet stocké demande à `analyzeHeadless`. */
function projectImportOptions(project: Project): ImportOptions {
	return {
		loader: project.loader === "raw" ? "raw" : "auto",
		...(project.language ? { language: project.language } : {}),
		...(project.compiler ? { compiler: project.compiler } : {}),
		...(project.baseAddress ? { baseAddress: project.baseAddress } : {}),
	};
}

/** Identifiant C valide pour un renommage. */
const C_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Délai du décompilateur (contrat : 60 s par défaut, `504 engine-timeout`). */
const RZ_DECOMPILE_TIMEOUT_MS = Number(process.env.UV_RZ_DECOMPILE_TIMEOUT_MS ?? 60_000);

/** Course entre une promesse et un délai : le C peut être long. */
const withTimeoutEither = async <T>(promise: Promise<T>, timeoutMs: number): Promise<T> => {
	let timer: ReturnType<typeof setTimeout> | undefined;
	try {
		return await Promise.race([
			promise,
			new Promise<never>((_resolve, reject) => {
				timer = setTimeout(() => reject(new Error("timeout")), timeoutMs);
			}),
		]);
	} finally {
		if (timer) clearTimeout(timer);
	}
};

/** Corps JSON d'une requête, ou une réponse 400. */
const readJson = async (request: Request): Promise<Record<string, unknown> | Response> => {
	try {
		const body = (await request.json()) as unknown;
		if (typeof body !== "object" || body === null) {
			return apiError("invalid-request", "The body must be a JSON object.", 400);
		}
		return body as Record<string, unknown>;
	} catch {
		return apiError("invalid-request", "The body must be a JSON object.", 400);
	}
};

/**
 * Dernière ligne `ApplyEdit: ERROR …` du log d'édition : c'est la cause exacte à
 * remonter au client, jamais un message générique.
 */
function lastScriptError(log: string): string {
	const line = log
		.split("\n")
		.filter((entry) => entry.includes("ApplyEdit: ERROR"))
		.at(-1);
	return line ? line.replace(/^.*ApplyEdit: ERROR /, "").trim() : "no explicit error in the script log";
}

/**
 * Délai maximal d'attente d'une ré-export de modèle Ghidra à l'ouverture
 * (migration de version) : au-delà, `open` répond `engine-restarting` (503) et
 * l'interface peut réessayer, plutôt que de bloquer sur un PE de 191 Mo.
 */
const GHIDRA_MIGRATION_WAIT_MS = 120_000;
