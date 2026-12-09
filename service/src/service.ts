/**
 * Orchestration : file d'attente unique, cycle de vie des projets, daemon unique.
 *
 * Règles du contrat (docs/CONTRACT-bloc1.md) appliquées ici :
 *  - une seule analyse à la fois (le moteur est mono-cœur et sature la machine) ;
 *  - une seule daemon à la fois : le storage local de rev.ng ne gère qu'un
 *    projet, donc `open` arrête le daemon précédent avant d'en démarrer un autre ;
 *  - l'état survit au redémarrage (`store`) ;
 *  - le relais ne transmet jamais `x-project-id`.
 */
import { countRefsByIndexMap, countRizinRefs, RefCountCache, withRefCounts } from "./string-refs";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { randomUUID, createHash } from "node:crypto";
import {
	ANALYSIS_TIMEOUT_MS,
	FULL_ANALYSIS_TIMEOUT_MS,
	CACHE_DIR,
	DAEMON_START_TIMEOUT_MS,
	ENGINE_BASE,
	ENGINE_DIGEST,
	ENGINE_LOG_MAX_BYTES,
	ENGINE_QUEUE_TIMEOUT_MS,
	LOGS_DIR,
	MAX_UPLOAD_BYTES,
	PROJECTS_DIR,
	REVNG_BIN,
	SERVICE_VERSION,
	STATE_FILE,
} from "./config";
import { startAnalysis, startDaemon, waitForDaemon, type AnalysisHandle, type AnalysisOutcome, type DaemonHandle } from "./engine";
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
import { GhidraEngine } from "./engines/ghidra-engine";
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
	ghidraDecompile,
	ghidraDisasm,
	ghidraResolve,
	ghidraSegmentAt,
	ghidraSegments,
	ghidraStringAt,
	ghidraStringUses,
	ghidraRefCounts,
	ghidraStrings,
	searchGhidraModel,
	type GhidraModel,
} from "./engines/ghidra-model";
import { cleanRizinSymbols, cleanSymbolName } from "./engines/rizin-format";
import { decodeRefText, refOfOperands, stringRefResolver, type RefResolver } from "./engines/inline-refs";
import { LinearDisassembler, type LinearRawLine } from "./engines/linear-disasm";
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
	symbolsFromRevng,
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
	completeUv,
	currentFromHelp,
	currentUv,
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
import { buildAddressMap } from "./engines/address-map";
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
import { Indexer, readModelSnapshot, parseTar } from "./indexer";
import { buildTypeObject, canonicalTypeSpacing, formatTypeObject, parseTypeExpression, PRIMITIVES, type TypeEntry, type TypeObject } from "./model-types";
import {
	changesToDiff,
	collateralChanges,
	renameTypedef,
	splitParameters,
	touchesArgument,
	withParameterType,
} from "./revng-ctype";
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
	engineLogMaxBytes?: number;
	engineQueueTimeoutMs?: number;
	analysisTimeoutMs?: number;
	/** Délai minimal avant de retenter un `axlj` en échec. */
	refCountRetryMs?: number;
	maxUploadBytes?: number;
	revngBin?: string;
	engineBase?: string;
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
	daemonStartTimeoutMs?: number;
	version?: string;
	engineDigest?: string;
	/**
	 * Injectable pour les tests : lance l'analyse **rizin** (faux analyseur).
	 * En production, la file passe par `#startRizinPreload`.
	 */
	rizinStarter?: (project: { id: string; name: string; path: string; timeoutMs: number }) => AnalysisHandle;
	/** Binaire rizin (les tests branchent un faux répondant de pipe). */
	rizinBin?: string;
	/** Injectable pour les tests : démarre une analyse et rend un handle. */
	analysisStarter?: typeof startAnalysis;
	/** Injectable pour les tests : démarre le daemon. */
	daemonStarter?: typeof startDaemon;
	/** Injectable pour les tests : attend le daemon. */
	daemonWaiter?: typeof waitForDaemon;
}

/** Comparaison de signatures tolérante aux espaces (`char*` = `char *`). */
function squashSpaces(value: string): string {
	return value.replace(/\s+/g, " ").replace(/\s*\*\s*/g, " *").trim();
}

export class UltravioletService {
	readonly #store: ProjectStore;
	readonly #projectsDir: string;
	/** Moteur Rizin : un processus par projet, créé à l'ouverture. */
	#rizin: RizinEngine | null = null;
	#ghidra: GhidraEngine | null = null;
	readonly #cacheDir: string;
	readonly #logsDir: string;
	readonly #history: EditHistoryStore;
	readonly #engineLogMaxBytes: number;
	readonly #engineQueueTimeoutMs: number;
	readonly #analysisTimeoutMs: number;
	readonly #maxUploadBytes: number;
	readonly #revngBin: string;
	readonly #engineBase: string;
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
	readonly #daemonStartTimeoutMs: number;
	readonly #version: string;
	readonly #engineDigest: string;
	readonly #analysisStarter: typeof startAnalysis;
	readonly #rizinStarter: ServiceOptions["rizinStarter"];
	readonly #rizinBin: string;
	readonly #daemonStarter: typeof startDaemon;
	readonly #daemonWaiter: typeof waitForDaemon;

	#queue: string[] = [];
	#current: { id: string; handle: AnalysisHandle } | null = null;
	#daemon: DaemonHandle | null = null;
	#daemonAlive = false;
	/**
	 * Projet réellement servi par le daemon courant. Indispensable : un daemon
	 * vivant peut être celui d'un AUTRE projet (c'était le bug : `open(B)`
	 * répondait 200 et le relais servait le modèle de A).
	 */
	#daemonProjectId: string | null = null;
	/** Projet visé par le démarrage en cours (un seul à la fois). */
	#startingProjectId: string | null = null;
	/** Redémarrage en cours : évite que dix requêtes relancent dix daemons. */
	#restarting: Promise<boolean> | null = null;
	#activeProjectId: string | null = null;
	/** File du moteur : une requête en vol, priorité aux requêtes interactives. */
	#engineBusy = false;
	#interactiveQueue: Array<() => void> = [];
	#backgroundQueue: Array<() => void> = [];
	/** Index de lecture (docs/CONTRACT-read.md). */
	readonly #indexer: Indexer;

	#emu: EmuManager | null = null;
	readonly #emuDir: string;
	readonly #emuOptions: ServiceOptions["emu"];
	readonly #emuSymbolsOverride: ServiceOptions["emuSymbols"];

	constructor(options: ServiceOptions = {}) {
		const projectsDir = options.projectsDir ?? PROJECTS_DIR;
		// Les sessions d'émulation vivent à côté des projets (…/emu), donc un
		// `projectsDir` surchargé les déplace aussi (tests, autre volume).
		this.#emuDir = options.emuDir ?? (options.projectsDir ? join(dirname(options.projectsDir), "emu") : "/data/emu");
		this.#emuOptions = options.emu;
		this.#emuSymbolsOverride = options.emuSymbols;
		this.#projectsDir = projectsDir;
		this.#cacheDir = options.cacheDir ?? CACHE_DIR;
		this.#store = new ProjectStore(options.stateFile ?? STATE_FILE);
		// Par défaut, les journaux vivent à côté des projets (…/logs), ce qui suit
		// automatiquement un `projectsDir` surchargé (tests, autre volume).
		this.#logsDir =
			options.logsDir ?? (options.projectsDir ? join(dirname(options.projectsDir), "logs") : LOGS_DIR);
		this.#engineLogMaxBytes = options.engineLogMaxBytes ?? ENGINE_LOG_MAX_BYTES;
		this.#engineQueueTimeoutMs = options.engineQueueTimeoutMs ?? ENGINE_QUEUE_TIMEOUT_MS;
		this.#history = new EditHistoryStore(this.#projectsDir);
		this.#indexer = new Indexer({
			projectsDir: this.#projectsDir,
			binaryPath: (projectId) => {
				const project = this.#store.get(projectId);
				if (!project) return null;
				return join(this.#projectsDir, projectId, basename(project.name));
			},
			runBackground: async <T>(job: () => Promise<T>): Promise<T | null> => {
				const result = await this.#withEngineLock(job, "background");
				return result instanceof Response ? null : result;
			},
			fetchModel: async () => {
				const response = await this.#engineJson("/api/model", { timeoutMs: 120_000 });
				if (!response || response.status !== 200) return null;
				const body = response.body as { epoch?: unknown; model?: unknown };
				if (typeof body?.model !== "string" || typeof body.epoch !== "number") return null;
				return { epoch: body.epoch, yaml: body.model };
			},
			fetchEmitC: async (locations) => {
				const response = await this.#engineArtifact("emit-c", locations);
				if (!response) return null;
				const files = parseTar(response);
				const pages = new Map<string, string>();
				const decoder = new TextDecoder();
				// Le tar du daemon nomme ses entrées « /function/0x… » : on normalise
				// pour que l'indexeur retrouve la location sans se soucier du préfixe.
				for (const [name, bytes] of files) {
					pages.set(name.replace(/^\/+/, ""), decoder.decode(bytes));
				}
				return pages;
			},
			fetchDisassemble: async (locations) => {
				const response = await this.#engineArtifact("disassemble", locations);
				if (!response) return null;
				const pages = new Map<string, string>();
				const decoder = new TextDecoder();
				for (const [name, bytes] of parseTar(response)) {
					pages.set(name.replace(/^\/+/, ""), decoder.decode(bytes));
				}
				return pages;
			},
			log: (message) => console.error(`[index] ${message}`),
		});
		this.#analysisTimeoutMs = options.analysisTimeoutMs ?? ANALYSIS_TIMEOUT_MS;
		this.#rzRefCounts = new RefCountCache(options.refCountRetryMs);
		this.#maxUploadBytes = options.maxUploadBytes ?? MAX_UPLOAD_BYTES;
		this.#revngBin = options.revngBin ?? REVNG_BIN;
		this.#engineBase = options.engineBase ?? ENGINE_BASE;
		this.#linearInjected = options.linearDisassembler ?? null;
		this.#linearRangesInjected = options.linearFunctionRanges ?? null;
		this.#daemonStartTimeoutMs = options.daemonStartTimeoutMs ?? DAEMON_START_TIMEOUT_MS;
		this.#version = options.version ?? SERVICE_VERSION;
		this.#engineDigest = options.engineDigest ?? ENGINE_DIGEST;
		this.#analysisStarter = options.analysisStarter ?? startAnalysis;
		this.#rizinStarter = options.rizinStarter;
		this.#rizinBin = options.rizinBin ?? process.env.UV_RIZIN_BINARY ?? "rizin";
		this.#daemonStarter = options.daemonStarter ?? startDaemon;
		this.#daemonWaiter = options.daemonWaiter ?? waitForDaemon;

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
		const bytes = new Uint8Array(await uploaded.arrayBuffer());
		return this.#createFromBytes(basename(uploaded.name || "binary"), bytes, engineValue, analysisValue as AnalysisMode);
	}

	/**
	 * Crée un projet à partir d'octets déjà en mémoire. Extrait de `create` pour
	 * que le **fork** (`/patches/fork`) réutilise exactement le même chemin
	 * (disque, store, file d'analyse, vue).
	 */
	#createFromBytes(
		name: string,
		bytes: Uint8Array,
		engine: "revng" | "rizin" | "ghidra",
		analysis: AnalysisMode,
	): Response {
		const id = this.#newId();
		const dir = `${this.#projectsDir}/${id}`;
		mkdirSync(dir, { recursive: true });
		writeFileSync(`${dir}/${name}`, bytes);

		const project: Project = {
			id,
			name,
			size: bytes.byteLength,
			sha256: createHash("sha256").update(bytes).digest("hex"),
			// Rizin a maintenant un vrai préchargement (avenant 1) : analyse en
			// arrière-plan dans la même file que rev.ng, donc `queued` comme lui.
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
			await this.#stopDaemon();
			await this.closeProjectEngine(id);
			this.#activeProjectId = null;
		} else {
			// Projet supprimé sans être actif : son processus rizin, s'il tourne
			// encore, doit partir avec lui.
			await this.closeProjectEngine(id);
		}
		this.#store.delete(id);
		rmSync(`${this.#projectsDir}/${id}`, { recursive: true, force: true });
		return new Response(null, { status: 204 });
	}

	/** Moteur d'un projet (les projets antérieurs sont `revng`). */
	#engineOf(projectId: string): EngineName {
		const engine = this.#store.get(projectId)?.engine;
		if (engine === "rizin") return "rizin";
		if (engine === "ghidra") return "ghidra";
		return "revng";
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

	/** Listing linéaire (rizin sans analyse), créé à la demande. */
	#linear: LinearDisassembler | null = null;

	#linearDisassembler(): Partial<LinearDisassembler> & Pick<LinearDisassembler, "lines"> {
		if (this.#linearInjected) return this.#linearInjected;
		this.#linear ??= new LinearDisassembler({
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
		});
		return this.#ghidra;
	}

	/**
	 * Analyse Ghidra en arrière-plan : même cycle que rev.ng et Rizin
	 * (`analyzing` → `ready`). On attend la **sortie du processus** puis on
	 * vérifie `model.json` : aucun sondage, et le délai du projet s'applique.
	 */
	#startGhidraAnalysis(project: Project): AnalysisHandle {
		const engine = this.#ghidraEngine();
		const path = `${this.#projectsDir}/${project.id}/${project.name}`;
		let cancelled = false;
		const done = (async (): Promise<AnalysisOutcome> => {
			try {
				await engine.start(project.id, path, project.analysis ?? "default");
				if (cancelled) return { status: "cancelled" };
				const finished = await Promise.race([
					engine.completion(project.id),
					new Promise<false>((resolve) => setTimeout(() => resolve(false), project.timeoutMs)),
				]);
				if (cancelled) return { status: "cancelled" };
				if (!finished) {
					await engine.stop(project.id);
					return { status: "failed", error: "Ghidra analysis failed: model.json was not produced in time." };
				}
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
		return { id: activeId, model, map: buildAddressMap(readWholeFile(path)), path };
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
			// Cible : une **fonction** (avec ou sans `:Code_x86_64`), rien d'autre.
			if (!/\/function\/0x[0-9a-fA-F]+(:Code_x86_64)?$/.test(target)) {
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
		return json({
			action,
			target,
			// Structure : `before` vient du moteur (état réel de l'unité).
			before: isStructure ? (result.before ?? before) : before,
			after: applied,
			engine: "ghidra",
			code: result.code,
			...(reexportMs === null ? {} : { reexportMs }),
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
		let model: { functions?: Array<Record<string, unknown>> };
		try {
			model = JSON.parse(readFileSync(modelPath, "utf8")) as { functions?: Array<Record<string, unknown>> };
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
			if (mergeFunctionSnapshot(functions, entry, snapshot)) writeFileSync(modelPath, JSON.stringify(model));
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
		action: "rename" | "comment" | "retype" | "signature" | StructureAction | "restore",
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
			// Un **seul** formateur de type, comme pour rev.ng : sans cela la même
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
		return json({ action: intent.action, target: entry.target, value: intent.value, engine: "ghidra", code: result.code, canUndo: next.undo.length > 0, canRedo: next.redo.length > 0 });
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

	/** Réponse `EditState` (même forme que rev.ng). */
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
		if (this.#engineOf(activeId) !== "rizin") {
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
		if (this.#engineOf(activeId) !== "rizin") {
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
	 * et reconstruit, comme `INDEX_FORMAT_VERSION` côté rev.ng : sans cela, un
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

	/**
	 * Résolveur des références en ligne pour une lecture **rev.ng** : chaînes et
	 * noms de l'index, plus les fonctions du modèle. Quand ces tables ne sont pas
	 * encore écrites, le résolveur reste vide et **aucune** instruction ne porte
	 * `ref` — c'est la limite documentée de rev.ng.
	 */
	#readRefResolver(
		active: { id: string },
		epoch: number,
		functions: Iterable<{ address: string; name: string }>,
	): RefResolver {
		const strings = new Map<number, string>();
		for (const entry of this.#indexer.readNewest<StringEntry[]>(active.id, "strings.json", epoch) ?? []) {
			const address = Number.parseInt(entry.address.replace(/^0x/, ""), 16);
			if (Number.isFinite(address)) strings.set(address, decodeRefText(entry.value));
		}
		const names = new Map<number, string>();
		for (const entry of this.#indexer.readNewest<Array<{ address: string; name: string }>>(active.id, "names.json", epoch) ?? []) {
			const address = Number.parseInt(entry.address.replace(/^0x/, ""), 16);
			if (Number.isFinite(address) && entry.name) names.set(address, entry.name);
		}
		const entries = new Map<number, string>();
		for (const fn of functions) {
			const address = Number.parseInt(fn.address, 16);
			// rev.ng nomme beaucoup de fonctions par leur adresse : ce n'est pas un
			// nom, et l'afficher répéterait `address` en commentaire.
			if (Number.isFinite(address) && fn.name && fn.name !== fn.address) entries.set(address, fn.name);
		}
		return stringRefResolver({ strings, names, functions: entries });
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

		// Ouvrir le projet déjà actif ne veut pas dire que le daemon tourne encore :
		// il a pu planter (c'est arrivé en usage réel). On vérifie donc l'état
		// réel du processus avant de répondre « déjà ouvert ».
		if (this.#activeProjectId === id && this.#daemonServes(id)) {
			return json({ engineBase: "/api/uv/engine" });
		}

		// Changement de projet : la construction d'index en cours est abandonnée
		// et le moteur du projet quitté est arrêté (un processus rizin ne doit pas
		// survivre à la fermeture de son projet).
		if (this.#activeProjectId !== id) {
			this.#indexer.cancel();
			const previous = this.#activeProjectId;
			if (previous) await this.closeProjectEngine(previous);
		}
		// Un projet rizin n'a pas de daemon rev.ng : c'est le processus rizin qui sert.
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
			return json({ engine: "ghidra" });
		}
		this.#activeProjectId = id;
		// `open` est explicite : on attend le démarrage en cours plutôt que de
		// répondre « réessaie », et on n'en lance jamais un second.
		const restarted = await this.#ensureDaemon(id, "wait");
		if (!restarted.ok) {
			this.#activeProjectId = null;
			return apiError(restarted.code, restarted.message, 503);
		}
		// L'index de lecture démarre avec l'ouverture (contrat).
		const epoch = await this.#withEngineLock(() => this.#engineEpoch());
		if (typeof epoch === "number") this.#indexer.schedule(id, epoch);
		return json({ engineBase: "/api/uv/engine" });
	}

	// ---------------------------------------------------------------- relais

	async relay(path: string, request: Request): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);

		// Le daemon a pu mourir (plantage) : on le relance une fois avant de
		// répondre. Un redémarrage déjà en cours donne un 503 retryable plutôt
		// qu'une attente de 30 s dans le navigateur.
		// Daemon mort : relance. Si une relance est déjà en cours, on répond
		// `engine-restarting` (le client réessaie) au lieu de la doubler — deux
		// relances simultanées tueraient le daemon fraîchement démarré.
		// Défense en profondeur : le daemon doit servir CE projet, pas un autre.
		if (!this.#daemonServes(activeId)) {
			const ensured = await this.#ensureDaemon(activeId, "fail-fast");
			if (!ensured.ok) return apiError(ensured.code, ensured.message, 503);
		}

		// Corps lu une seule fois : la requête peut être rejouée après un
		// redémarrage, un flux déjà consommé ne serait plus lisible.
		const hasBody = request.method !== "GET" && request.method !== "HEAD";
		const body = hasBody ? await request.arrayBuffer() : undefined;

		// Une seule requête en vol vers le daemon. Le moteur n'a pas à encaisser
		// le parallélisme de l'interface (C + asm + CFG demandés ensemble) : on
		// sérialise et on borne l'attente.
		const attempt = () => this.#withEngineLock(() => this.#forward(path, request, body));
		let response = await attempt();

		// Course possible : le daemon vient de mourir, le service ne l'a pas encore
		// vu (`exited` non observé) et le fetch échoue. On relance une fois.
		if (response === null) {
			const ensured = await this.#ensureDaemon(activeId, "fail-fast");
			response = ensured.ok
				? await attempt()
				: apiError(ensured.code, ensured.message, 503);
		}

		if (response === null) {
			return apiError(
				"engine-down",
				"The engine daemon is not answering. Open the project again or check the engine log.",
				503,
			);
		}
		return response;
	}

	/** `null` = daemon injoignable (connexion refusée), à distinguer d'un 5xx. */
	async #forward(
		path: string,
		request: Request,
		body: ArrayBuffer | undefined,
	): Promise<Response | null> {
		const headers = new Headers(request.headers);
		// Le storage local de rev.ng refuse `x-project-id` (500) : on ne le transmet
		// jamais, même si un client l'envoie par erreur.
		headers.delete("x-project-id");
		headers.delete("host");
		headers.delete("content-length");

		let upstream: Response;
		try {
			upstream = await fetch(`${this.#engineBase}${path}`, {
				method: request.method,
				headers,
				body,
				redirect: "manual",
			});
		} catch {
			// Connexion refusée : le daemon est mort (ou pas encore prêt).
			this.#daemonAlive = false;
			return null;
		}

		// Les erreurs internes du daemon sortent en traceback texte : on les
		// remplace par une erreur JSON stable, en conservant le statut.
		if (upstream.status >= 500) {
			await upstream.body?.cancel();
			return apiError("engine-error", "Engine internal error", upstream.status);
		}

		// Corps lu dans le verrou (et non en flux) : la sérialisation doit couvrir
		// la requête entière, pas seulement l'envoi des en-têtes.
		const responseBody = await upstream.arrayBuffer();
		const passthrough = new Headers();
		const contentType = upstream.headers.get("content-type");
		if (contentType) passthrough.set("content-type", contentType);
		const configHash = upstream.headers.get("x-pypeline-configuration-hash");
		if (configHash) passthrough.set("x-pypeline-configuration-hash", configHash);

		return new Response(responseBody, { status: upstream.status, headers: passthrough });
	}

	/**
	 * Une seule requête à la fois vers le daemon, avec deux priorités.
	 *
	 * Les travaux d'index tournent en priorité `background` : ils ne prennent la
	 * main que si aucune requête interactive n'attend, et rendent la main entre
	 * deux lots. Un `emit-c` demandé par l'interface passe donc devant l'index —
	 * c'est la règle « l'indexation ne bloque jamais l'affichage du code ».
	 */
	async #withEngineLock<T>(
		run: () => Promise<T>,
		priority: "interactive" | "background" = "interactive",
	): Promise<T | Response> {
		const acquired = await this.#acquireEngine(priority, this.#engineQueueTimeoutMs);
		if (!acquired) {
			return apiError(
				"engine-busy",
				"The engine is busy with another request. Retry when it is free.",
				503,
			);
		}
		try {
			return await run();
		} finally {
			acquired();
		}
	}

	/** Rend le jeton, ou null si le délai d'attente est dépassé. */
	async #acquireEngine(
		priority: "interactive" | "background",
		timeoutMs: number,
	): Promise<(() => void) | null> {
		const release = (): void => {
			this.#engineBusy = false;
			const next = this.#interactiveQueue.length > 0 ? this.#interactiveQueue : this.#backgroundQueue;
			const waiter = next.shift();
			if (waiter) {
				this.#engineBusy = true;
				waiter();
			}
		};

		const canTake = (): boolean =>
			!this.#engineBusy && (priority === "interactive" || this.#interactiveQueue.length === 0);

		if (canTake()) {
			this.#engineBusy = true;
			return release;
		}

		const queue = priority === "interactive" ? this.#interactiveQueue : this.#backgroundQueue;
		let granted = false;
		const grantedPromise = new Promise<boolean>((resolve) => {
			const waiter = (): void => {
				granted = true;
				resolve(true);
			};
			queue.push(waiter);
			setTimeout(() => {
				if (granted) return;
				const index = queue.indexOf(waiter);
				if (index >= 0) queue.splice(index, 1);
				resolve(false);
			}, timeoutMs);
		});

		const ok = await grantedPromise;
		return ok ? release : null;
	}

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
			return json({ epoch: 0, state: "ready", done: total, total });
		}

		// Réponse immédiate tant qu'un état existe pour ce projet : `status` est
		// interrogé en boucle par l'interface pendant l'indexation, il ne doit
		// jamais attendre un lot du moteur.
		const known = this.#indexer.status(activeId);
		if (known && known.state === "building") return json(known);
		if (known && known.state === "failed") return json(known);
		if (known && known.state === "ready" && this.#indexer.has(activeId, known.epoch)) return json(known);
		// Index absent, incomplet ou d'un format antérieur (migration d'image,
		// volume restauré, /data nettoyé) : on abandonne l'état en mémoire et on
		// reconstruit — l'état renvoyé ne dit jamais « ready » à ce moment-là.
		if (known) this.#indexer.cancel();

		const epoch = await this.#currentEpoch(activeId);
		if (epoch instanceof Response) return epoch;
		this.#indexer.schedule(activeId, epoch);
		const status: IndexStatus = this.#indexer.status(activeId) ?? {
			epoch,
			state: "building",
			done: 0,
			total: 0,
		};
		return json(status.state === "ready" && !this.#indexer.has(activeId, status.epoch) ? { epoch, state: "building", done: 0, total: 0 } : status);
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
		const snapshot = await this.#modelSnapshot();
		if (snapshot instanceof Response) return snapshot;
		// Relais PLT : l'index les connaît (`relays.json`), le modèle non. Lu
		// sans exiger que l'index soit prêt : la route reste servie depuis le
		// modèle, `relayOf` est simplement absent tant que l'index se construit.
		const relays = activeId
			? this.#indexer.readLatest<Record<string, { address: string; importTarget: string }>>(activeId, "relays.json")
			: null;
		const relayMap = relayMapFrom(relays);
		return json({ epoch: snapshot.epoch, functions: annotateRelays(snapshot.functions, relayMap) });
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
		const snapshot = await this.#modelSnapshot();
		if (snapshot instanceof Response) return snapshot;
		return json({ epoch: snapshot.epoch, imports: snapshot.imports });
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
		// Projet Rizin : `izj`, même format que rev.ng (contrat `rizin-4`).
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
		const epoch = await this.#currentEpoch(activeId);
		if (epoch instanceof Response) return epoch;

		const strings = this.#indexer.read<StringEntry[]>(activeId, "strings.json", epoch);
		if (strings === null) return this.#indexPending(activeId, epoch);
		const index = this.#indexer.read<Record<string, AddressRef[]>>(activeId, "address-xrefs.json", epoch);
		return json({ epoch, strings: index === null ? strings : withRefCounts(strings, countRefsByIndexMap(index)) });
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
		const epoch = await this.#currentEpoch(projectId);
		if (epoch instanceof Response) return [];
		const functions = this.#indexer.read<FunctionEntry[]>(projectId, "functions.json", epoch);
		return functions ? symbolsFromRevng(functions) : [];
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
			const map = buildAddressMap(file);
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

	/** `engineSync` : rev.ng ne voit pas les patchs à chaud (contrat). */
	#patchView(projectId: string): { patches: Patch[]; engineSync: "live" | "stale" } {
		const file = this.#patchesOf(projectId);
		return {
			patches: [...file.patches].sort((left, right) => left.offset - right.offset),
			engineSync: this.#engineOf(projectId) === "revng" ? "stale" : "live",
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
		const epoch = await this.#currentEpoch(activeId);
		if (epoch instanceof Response) return null;
		const functions = this.#indexer.read<FunctionEntry[]>(activeId, "functions.json", epoch);
		return functions === undefined || functions === null ? null : functions.length;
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
		const offset = buildAddressMap(file).toFileOffset(address);
		if (offset === null) {
			return { code: "unmapped-address", message: `no file bytes are mapped at ${addressParam}.`, status: 404 };
		}
		const kind = body.kind;
		if (kind !== "bytes" && kind !== "asm" && kind !== "nop" && kind !== "invert") {
			return { code: "invalid-request", message: '`kind` must be "bytes", "asm", "nop" or "invert".', status: 400 };
		}
		const linear = this.#linearDisassembler();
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
		const linear = this.#linearDisassembler();
		if (typeof linear.applyBytes === "function") {
			await linear.applyBytes(activeId, path, planned.address, Buffer.from(planned.bytes).toString("hex")).catch(() => undefined);
		}
		writePatchFile(this.#patchPath(activeId), { format: 1, patches: list });
		const view = this.#patchView(activeId);
		const after = await this.#functionCount(activeId);
		return json({
			patch: merged.patch,
			patches: view.patches,
			engineSync: view.engineSync,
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
				engineSync: this.#patchView(activeId).engineSync,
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
			engineSync: this.#patchView(activeId).engineSync,
			effects: { reload: true, functionsChanged: before !== null && after !== null && before !== after },
		});
	}

	/**
	 * `POST /api/uv/patches/fork` — nouveau projet, même moteur, octets patchés
	 * (le fork rev.ng, qui ne sait pas patcher à chaud).
	 */
	async patchFork(request: Request): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const project = this.#store.get(activeId);
		if (!project) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		let name = `${project.name}-patched`;
		try {
			const body = (await request.json()) as { name?: unknown };
			if (typeof body?.name === "string" && body.name.trim() !== "") name = basename(body.name.trim());
		} catch {
			// Corps absent : nom par défaut.
		}
		const source = join(this.#projectsDir, activeId, project.name);
		const patched = applyOverlay(readWholeFile(source), 0, this.#patchesOf(activeId).patches);
		const engine = project.engine ?? (this.#engineOf(activeId) as "revng" | "rizin" | "ghidra");
		return this.#createFromBytes(name, patched, engine, project.analysis ?? "default");
	}

	/**
	 * Applique tous les patchs du projet au processus du listing linéaire (cache
	 * d'io). Idempotent : `wx` réécrit les mêmes octets.
	 */
	async #syncLinear(activeId: string, binaryPath: string): Promise<void> {
		const linear = this.#linearDisassembler();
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
		const linear = this.#linearDisassembler();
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
	 * ghidra : pas encore (P2) ; rev.ng : rien (vues marquées « stale »).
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
				format: context.model.format ?? detectFormat(bytes),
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

		const epoch = await this.#currentEpoch(active.id);
		if (epoch instanceof Response) return epoch;
		const segments = this.#indexer.read<Segment[]>(active.id, "segments.json", epoch);
		if (segments === null) return this.#indexPending(active.id, epoch);
		// Les en-têtes donnent les adresses du fichier d'origine (0x4ce0 pour une
		// PIE) ; rev.ng la charge à 0x400000 : les adresses de sections sont
		// exprimées dans l'espace de rev.ng, celui de `locate`, des fonctions et
		// des chaînes.
		const rebased = rebaseSections(
			sections,
			segments.map((segment) => ({
				address: hex(segment.startAddress),
				memorySize: segment.virtualSize || segment.fileSize,
				fileOffset: segment.startOffset,
				fileSize: segment.fileSize,
				flags: `r${segment.executable ? "-x" : "--"}`,
			})),
		);
		// Permissions réelles : celles des sections qui recouvrent le segment,
		// lues dans les en-têtes ELF/PE (le modèle n'expose que IsExecutable).
		const permissions = buildSegments(
			segments.map((segment) => ({
				startAddress: segment.startAddress,
				startOffset: segment.startOffset,
				fileSize: segment.fileSize,
				virtualSize: segment.virtualSize,
			})),
			sections,
			[],
		);

		return json({
			name: active.project.name,
			size: bytes.byteLength,
			sha256: active.project.sha256,
			format,
			sections: rebased,
			segments: segments.map((segment, index) => ({
				address: `0x${segment.startAddress.toString(16)}`,
				memorySize: segment.virtualSize || segment.fileSize,
				fileOffset: segment.startOffset,
				fileSize: segment.fileSize,
				// Permissions réelles (en-têtes ELF/PE), plus de `r--` uniforme.
				flags: permissions[index]?.perms ?? `r${segment.executable ? "-x" : "--"}`,
			})),
		});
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
			const mapped = buildAddressMap(readWholeFile(active.path)).toFileOffset(address);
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
				function: owner ? { id: `/function/${hex(owner.address)}:Code_x86_64`, name: owner.name } : null,
				string: string ? { address: string.address, value: string.value } : null,
			});
		}
		const active = this.#activeBinary();
		if (active instanceof Response) return active;
		if (addressParam === null && offsetParam === null) {
			return apiError("invalid-range", "address or offset is required.", 400);
		}
		const epoch = await this.#currentEpoch(active.id);
		if (epoch instanceof Response) return epoch;
		const segments = this.#indexer.read<Segment[]>(active.id, "segments.json", epoch);
		const ranges = this.#indexer.read<Record<string, FunctionRange>>(active.id, "ranges.json", epoch);
		const strings = this.#indexer.read<StringEntry[]>(active.id, "strings.json", epoch);
		if (segments === null || ranges === null || strings === null) {
			return this.#indexPending(active.id, epoch);
		}
		const modelSegments: BinarySegment[] = segments.map((segment) => ({
			address: `0x${segment.startAddress.toString(16)}`,
			memorySize: segment.virtualSize || segment.fileSize,
			fileOffset: segment.startOffset,
			fileSize: segment.fileSize,
			flags: `r${segment.executable ? "-x" : "--"}`,
		}));
		// Sections dans l'espace de rev.ng (voir binaryInfo).
		const sections = rebaseSections(parseSections(readWholeFile(active.path)), modelSegments);
		const size = statSync(active.path).size;

		let offset: number | null = null;
		let address: number | null = null;
		if (addressParam !== null) {
			address = parseAddress(addressParam);
			if (address === null) return apiError("invalid-range", "address must look like 0x401000.", 400);
			const mapped = segmentForAddress(address, modelSegments);
			if (!mapped) {
				return apiError("unmapped-address", `no file bytes are mapped at ${hex(address)}.`, 404);
			}
			offset = mapped.offset;
		} else {
			const parsed = Number(offsetParam);
			if (!Number.isInteger(parsed) || parsed < 0 || parsed >= size) {
				return apiError("invalid-range", `offset must be an integer between 0 and ${size - 1}.`, 400);
			}
			offset = parsed;
			const mapped = segmentForOffset(offset, modelSegments);
			address = mapped ? mapped.address : null;
		}

		const section = sectionForOffset(offset, sections);
		let functionRef: { id: string; name: string } | null = null;
		if (address !== null) {
			// Le plus petit bloc qui contient l'adresse ; à taille égale, la
			// fonction dont l'entrée **est** ce bloc (code partagé par plusieurs
			// fonctions, cas réel sur `ls` : `0x404670` et `0x406c00`).
			let best: { id: string; name: string; size: number; owned: boolean } | null = null;
			for (const [id, range] of Object.entries(ranges)) {
				for (const [start, end] of range.blocks) {
					if (address < start || address > end) continue;
					const size = end - start;
					const entryAddress = Number.parseInt(id.replace("/function/", "").split(":")[0] ?? "", 16);
					const owned = entryAddress === start;
					const better =
						!best ||
						size < best.size ||
						(size === best.size && owned && !best.owned) ||
						(size === best.size && owned === best.owned && id < best.id);
					if (better) best = { id, name: range.name, size, owned };
					break;
				}
			}
			if (best) functionRef = { id: best.id, name: best.name };
		}

		let stringRef: { address: string; value: string } | null = null;
		const probe = address ?? null;
		// Une suite d'octets exécutables peut ressembler à du texte (« AWAVAUATUSH »
		// est un prologue x86) : seules les chaînes hors sections exécutables sont
		// proposées, sinon le hex viewer annoncerait une chaîne dans du code.
		const executable = sections
			.filter((section) => section.flags.includes("x") && section.address !== null)
			.map((section) => {
				const start = Number.parseInt(section.address!, 16);
				return [start, start + section.fileSize] as const;
			});
		const inCode = (value: number): boolean =>
			executable.some(([start, end]) => value >= start && value < end);
		for (const entry of strings) {
			const base = Number.parseInt(entry.address, 16);
			const width = entry.encoding === "utf-16le" ? 2 : 1;
			const span = Math.max(entry.length, 1) * width;
			const inside =
				probe !== null
					? probe >= base && probe < base + span
					: offset !== null && offset >= entry.fileOffset && offset < entry.fileOffset + span;
			if (inside && !inCode(base)) {
				stringRef = { address: entry.address, value: entry.value };
				break;
			}
		}

		return json({
			offset,
			address: address === null ? null : hex(address),
			section: section ? section.name : null,
			function: functionRef,
			string: stringRef,
		});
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
		// Projet Rizin : `axtj`, même format que rev.ng (contrat `rizin-4`).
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
		const epoch = await this.#currentEpoch(activeId);
		if (epoch instanceof Response) return epoch;
		// `/string/<address>` : utilisations d'une chaîne, calculées pendant la
		// construction de l'index (aucune requête au moteur ici).
		if (target.startsWith("/string/")) {
			const uses = this.#indexer.read<Record<string, XrefEntry[]>>(activeId, "string-uses.json", epoch);
			if (uses === null) return this.#indexPending(activeId, epoch);
			const address = parseAddress(target.slice("/string/".length));
			if (address === null) return apiError("invalid-target", "target must be /string/<address>", 400);
			const key = `0x${address.toString(16)}`;
			return json({ epoch, target, callers: uses[key] ?? [] });
		}

		const xrefs = this.#indexer.read<Record<string, XrefEntry[]>>(activeId, "xrefs.json", epoch);
		if (xrefs === null) return this.#indexPending(activeId, epoch);
		return json({ epoch, target, callers: xrefs[target] ?? [] });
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
			return json({ epoch: 0, engine: "ghidra", query: wanted, results, truncated: results.length >= limit });
		}
		if (this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const model = await this.#rzModel(active);
			const results = searchRizinModel(model, wanted, limit);
			return json({ epoch: 0, engine: "rizin", q: wanted, results, truncated: results.length >= limit });
		}

		const epoch = await this.#currentEpoch(activeId);
		if (epoch instanceof Response) return epoch;
		const code = this.#indexer.read<Record<string, { name: string; lines: string[] }>>(
			activeId,
			"code.json",
			epoch,
		);
		if (code === null) return this.#indexPending(activeId, epoch);

		const needle = wanted.toLowerCase();
		const results: SearchHit[] = [];
		let truncated = false;
		for (const [location, entry] of Object.entries(code)) {
			for (let index = 0; index < entry.lines.length; index += 1) {
				const line = entry.lines[index]!;
				if (!line.toLowerCase().includes(needle)) continue;
				if (results.length >= limit) {
					truncated = true;
					break;
				}
				results.push({
					function: location,
					name: entry.name,
					line: index + 1,
					text: line.trim().slice(0, SEARCH_LINE_LENGTH),
				});
			}
			if (truncated) break;
		}
		return json({ epoch, query: wanted, results, truncated });
	}

	/** Réponse 202 : l'index de cette epoch se construit encore. */
	/**
	 * Réponse `202` quand une donnée d'index manque : la reconstruction est
	 * relancée et l'état renvoyé est **toujours** « building », jamais « ready »
	 * (sinon l'interface interroge sans fin — incident de migration `uv-integ`).
	 */
	#indexPending(projectId: string, epoch: number): Response {
		this.#indexer.schedule(projectId, epoch);
		const current = this.#indexer.status(projectId);
		const status: IndexStatus =
			current && current.state !== "ready"
				? current
				: {
						epoch,
						state: current?.state === "failed" ? "failed" : "building",
						done: current?.done ?? 0,
						total: current?.total ?? 0,
						...(current?.error ? { error: current.error } : {}),
					};
		return json({ status }, 202);
	}

	/** Epoch courante, en s'assurant que le daemon sert bien le projet actif. */
	async #currentEpoch(activeId: string): Promise<number | Response> {
		if (!this.#daemonServes(activeId)) {
			const ensured = await this.#ensureDaemon(activeId, "fail-fast");
			if (!ensured.ok) return apiError(ensured.code, ensured.message, 503);
		}
		const epoch = await this.#withEngineLock(() => this.#engineEpoch());
		if (epoch instanceof Response) return epoch;
		if (epoch === null) return apiError("engine-down", "The engine daemon is not answering.", 503);
		return epoch;
	}

	/** Modèle courant, indexé pour les listes immédiates. */
	async #modelSnapshot(): Promise<{ epoch: number; functions: FunctionEntry[]; imports: ImportEntry[] } | Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		const epoch = await this.#currentEpoch(activeId);
		if (epoch instanceof Response) return epoch;

		const cached = this.#indexer.snapshot(activeId, epoch);
		if (cached) return { epoch, functions: cached.functions, imports: cached.imports };

		const response = await this.#withEngineLock(() =>
			this.#engineJson("/api/model", { timeoutMs: 120_000 }),
		);
		if (response instanceof Response) return response;
		if (!response || response.status !== 200) {
			return apiError("engine-down", "The engine did not return the model.", 503);
		}
		const body = response.body as { model?: unknown };
		if (typeof body?.model !== "string") {
			return apiError("engine-down", "The engine did not return the model.", 503);
		}
		const snapshot = readModelSnapshot(body.model, epoch);
		return { epoch: snapshot.epoch, functions: snapshot.functions, imports: snapshot.imports };
	}

	/** `emit-c` en tar pour un lot de fonctions (utilisé par l'indexeur). */
	/** Artefact à une époque imposée, hors file (appelé quand la file est déjà tenue). */
	async #artifactAt(artifact: string, epoch: number, locations: string[]): Promise<Map<string, string> | null> {
		try {
			const response = await fetch(`${this.#engineBase}/api/artifact`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ artifact, epoch, format: "tar", objects: locations }),
				signal: AbortSignal.timeout(300_000),
			});
			if (response.status !== 200) {
				await response.body?.cancel();
				return null;
			}
			const pages = new Map<string, string>();
			const decoder = new TextDecoder();
			for (const [name, bytes] of parseTar(new Uint8Array(await response.arrayBuffer()))) {
				pages.set(name.replace(/^\/+/, ""), decoder.decode(bytes));
			}
			return pages;
		} catch {
			return null;
		}
	}

	/** Type tel que le C l'écrit dans la déclaration de `name`, ou `null`. */
	#declaredType(page: string, name: string): string | null {
		const text = ptmlToText(page);
		const pattern = new RegExp(`^\\s*(.+?)\\s*\\b${name.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\$&")}\\b\\s*[;=]`, "m");
		const match = pattern.exec(text);
		return match ? match[1]!.replace(/\s+/g, " ").trim() : null;
	}

	async #engineArtifact(artifact: string, locations: string[]): Promise<Uint8Array | null> {
		const epoch = await this.#engineEpoch();
		if (epoch === null) return null;
		try {
			const response = await fetch(`${this.#engineBase}/api/artifact`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ artifact, epoch, format: "tar", objects: locations }),
				signal: AbortSignal.timeout(300_000),
			});
			if (response.status !== 200) {
				await response.body?.cancel();
				return null;
			}
			return new Uint8Array(await response.arrayBuffer());
		} catch {
			this.#daemonAlive = false;
			return null;
		}
	}

	// --------------------------------------------------------------- édition

	/** `GET /api/uv/edits` — état de l'historique pour le projet actif. */
	async editState(): Promise<Response> {
		const activeId = this.#activeProjectId;
		if (!activeId) return apiError("no-active-project", "No project is open. Open a project first.", 409);
		if (this.#engineOf(activeId) === "rizin") return json(this.#rzEditState(activeId));
		if (this.#engineOf(activeId) === "ghidra") {
			// Le journal ghidra est déjà sur disque (`edits.json`) : aucun daemon à
			// interroger. Sans cette branche, l'ouverture d'un projet ghidra déjà
			// édité répondait 503 et les boutons Undo/Redo étaient faux.
			return json(ghidraEditState(this.#history.load(activeId)));
		}

		if (!this.#daemonServes(activeId)) {
			const ensured = await this.#ensureDaemon(activeId, "fail-fast");
			if (!ensured.ok) return apiError(ensured.code, ensured.message, 503);
		}
		const epoch = await this.#withEngineLock(() => this.#engineEpoch());
		if (epoch instanceof Response) return epoch;
		if (epoch === null) return apiError("engine-down", "The engine daemon is not answering.", 503);
		return json(this.#editStateFor(activeId, epoch));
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
		const { action, target, value } = body as { action?: unknown; target?: unknown; value?: unknown };
		const structuralAction = typeof action === "string" && isStructureAction(action);
		const functionAction = action === "set-cc" || action === "noreturn" || action === "clear-noreturn";
		const globalAction =
			action === "create-global" ||
			action === "convert-global" ||
			action === "rename-global" ||
			action === "retype-global" ||
			action === "delete-global" ||
			action === "rename-flag";
		const typeAction = action === "create-type" || action === "edit-type" || action === "delete-type";
		if (action !== "rename" && action !== "comment" && action !== "retype" && action !== "signature" && !structuralAction && !functionAction && !globalAction && !typeAction) {
			return apiError(
				"unsupported-target",
				`Action "${String(action)}" is not supported in this release (rename, comment, retype, signature, create-function, delete-function, disassemble, undefine, define-data, define-string, set-cc, noreturn, clear-noreturn, create-global, convert-global, rename-global, retype-global, delete-global, rename-flag, create-type, edit-type, delete-type).`,
				422,
			);
		}
		// Opérations structurelles : par moteur, selon ce que le moteur sait faire.
		//  - rizin : tout sauf `disassemble` (contrat) ;
		//  - rev.ng : `create-function` et `delete-function` seulement (diff sur
		//    `/Functions`) ;
		//  - ghidra : tout.
		if (structuralAction) {
			const engine = this.#engineOf(activeId);
			if (engine === "rizin" && action === "disassemble") {
				return apiError("unsupported-for-engine", "\"disassemble\" is not available for the rizin engine.", 422);
			}
			if (engine === "revng" && action !== "create-function" && action !== "delete-function") {
				return apiError(
					"unsupported-for-engine",
					`"${String(action)}" is not available for the revng engine (create-function, delete-function only).`,
					422,
				);
			}
		}
		// La signature complète n'existe que côté ghidra : rizin et rev.ng la
		// refusent comme le reste de leurs éditions non portées.
		if (action === "signature" && this.#engineOf(activeId) === "revng") {
			return apiError("not-implemented-for-engine", "Full signature editing is only available for the ghidra and rizin engines.", 501);
		}
		if (functionAction) {
			if (this.#engineOf(activeId) !== "rizin") {
				return apiError("unsupported-for-engine", "\"set-cc\", \"noreturn\" and \"clear-noreturn\" are only available for rizin projects.", 422);
			}
			if (typeof target !== "string" || target.length === 0) {
				return apiError("invalid-request", "The target must be a PTML location string.", 400);
			}
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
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
			if (this.#engineOf(activeId) !== "rizin") {
				return apiError("unsupported-for-engine", "Global/data edits are only available for rizin projects.", 422);
			}
			if (typeof target !== "string" || target.length === 0) {
				return apiError("invalid-request", "The target must be a PTML location string.", 400);
			}
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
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
			if (this.#engineOf(activeId) !== "rizin") {
				return apiError("unsupported-for-engine", "Type edits are only available for rizin projects.", 422);
			}
			if (typeof target !== "string" || target.length === 0) {
				return apiError("invalid-request", "A target is required.", 400);
			}
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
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
			return this.#ghidraApply(activeId, action, target, value);
		}
		if (typeof target !== "string" || target.length === 0) {
			return apiError("invalid-request", "The target must be a PTML location string.", 400);
		}
		// Inatteignable : la signature a déjà répondu plus haut (ghidra seul).
		// Ce garde ne sert qu'à rétrécir le type pour la suite.
		if (action === "signature") {
			return apiError("not-implemented-for-engine", "Full signature editing is only available for the ghidra engine.", 501);
		}
		// Actions structurelles : rizin (journal + rejeu) ou rev.ng (diff).
		if (structuralAction) {
			if (typeof value !== "string") return apiError("invalid-request", "A value is required.", 400);
			if (this.#engineOf(activeId) === "rizin") {
				const active = this.#rzActive();
				if (active instanceof Response) return active;
				const applied = await this.#rzApplyOne(active, action as RzStructureAction, target, value);
				if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
				const journal = journalRecord(this.#rzJournalLoad(activeId), applied.entry);
				this.#rzJournalSave(activeId, journal);
				this.#rzInvalidateLists(activeId);
				return json(this.#rzEditState(activeId));
			}
			return this.#revngStructure(activeId, action as StructureAction, target, value);
		}
		const validation = action === "rename" ? validateRename(value) : validateComment(value);
		if (!validation.ok) return apiError(validation.code, validation.message, 400);
		const wanted = value as string;

		if (this.#engineOf(activeId) === "rizin") {
			const active = this.#rzActive();
			if (active instanceof Response) return active;
			const applied = await this.#rzApplyOne(active, action, target, wanted);
			if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
			const journal = journalRecord(this.#rzJournalLoad(activeId), applied.entry);
			this.#rzJournalSave(activeId, journal);
			this.#rzInvalidateLists(activeId);
			return json(this.#rzEditState(activeId));
		}

		if (!this.#daemonServes(activeId)) {
			const ensured = await this.#ensureDaemon(activeId, "fail-fast");
			if (!ensured.ok) return apiError(ensured.code, ensured.message, 503);
		}

		const outcome = await this.#withEngineLock(() =>
			this.#applyIntent(activeId, action, target, wanted),
		);
		return outcome;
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
			if (this.#engineOf(activeId) !== "rizin") {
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

		if (command.kind === "native") {
			if (engine !== "rizin") {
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
				const disassembler = this.#linearDisassembler();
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
		const navigate = action === "create-function" ? `/function/${edit.address}:Code_x86_64` : null;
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

		const history = this.#history.load(activeId);
		const source = direction === "undo" ? history.undo : history.redo;
		const entry = source.at(-1);
		if (!entry) {
			return apiError(
				direction === "undo" ? "nothing-to-undo" : "nothing-to-redo",
				direction === "undo" ? "There is nothing to undo." : "There is nothing to redo.",
				409,
			);
		}

		if (!this.#daemonServes(activeId)) {
			const ensured = await this.#ensureDaemon(activeId, "fail-fast");
			if (!ensured.ok) return apiError(ensured.code, ensured.message, 503);
		}

		const outcome = await this.#withEngineLock(async (): Promise<Response> => {
			// L'historique appartient au projet que le moteur sert réellement : sans
			// cette vérification, un changement de projet en cours de route ferait
			// écrire l'annulation dans le `edits.json` d'un autre projet.
			const servedId = this.#daemonProjectId;
			if (servedId !== activeId || !this.#daemonServes(activeId)) {
				return apiError(
					"engine-restarting",
					"The engine is switching project. Retry in a few seconds.",
					503,
				);
			}

			const model = await this.#readModel();
			if (model === null) return apiError("engine-down", "The engine daemon is not answering.", 503);

			// Ajout/retrait de fonction : l'annulation est l'opération inverse, et
			// le contrôle se fait sur la **présence** de la fonction, pas sur une
			// valeur de modèle (`currentValue` ne connaît pas `/Functions`).
			if (entry.action === "create-function" || entry.action === "delete-function") {
				const address = parseAddressTarget(entry.target);
				if (address === null) return apiError("unsupported-target", `Cannot address target "${entry.target}".`, 422);
				const wantsFunction = direction === "undo" ? entry.action === "delete-function" : entry.action === "create-function";
				const applied = await this.#revngFunctionDiff(address, wantsFunction);
				if (!applied.ok) {
					return apiError(
						applied.status === 409 ? "history-conflict" : applied.code,
						applied.status === 409
							? `The model no longer matches the history (${applied.message})`
							: applied.message,
						applied.status,
					);
				}
				const next = this.#history.load(servedId);
				const stack = direction === "undo" ? next.undo : next.redo;
				const moved = stack.pop();
				if (moved) (direction === "undo" ? next.redo : next.undo).push(moved);
				this.#history.save(servedId, next);
				this.#indexer.schedule(servedId, applied.epoch);
				return json(this.#editStateFor(servedId, applied.epoch));
			}

			const target = parseLocation(entry.target);
			if (!target) return apiError("unsupported-target", `Cannot address target "${entry.target}".`, 422);

			const expected = direction === "undo" ? entry.after : entry.before;
			const wanted = direction === "undo" ? entry.before : entry.after;
			// Le même contexte que l'édition d'origine : les variables locales ne sont
			// pas dans le modèle, leur type vient du C.
			const context = target.kind === "localVariable" ? await this.#localsContext(target.functionId, model) : {};
			if (context instanceof Response) return context;
			const actual = currentValue(target, entry.action, model.index, context);
			if (actual !== expected) {
				return apiError(
					"history-conflict",
					`The model no longer matches the history (expected ${JSON.stringify(expected)}, found ${JSON.stringify(actual)}). Reload and try again.`,
					409,
				);
			}

			// `translate` relit le modèle : il produit donc exactement le diff
			// inverse (ou d'origine) sans avoir à stocker les diffs.
			const translation = translate(entry.action, target, wanted ?? "", model.index, context);
			if (!translation.ok) {
				return apiError(translation.code, translation.message, translation.code === "name-conflict" ? 409 : 422);
			}
			// Même règle que pour une édition neuve : un retype d'argument qui change
			// la forme du type repasse par edit-c-type, donc l'annulation et le
			// rétablissement régénèrent le C de la même façon.
			const replay = translation.translation;
			const structuralReplay =
				entry.action === "retype" &&
				target.kind === "argument" &&
				replay.changes.some((change) => change.kind === "type");
			const applied = structuralReplay
				? await this.#retypeArgumentViaC(target.definitionId, target.index, replay.after ?? "", invertChanges(replay.changes), model)
				: await this.#applyDiff(replay.changes, model.epoch);
			if (!applied.ok) return apiError(applied.code, applied.message, applied.status);

			const next = this.#history.load(servedId);
			const stack = direction === "undo" ? next.undo : next.redo;
			const moved = stack.pop();
			if (moved) (direction === "undo" ? next.redo : next.undo).push(moved);
			this.#history.save(servedId, next);
			this.#indexer.schedule(servedId, applied.epoch);
			return json(this.#editStateFor(servedId, applied.epoch));
		});
		return outcome;
	}

	/**
	 * Traduit puis applique une intention, et enregistre l'entrée d'historique.
	 * Appelé sous le verrou du moteur.
	 */
	/**
	 * Variables locales d'une fonction, avec leur type écrit par rev.ng.
	 * Une requête `emit-c` par édition de variable locale : c'est la seule source
	 * de `Location` (le modèle ne la contient pas avant la première édition).
	 */
	async #localsContext(
		functionId: string,
		model: { index: ModelIndex; epoch: number },
	): Promise<TranslationContext | Response> {
		// Pas de #withEngineLock ici : #engineArtifact lit déjà l'époque via la file
		// du moteur, et un second passage dans la même file se bloquerait (le verrou
		// n'est pas réentrant) — mesuré : 503 engine-down systématique.
		const response = await this.#engineArtifact("emit-c", [`/function/${functionId}`]);
		if (!response || response instanceof Response) {
			return apiError("engine-down", "The engine daemon is not answering.", 503);
		}
		const files = parseTar(response);
		const decoder = new TextDecoder();
		const page = files.get(`function/${functionId}`) ?? files.get(`/function/${functionId}`);
		if (!page) {
			return apiError("engine-down", `The engine did not return the C of "${functionId}".`, 503);
		}
		const variables = extractLocalVariables(decoder.decode(page), functionId);
		const locals = new Map<string, { name: string; location: string[]; type: TypeObject | null }>();
		for (const [key, entry] of variables) {
			let type: TypeObject | null = null;
			if (entry.typeText) {
				const parsed = parseTypeExpression(entry.typeText);
				if (parsed.ok) {
					const built = buildTypeObject(parsed.spelled, model.index.definitions, { allowVoid: false });
					if (built.ok) type = built.type;
				}
			}
			locals.set(key, { name: entry.name, location: entry.location, type });
		}
		return { locals };
	}

	// ------------------------------------------------------------- navigation

	/** Données communes aux routes de navigation, ou la réponse d'erreur à renvoyer. */
	async #navData(): Promise<
		| Response
		| {
				epoch: number;
				references: Record<string, AddressRef[]>;
				callers: CallerMap;
				functions: NavFunction[];
				imports: Array<{ id: string; name: string }>;
				strings: StringEntry[];
				segments: SegmentEntry[];
				renamed: Set<string>;
				relays: RelayMap;
				importSlots: Map<string, string>;
		  }
	> {
		const active = this.#activeBinary();
		if (active instanceof Response) return active;
		const epoch = await this.#currentEpoch(active.id);
		if (epoch instanceof Response) return epoch;
		const newest = Math.max(epoch, 0);
		const references = this.#indexer.readNewest<Record<string, AddressRef[]>>(active.id, "address-xrefs.json", newest);
		const callers = this.#indexer.readNewest<Record<string, Array<{ function: string; name: string; count: number; lines?: number[] }>>>(
			active.id,
			"xrefs.json",
			newest,
		);
		const functions = this.#indexer.readNewest<FunctionEntry[]>(active.id, "functions.json", newest);
		const strings = this.#indexer.readNewest<StringEntry[]>(active.id, "strings.json", newest);
		const segments = this.#indexer.readNewest<Segment[]>(active.id, "segments.json", newest);
		// Relais PLT prouvés (`relays.json`) : ils fusionnent stub et import.
		const relays = this.#indexer.readNewest<Record<string, { address: string; importTarget: string }>>(
			active.id,
			"relays.json",
			newest,
		);
		const importSlots = this.#indexer.readNewest<Record<string, string>>(active.id, "import-slots.json", newest);
		if (references === null || callers === null || functions === null || strings === null || segments === null) {
			return this.#indexPending(active.id, epoch);
		}
		const model = await this.#readModel();
		const imports = (model?.index as unknown as { imports?: Array<{ id: string; name: string }> } | null)?.imports ?? [];
		// Renommages : la seule trace fiable est l'historique d'édition du projet.
		const renamed = new Set<string>();
		for (const edit of this.#history.load(active.id).undo) {
			if (edit.action !== "rename") continue;
			const target = edit.target.replace(/^\/function\//, "");
			if (/^0x[0-9a-f]+/i.test(target)) renamed.add(normalizeFunctionId(target));
		}
		const sections = parseSections(readWholeFile(active.path));
		return {
			epoch,
			references,
			callers: new Map(Object.entries(callers).map(([key, value]) => [key, new Map(value.map((entry) => [entry.function, entry]))])),
			functions: functions.map((entry) => ({ id: entry.id, address: entry.address, name: entry.name })),
			imports,
			strings,
			segments: buildSegments(
				segments.map((segment) => ({
					startAddress: segment.startAddress,
					startOffset: segment.startOffset,
					fileSize: segment.fileSize,
					virtualSize: segment.virtualSize,
				})),
				sections,
				functions.map((entry) => ({ id: entry.id, address: entry.address, name: entry.name })),
			),
			renamed,
			relays: relayMapFrom(relays),
			importSlots: new Map(Object.entries(importSlots ?? {}).map(([slot, name]) => [slot.toLowerCase(), name])),
		};
	}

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
				function: `/function/0x${address.toString(16)}:Code_x86_64`,
				callees,
				data: references,
				// Sites d'appel indirect : aucune cible publiée (pas de pseudo-
				// localisation `"indirect"`), ils sont comptés ici.
				indirectSites,
			});
		}
		const data = await this.#navData();
		if (data instanceof Response) return data;
		if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
		const wanted = normalizeFunctionId(functionParam);
		const known = data.functions.some((entry) => normalizeFunctionId(entry.id) === wanted);
		if (!known) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
		const { callees, data: references } = xrefsFrom(
			data.references,
			wanted,
			data.functions,
			data.strings,
			data.callers,
			data.relays,
			data.importSlots,
		);
		return json({ epoch: data.epoch, function: `/function/${functionParam.replace(/^\/function\//, "")}`, callees, data: references });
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
			const rootId = `/function/0x${wanted.toString(16)}:Code_x86_64`;
			return json({
				epoch: 0,
				engine: "rizin",
				direction,
				depth: depthParam,
				root: await build(rootId, entry.name, depthParam, new Set()),
			});
		}
		const data = await this.#navData();
		if (data instanceof Response) return data;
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
		const wanted = normalizeFunctionId(functionParam);
		if (!data.functions.some((entry) => normalizeFunctionId(entry.id) === wanted)) {
			return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
		}
		return json({
			epoch: data.epoch,
			direction,
			depth: depthParam,
			root: callgraph(wanted, data.references, data.functions, direction, depthParam, data.relays),
		});
	}

	/** `GET /api/uv/rz/disasm?function=` — désassemblage au format du contrat. */
	async rzDisasm(functionParam: string | null): Promise<Response> {
		if (this.activeEngine() === "ghidra") {
			if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const disasm = ghidraDisasm(context.model, context.map, functionParam);
			if (!disasm) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
			return json(disasm);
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
			`/function/0x${address.toString(16)}:Code_x86_64`,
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
		const data = await this.#navData();
		if (data instanceof Response) return data;
		return json({
			epoch: data.epoch,
			names: buildNames(data.functions, data.imports, data.strings, data.renamed, data.relays),
		});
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
					...(entry.type === "FUNC" ? { target: `/function/0x${entry.address.toString(16)}:Code_x86_64` } : {}),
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
		const epoch = await this.#currentEpoch(active.id);
		if (epoch instanceof Response) return epoch;
		return json({ epoch, exports });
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
		const data = await this.#navData();
		if (data instanceof Response) return data;
		return json({ epoch: data.epoch, segments: data.segments });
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
	 * `size` ne suffit pas : l'index rizin et le modèle rev.ng n'en donnent pas
	 * toujours, et `entry0` de rizin n'en a pas du tout — d'où des instructions
	 * du milieu de fonction sans propriétaire. rizin répond par ses **blocs**
	 * (`afbj`, ce qui gère aussi les fonctions non contiguës), rev.ng par
	 * `ranges.json` (rangs de blocs de l'index), ghidra par `entry + size`.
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
						id: `/function/0x${start.toString(16)}:Code_x86_64`,
						ranges: [[start, start + Math.max(fn.size, 1) - 1] as [number, number]],
					};
				})
				.filter((entry): entry is { id: string; ranges: Array<[number, number]> } => entry !== null);
		}
		// rev.ng : rangs de blocs de l'index (`ranges.json`), dernière adresse
		// d'instruction incluse — exactement la sémantique de `extractBlockRanges`.
		// L'index se construit **en tâche de fond** après l'ouverture : une requête
		// qui arrive juste après `open` le trouverait vide et rendrait `null` pour
		// tout. On l'attend un court instant (borné), sinon `[]`.
		type StoredRanges = Record<string, { name?: string; blocks?: Array<[number, number]> }>;
		let stored: StoredRanges | null = null;
		for (let attempt = 0; attempt < 30; attempt++) {
			stored = this.#indexer.readLatest<StoredRanges>(activeId, "ranges.json");
			if (stored) break;
			await Bun.sleep(100);
		}
		if (!stored) return [];
		return Object.entries(stored)
			.filter(([, value]) => Array.isArray(value?.blocks) && value!.blocks!.length > 0)
			.map(([id, value]) => ({ id, ranges: value!.blocks!.map(([start, end]) => [start, end] as [number, number]) }));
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
		// Adresse chargée ? C'est **rizin** qui répond (`iSj`), donc exactement la
		// source du désassemblage : pas de rebasage à refaire côté service, et la
		// même réponse quel que soit le moteur du projet (ghidra, rizin, rev.ng).
		const disassembler = this.#linearDisassembler();
		const mapped = disassembler.mapped
			? await disassembler.mapped(activeId, path, address)
			: this.#linearMappedFromSections(path, address);
		if (!mapped) {
			return apiError("address-not-mapped", `0x${address.toString(16)} is not in a loaded segment.`, 404);
		}

		let rawLines: LinearRawLine[];
		try {
			rawLines = await this.#linearDisassembler().lines(activeId, path, address, before, after);
		} catch (error) {
			return apiError("engine-down", `The linear disassembler did not answer: ${(error as Error).message}`, 503);
		}
		const names = await this.#linearNames();
		const functions = await this.#linearRanges(activeId);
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
				kind: line.code ? "code" : "undefined",
			};
		});
		return json({ epoch: 0, engine: this.#engineOf(activeId), address: raw, lines });
	}


	async disasmLines(functionParam: string | null): Promise<Response> {
		const activeLinesId = this.#activeProjectId;
		if (activeLinesId && this.#engineOf(activeLinesId) === "ghidra") {
			// Contrat `DisasmLines` (adresse, section, octets) : le modèle Ghidra
			// le fournit directement, sans index de lecture rev.ng.
			if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const disasm = ghidraDisasm(context.model, context.map, functionParam);
			if (!disasm) return apiError("unknown-function", `Unknown function "${functionParam}".`, 404);
			const lines = disasm.instructions.map((instruction) => {
				const address = Number.parseInt(instruction.address.replace(/^0x/, ""), 16);
				return {
					address: instruction.address,
					section: ghidraSectionAt(context.model, context.map, address),
					bytes: instruction.bytes,
				};
			});
			return json({ epoch: 0, engine: "ghidra", function: disasm.function, lines });
		}
		const active = this.#activeBinary();
		if (active instanceof Response) return active;
		if (!functionParam) return apiError("invalid-request", "A function is required.", 400);
		const functionId = functionParam.replace(/^\/function\//, "");
		const model = await this.#readModel();
		if (model === null) return apiError("engine-down", "The engine daemon is not answering.", 503);
		const functions = model.index.functions;
		if (!functions.has(functionId)) {
			return apiError("unknown-function", `Unknown function "${functionId}".`, 404);
		}
		const pages = await this.#artifactAt("disassemble", model.epoch, [`/function/${functionId}`]);
		const page = pages?.get(`function/${functionId}`);
		if (!page) return apiError("engine-down", `The engine did not return the disassembly of "${functionId}".`, 503);

		const { instructions } = parseDisassembly(page, functionId);
		// Références en ligne (V5) : chaînes et noms de l'index. Si les tables ne
		// sont pas encore écrites, `ref` reste absent (limite documentée rev.ng).
		const refAt = this.#readRefResolver(
			active,
			model.epoch,
			this.#indexer.readNewest<Array<{ address: string; name: string }>>(active.id, "functions.json", model.epoch) ?? [],
		);
		const bytes = readWholeFile(active.path);
		const size = bytes.byteLength;
		// Adresse rev.ng → offset fichier : mêmes segments que le hex viewer. Le
		// décalage de chargement dépend du binaire (0x400000 sur ls, autre sur
		// sample-vm), il ne se devine pas.
		const segments = this.#indexer.readNewest<Segment[]>(active.id, "segments.json", model.epoch);
		const modelSegments: BinarySegment[] = (segments ?? []).map((segment) => ({
			address: `0x${segment.startAddress.toString(16)}`,
			memorySize: segment.virtualSize || segment.fileSize,
			fileOffset: segment.startOffset,
			fileSize: segment.fileSize,
			flags: `r${segment.executable ? "-x" : "--"}`,
		}));
		const sections = rebaseSections(parseSections(bytes), modelSegments);
		const comments = functions.get(functionId)?.comments ?? [];
		const addresses = instructions.map((entry) => Number.parseInt(entry.address, 16)).sort((left, right) => left - right);
		// Fin de la dernière instruction d'un bloc : rev.ng donne l'étendue des
		// blocs, y compris la dernière du bloc et de la fonction. Sans elle, on
		// n'invente pas d'octets (voir docs/smoke-disasm.md §5).
		// Étendue des blocs : `ranges.json` donne des couples [début, adresse de la
		// DERNIÈRE instruction] — l'adresse de départ de la dernière instruction,
		// pas la fin de ses octets. Elle ne fournit donc pas la longueur de la
		// dernière instruction, d'où `bytes: ""` dans ce cas (voir docs §5).
		const lines = instructions.map((instruction) => {
			const address = Number.parseInt(instruction.address, 16);
			// Longueur exacte : écart avec la prochaine instruction de la fonction,
			// borné à 15 octets (taille maximale d'une instruction x86). Pour la
			// dernière instruction, aucune source exacte : on ne renvoie pas d'octets.
			const next = addresses.find((candidate) => candidate > address);
			const length = next === undefined ? 0 : Math.min(Math.max(next - address, 1), 15);
			const offset = segmentForAddress(address, modelSegments)?.offset ?? null;
			const raw =
				length > 0 && offset !== null && offset + length <= size
					? bytes.subarray(offset, offset + length)
					: new Uint8Array(0);
			const section =
				offset === null
					? undefined
					: sections.find(
							(entry) =>
								entry.fileSize > 0 && offset >= entry.fileOffset && offset < entry.fileOffset + entry.fileSize,
						);
			// Le PTML fait foi (c'est ce que l'interface affiche) ; le modèle sert de repli.
			const comment =
				instruction.comment ?? comments.find((entry) => entry.location.includes(`0x${address.toString(16)}`))?.body;
			const ref = refOfOperands(instruction.text, refAt);
			return {
				address: `0x${address.toString(16)}`,
				section: section?.name ?? ".text",
				bytes: [...raw].map((byte) => byte.toString(16).padStart(2, "0")).join(""),
				...(comment ? { comment } : {}),
				...(ref === null ? {} : { ref }),
			};
		});
		return json({ epoch: model.epoch, function: `/function/${functionId}`, lines });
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
		const epoch = await this.#currentEpoch(activeId);
		if (epoch instanceof Response) return epoch;
		const functions = this.#indexer.read<FunctionEntry[]>(activeId, "functions.json", epoch);
		const ranges = this.#indexer.read<Record<string, FunctionRange>>(activeId, "ranges.json", epoch);
		const segments = this.#indexer.read<Segment[]>(activeId, "segments.json", epoch);
		if (!functions || !ranges || !segments) return this.#indexPending(activeId, epoch);

		const wanted = query.trim();
		const numeric = /^(0x)?[0-9a-fA-F]+$/.test(wanted) ? Number.parseInt(wanted.replace(/^0x/i, ""), 16) : null;
		if (numeric !== null && Number.isFinite(numeric)) {
			const address = `0x${numeric.toString(16)}`;
			for (const [id, range] of Object.entries(ranges)) {
				for (const [start, end] of range.blocks) {
					if (numeric < start || numeric > end) continue;
					const entry = id.replace("/function/", "").split(":")[0]!;
					const kind = numeric === Number.parseInt(entry, 16) ? "function" : "instruction";
					return json({ q: wanted, kind, function: id, address, ...(range.name ? { name: range.name } : {}) });
				}
			}
			const foreign = functions.find((entry) => entry.address === address);
			if (foreign) return json({ q: wanted, kind: "function", function: foreign.id, address, name: foreign.name });
			const segment = segments.find((entry) => {
				const start = entry.startAddress;
				return numeric >= start && numeric < start + (entry.virtualSize || entry.fileSize);
			});
			if (segment) return json({ q: wanted, kind: "data", address, segment: `0x${segment.startAddress.toString(16)}` });
			return json({ q: wanted, kind: "none" });
		}

		// Nom : fonctions (noms renommés compris), puis symboles dynamiques.
		const byName = functions.find((entry) => entry.name === wanted);
		if (byName) {
			return json({
				q: wanted,
				kind: "function",
				function: byName.id,
				address: byName.address,
				name: byName.name,
			});
		}
		const dynamic = `0x${(0).toString(16)}`;
		return json({ q: wanted, kind: "none", ...(dynamic === "0x0" ? {} : {}) });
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
			// Même contrat `AddressRef` que rizin/rev.ng : le panneau Xrefs de
			// l'interface n'a rien à savoir du moteur.
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const refs = ghidraAddressRefs(context.model, context.map, parsed);
			return json({ epoch: 0, engine: "ghidra", address: `0x${parsed.toString(16)}`, refs });
		}
		const epoch = await this.#currentEpoch(activeId);
		if (epoch instanceof Response) return epoch;
		const refs = this.#indexer.read<Record<string, AddressRef[]>>(activeId, "address-xrefs.json", epoch);
		if (refs === null) return this.#indexPending(activeId, epoch);
		const key = `0x${parsed.toString(16)}`;
		return json({ epoch, address: key, refs: refs[key] ?? [] });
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
		if (this.#engineOf(activeId) !== "rizin") {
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
		if (this.#engineOf(activeId) !== "rizin") {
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
	async types(): Promise<Response> {
		const activeTypes = this.#activeProjectId;
		if (activeTypes && this.#engineOf(activeTypes) === "ghidra") {
			const context = await this.#ghidraContext();
			if (context instanceof Response) return context;
			const seen = new Set<string>(["void", "char", "int", "uint", "long", "ulong", "ushort", "undefined1", "size_t", "uint8_t[16]"]);
			for (const fn of context.model.functions) {
				for (const item of [...fn.params, ...fn.locals]) seen.add(item.type);
			}
			// Contrat `TypeEntry { name, kind }` : l'interface lit `kind` et
			// `name.toLowerCase()`. Des chaînes nues faisaient planter l'éditeur
			// de type (« Change type… » → PAGEERROR).
			return json({ epoch: 0, engine: "ghidra", types: ghidraTypeEntries(seen) });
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
		const snapshot = await this.#modelSnapshot();
		if (snapshot instanceof Response) return snapshot;
		const activeId = this.#activeProjectId!;
		const model = await this.#readModel();
		if (model === null) return apiError("engine-down", "The engine daemon is not answering.", 503);
		const named: TypeEntry[] = [];
		for (const [, entry] of model.index.typeDefinitions) {
			if (!entry.name) continue;
			const kind =
				entry.kind === "StructDefinition"
					? "struct"
					: entry.kind === "UnionDefinition"
						? "union"
						: entry.kind === "EnumDefinition"
							? "enum"
							: entry.kind === "TypedefDefinition"
								? "typedef"
								: entry.kind === "CABIFunctionDefinition" || entry.kind === "RawFunctionDefinition"
									? "function"
									: "typedef";
			named.push({ name: entry.name, kind: kind as TypeEntry["kind"] });
		}
		named.sort((left, right) => left.name.localeCompare(right.name));
		const primitives: TypeEntry[] = PRIMITIVES.map((entry) => ({
			name: entry.name,
			kind: "primitive",
			size: entry.size,
		}));
		return json({ epoch: snapshot.epoch, types: [...primitives.filter((entry) => entry.name !== "void"), ...named] });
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
			// pour les deux écritures de cible (avec et sans `:Code_x86_64`).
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
		const resolved = parseLocation(target);
		if (!resolved) return apiError("unsupported-target", `The location "${target}" is not supported.`, 422);
		const model = await this.#readModel();
		if (model === null) return apiError("engine-down", "The engine daemon is not answering.", 503);

		const context = resolved.kind === "localVariable" ? await this.#localsContext(resolved.functionId, model) : {};
		if (context instanceof Response) return context;
		// Même lecteur que le contrôle d'undo/redo et que le `before` des éditions.
		const name = currentValue(resolved, "rename", model.index, context);
		const type = currentValue(resolved, "retype", model.index, context);
		return json({ target, ...(name === null ? {} : { name }), ...(type === null ? {} : { type }) });
	}

	/**
	 * Ajoute ou retire une fonction dans `/Functions` du modèle rev.ng.
	 *
	 * Prouvé en R0.4 : `Add` sur `/Functions` renvoie 200 et la fonction apparaît
	 * dans l'index ; `Remove` la retire. Une adresse déjà comprise dans une
	 * fonction isolée donne un **corps vide** — c'est une limite documentée du
	 * moteur, pas une erreur : on laisse passer.
	 */
	async #revngFunctionDiff(
		address: number,
		wantFunction: boolean,
	): Promise<
		| { ok: true; epoch: number; before: string | null; after: string | null }
		| { ok: false; code: string; message: string; status: number }
	> {
		const model = await this.#readModel();
		if (model === null) {
			return { ok: false, code: "engine-down", message: "The engine daemon is not answering.", status: 503 };
		}
		const document = model.index.raw as { Functions?: Array<{ Entry?: string; Prototype?: unknown }> } | null;
		const functions = document?.Functions ?? [];
		const entry = `0x${address.toString(16)}:Code_x86_64`;
		const existing = functions.find((item) => (item.Entry ?? "") === entry);
		// Nom affiché : celui du modèle ; à défaut l'adresse (c'est ainsi que
		// rev.ng nomme lui-même ses fonctions, ex. `0x10017a0`).
		const displayOf = (value: string | undefined): string => {
			const address = (value ?? entry).split(":")[0] ?? entry;
			if (!value) return address;
			return model.index.functions.get(`/function/${value}`)?.name ?? address;
		};
		const before = existing ? `function:${displayOf(existing.Entry)}` : null;
		if (wantFunction && existing) {
			return {
				ok: false,
				code: "already-function",
				message: `${entry} is already a function (${before?.slice("function:".length) ?? entry}).`,
				status: 409,
			};
		}
		if (!wantFunction && !existing) {
			return { ok: false, code: "not-a-function", message: `${entry} is not a function.`, status: 409 };
		}
		// Prototype : celui d'une fonction existante, faute de définition neuve à
		// fabriquer (rev.ng en exige un pour créer la fonction).
		const template = wantFunction ? functions.find((item) => item.Prototype)?.Prototype : undefined;
		const changes: Change[] = wantFunction
			? [
					{
						kind: "map-add",
						path: "/Functions",
						entry: template ? { Entry: entry, Prototype: template } : { Entry: entry },
					},
				]
			: [{ kind: "list-remove", path: "/Functions", entry: { Entry: entry } }];
		const applied = await this.#applyDiff(changes, model.epoch);
		if (!applied.ok) return applied;
		// `after`/`before` au format du contrat : `function:<nom affiché>` et
		// `code`. Le nom affiché vient du modèle **après** application (rev.ng
		// nomme la fonction lui-même, ex. `0x10017a0`).
		let displayName: string | null = null;
		if (wantFunction) {
			const reread = await this.#readModel();
			displayName = reread?.index.functions.get(`/function/${entry}`)?.name ?? entry.split(":")[0] ?? entry;
		}
		return {
			ok: true,
			epoch: applied.epoch,
			before: wantFunction ? "code" : before,
			after: wantFunction ? `function:${displayName ?? entry}` : "code",
		};
	}

	/** `create-function` / `delete-function` sur rev.ng (diff de modèle). */
	async #revngStructure(activeId: string, action: StructureAction, target: string, value: string): Promise<Response> {
		const address = parseAddressTarget(target);
		if (address === null) {
			return apiError("unsupported-target", `"${target}" is not an address: ${action} needs /address/0x… .`, 422);
		}
		if (!this.#daemonServes(activeId)) {
			const ensured = await this.#ensureDaemon(activeId, "fail-fast");
			if (!ensured.ok) return apiError(ensured.code, ensured.message, 503);
		}
		return this.#withEngineLock(async (): Promise<Response> => {
			const servedId = this.#daemonProjectId;
			if (servedId !== activeId || !this.#daemonServes(activeId)) {
				return apiError("engine-restarting", "The engine is switching project. Retry in a few seconds.", 503);
			}
			const wantFunction = action === "create-function";
			const applied = await this.#revngFunctionDiff(address, wantFunction);
			if (!applied.ok) return apiError(applied.code, applied.message, applied.status);
			const history = this.#history.load(activeId);
			history.undo.push({
				id: newEditId(),
				action,
				target,
				label: wantFunction ? `Create function at 0x${address.toString(16)}` : `Delete function at 0x${address.toString(16)}`,
				before: applied.before,
				after: applied.after,
				at: new Date().toISOString(),
			} as Edit);
			history.redo = [];
			this.#history.save(activeId, history);
			this.#indexer.schedule(activeId, applied.epoch);
			return json(this.#editStateFor(activeId, applied.epoch));
		});
	}

	async #applyIntent(
		projectId: string,
		action: EditAction,
		location: string,
		value: string,
	): Promise<Response> {
		// Le diff s'applique au modèle du daemon : si celui-ci sert un autre projet,
		// l'édition viserait le mauvais modèle et l'historique irait dans le mauvais
		// fichier. On refuse plutôt que de deviner.
		const servedId = this.#daemonProjectId;
		if (servedId !== projectId || !this.#daemonServes(projectId)) {
			return apiError("engine-restarting", "The engine is switching project. Retry in a few seconds.", 503);
		}

		const model = await this.#readModel();
		if (model === null) return apiError("engine-down", "The engine daemon is not answering.", 503);

		const target = parseLocation(location);
		if (!target) {
			return apiError("unsupported-target", `The location "${location}" is not supported.`, 422);
		}
		const context = target.kind === "localVariable" ? await this.#localsContext(target.functionId, model) : {};
		if (context instanceof Response) return context;
		if (target.kind === "localVariable") {
			const path = `/local-variable/${target.functionId}/${target.index}`;
			const local = context.locals?.get(path);
			if (local) {
				// rev.ng applique l'entrée à TOUTES les variables qui partagent ce jeu
				// d'adresses : on refuse plutôt que de modifier en masse sans le dire.
				const shared = [...(context.locals ?? new Map())].filter(
					([key, entry]) => key !== path && entry.location.join(",") === local.location.join(","),
				);
				if (shared.length > 0) {
					return apiError(
						"shared-location",
						`This variable shares its location with ${shared.length} other variable${
							shared.length > 1 ? "s" : ""
						}; rev.ng would apply the change to all of them.`,
						409,
					);
				}
			}
		}
		const translation = translate(action, target, value, model.index, context);
		if (!translation.ok) {
			const status =
				translation.code === "name-conflict" || translation.code === "type-conflict" ? 409 : 422;
			return apiError(translation.code, translation.message, status);
		}
		const { changes, before, after, label } = translation.translation;

		// Même valeur : aucune entrée d'historique, aucun diff (le contrat le
		// demande explicitement).
		if (changes.length === 0 || before === after) {
			return json(this.#editStateFor(projectId, model.epoch));
		}

		// Un retype qui change la forme du type (PrimitiveType → PointerType) doit
		// passer par edit-c-type : apply-diff laisse alors le C périmé.
		const structural =
			action === "retype" && target.kind === "argument" && changes.some((change) => change.kind === "type");
		const applied = structural
			? await this.#retypeArgumentViaC(target.definitionId, target.index, after ?? "", invertChanges(changes), model)
			: await this.#applyDiff(changes, model.epoch);
		if (!applied.ok) return apiError(applied.code, applied.message, applied.status);

		// rev.ng conserve parfois le type qu'il a inféré pour une variable locale :
		// l'entrée est alors acceptée dans le modèle mais le C ne change pas. On
		// vérifie l'effet et on annule plutôt que de laisser croire au succès.
		if (action === "retype" && target.kind === "localVariable") {
			const pages = await this.#artifactAt("emit-c", applied.epoch, [`/function/${target.functionId}`]);
			const page = pages?.get(`function/${target.functionId}`);
			// Le nom de la variable ne change pas lors d'un retype : il vient du
			// contexte. Passer `after` (le type) ici cherchait une déclaration portant
			// le nom « int32_t * » — donc jamais trouvée, et le contrôle ne se faisait pas.
			const variableName = context.locals?.get(`/local-variable/${target.functionId}/${target.index}`)?.name ?? "";
			const declared = page && variableName ? this.#declaredType(page, variableName) : null;
			const wanted = (after ?? "").replace(/\s+/g, " ").trim();
			if (declared === null) {
				console.error(`[edit] type verification skipped for ${variableName}: no C page or no declaration`);
			}
			if (declared !== null && declared !== wanted) {
				await this.#applyDiff(invertChanges(changes), applied.epoch);
				return apiError(
					"type-ignored",
					`rev.ng kept the inferred type ${declared} for this variable.`,
					409,
				);
			}
		}

		const history = this.#history.load(servedId);
		const edit: Edit = {
			id: newEditId(),
			action,
			// Cible canonique : pour une ligne, l'adresse et non l'index de liste,
			// sinon l'annulation d'une suppression ne retrouve plus sa cible.
			target: translation.translation.target,
			label,
			before,
			after,
			at: new Date().toISOString(),
		};
		history.undo.push(edit);
		// Une nouvelle modification vide la pile redo (contrat).
		history.redo = [];
		this.#history.save(servedId, history);
		// Toute édition rend les index périmés : reconstruction pour la nouvelle epoch.
		this.#indexer.schedule(servedId, applied.epoch);
		return json(this.#editStateFor(servedId, applied.epoch));
	}

	#editStateFor(projectId: string, epoch: number): EditState {
		const history = this.#history.load(projectId);
		return {
			epoch,
			undo: history.undo,
			redo: history.redo,
			canUndo: history.undo.length > 0,
			canRedo: history.redo.length > 0,
		};
	}

	/** Lit le modèle rev.ng et l'indexe (sert aux valeurs `before` et aux conflits). */
	async #readModel(): Promise<{ epoch: number; index: ModelIndex } | null> {
		const response = await this.#engineJson("/api/model", { timeoutMs: 60_000 });
		if (!response || response.status !== 200 || typeof response.body !== "object" || response.body === null) {
			return null;
		}
		const body = response.body as { epoch?: unknown; model?: unknown };
		if (typeof body.model !== "string") return null;
		const epoch = typeof body.epoch === "number" ? body.epoch : await this.#engineEpoch();
		if (epoch === null) return null;
		return { epoch, index: indexModel(body.model) };
	}

	/** Applique un diff ; traduit les refus du daemon en erreurs du contrat. */
	/** Fonction qui porte ce prototype : c'est elle dont on lit le C. */
	#functionUsingDefinition(model: ModelIndex, definitionId: string): string | null {
		const document = model.raw as { Functions?: Array<{ Entry?: string; Prototype?: { Definition?: string } }> } | null;
		for (const entry of document?.Functions ?? []) {
			if ((entry.Prototype?.Definition ?? "") !== `/TypeDefinitions/${definitionId}`) continue;
			const location = entry.Entry ?? "";
			if (location) return `/function/${location}`;
		}
		return null;
	}

	/** Type de l'argument `index` tel que la signature C l'écrit. */
	#argumentTypeInC(page: string, index: number): string | null {
		const text = ptmlToText(page);
		for (const line of text.split("\n")) {
			const match = /\(([^()]*)\)\s*\{\s*$/.exec(line.trim());
			if (!match) continue;
			const parameters = splitParameters(match[1] ?? "");
			const parameter = parameters[index]?.trim();
			if (!parameter) return null;
			// `uint8_t **argument_1` → `uint8_t **` : on retire le nom du paramètre.
			const withoutName = parameter.replace(/\s*[A-Za-z_]\w*\s*$/, "").trim();
			return canonicalTypeSpacing(withoutName === "" ? parameter : withoutName);
		}
		return null;
	}

	async #argumentTypeInCFor(functionId: string, epoch: number, index: number): Promise<string | null> {
		const pages = await this.#artifactAt("emit-c", epoch, [functionId]);
		const page = pages?.get(functionId.replace(/^\//, ""));
		return page ? this.#argumentTypeInC(page, index) : null;
	}

	/**
	 * Retype d'un argument par `edit-c-type`.
	 *
	 * `apply-diff` met le modèle à jour mais laisse le C périmé dès que la
	 * **forme** du type change (PrimitiveType → PointerType) : c'est mesuré dans
	 * `docs/EDIT-C-TYPE-NOTES.md` §3. `edit-c-type` importe la définition
	 * éditable et régénère ce qui en dépend.
	 */
	/** Émet la définition éditable, la réécrit et l'importe par `edit-c-type`. */
	async #importArgumentType(
		definitionId: string,
		index: number,
		cType: string,
		epoch: number,
	): Promise<{ ok: true; epoch: number; diff: string } | { ok: false; code: string; message: string; status: number }> {
		const pages = await this.#artifactAt("emit-single-type-definition", epoch, [`/type-definition/${definitionId}`]);
		const header = pages ? [...pages.values()][0] : undefined;
		if (!header) {
			return { ok: false, code: "engine-down", message: "The engine did not return the editable type definition.", status: 503 };
		}
		// Le typedef est renommé : l'analyse compile le source en plus de l'entête
		// existant, garder le nom lève « typedef redefinition ».
		const renamed = renameTypedef(header);
		const edited = renamed ? withParameterType(renamed, index, canonicalTypeSpacing(cType)) : null;
		if (!edited) {
			return { ok: false, code: "unsupported-target", message: `Cannot rewrite argument ${index} of ${definitionId}.`, status: 422 };
		}
		const configuration = [
			`LocationToEdit: /type-definition/${definitionId}`,
			"CCode: |",
			...edited.replace(/\n$/, "").split("\n").map((line) => `  ${line}`),
			"",
		].join("\n");
		const response = await this.#engineJson("/api/analysis", {
			method: "POST",
			body: JSON.stringify({ analysis: "edit-c-type", epoch, configuration: { "edit-c-type": configuration } }),
			timeoutMs: 300_000,
		});
		if (!response) return { ok: false, code: "engine-down", message: "The engine daemon is not answering.", status: 503 };
		if (response.status !== 200) {
			const message = describeEngineError(response.body);
			return {
				ok: false,
				code: /typedef redefinition|Invalid location|deserializ/i.test(message) ? "unsupported-target" : "engine-refused",
				message,
				status: 422,
			};
		}
		const body = response.body as { epoch?: unknown; diff?: unknown };
		const next = typeof body.epoch === "number" ? body.epoch : ((await this.#engineEpoch()) ?? epoch);
		return { ok: true, epoch: next, diff: typeof body.diff === "string" ? body.diff : "" };
	}

	/**
	 * Retype d'un argument par `edit-c-type`.
	 *
	 * `apply-diff` met le modèle à jour mais laisse le C périmé dès que la
	 * **forme** du type change : c'est mesuré dans `docs/EDIT-C-TYPE-NOTES.md` §3.
	 * Ici on importe la définition éditable, on vérifie le C régénéré, et on
	 * **rétablit** la définition précédente si le C n'a pas suivi — jamais de
	 * 200 sur la seule avancée d'epoch.
	 */
	async #retypeArgumentViaC(
		definitionId: string,
		index: number,
		after: string,
		inverse: Change[],
		model: { index: ModelIndex; epoch: number },
	): Promise<{ ok: true; epoch: number } | { ok: false; code: string; message: string; status: number }> {
		const functionId = this.#functionUsingDefinition(model.index, definitionId);
		if (!functionId) {
			return { ok: false, code: "unsupported-target", message: `No function uses the prototype ${definitionId}.`, status: 422 };
		}
		const imported = await this.#importArgumentType(definitionId, index, after, model.epoch);
		if (!imported.ok) return imported;
		let epoch = imported.epoch;
		// Rétablissement exact du modèle : `inverse` est le diff d'origine inversé.
		// On ne réimporte pas le type précédent, qui contiendrait `generic64_t`
		// (inexprimable en C) et dériverait vers `uint64_t`.
		// Ce que `edit-c-type` a normalisé ailleurs (`generic64_t` → `uint64_t`) se
		// rétablit par des diffs scalaires, sans toucher à l'argument visé.
		const scalarRestores: Change[] = collateralChanges(imported.diff, definitionId, index)
			.filter((change) => change.remove !== null && change.add !== null)
			.map((change) => ({
				kind: "scalar",
				path: change.path,
				remove: change.add as string,
				add: change.remove as string,
			}));
		const revert = async (): Promise<void> => {
			let current = epoch;
			if (scalarRestores.length > 0) {
				const restored = await this.#applyDiff(scalarRestores, current);
				if (restored.ok) current = restored.epoch;
			}
			if (inverse.length > 0) await this.#applyDiff(inverse, current);
		};
		if (!touchesArgument(imported.diff, definitionId, index)) {
			await revert();
			return { ok: false, code: "type-ignored", message: `rev.ng did not change argument ${index}.`, status: 409 };
		}
		// `generic64_t` n'est pas du C : l'import le normalise en `uint64_t` sur les
		// autres arguments. On rétablit leur type pour que seul l'argument visé
		// bouge ; sinon le C change là où l'utilisateur n'a rien demandé.
		if (scalarRestores.length > 0) {
			const restore = await this.#applyDiff(scalarRestores, epoch);
			if (!restore.ok) return restore;
			epoch = restore.epoch;
		}
		// Le C doit refléter le type : jamais de 200 sur la seule avancée d'epoch.
		const wanted = canonicalTypeSpacing(after);
		let declared = await this.#argumentTypeInCFor(functionId, epoch, index);
		if (declared === null) {
			await revert();
			return { ok: false, code: "engine-down", message: "The regenerated C page is missing.", status: 503 };
		}
		// `generic64_t` n'existe pas en C : l'import le rend `uint64_t`. Quand le
		// type voulu porte une primitive Generic (cas d'une annulation vers le
		// type d'origine), on rétablit la primitive par un diff scalaire — mesuré
		// comme régénérant bien le C.
		if (declared !== wanted && /generic64_t/.test(wanted) && !/generic64_t/.test(declared)) {
			const stars = (wanted.match(/\*/g) ?? []).length;
			const path =
				`/TypeDefinitions/${definitionId}/CABIFunctionDefinition::Arguments/${index}/Type` +
				"/PointerType::PointeeType".repeat(stars) +
				"/PrimitiveType::PrimitiveKind";
			const fixed = await this.#applyDiff([{ kind: "scalar", path, remove: "Unsigned", add: "Generic" }], epoch);
			if (fixed.ok) {
				epoch = fixed.epoch;
				declared = await this.#argumentTypeInCFor(functionId, epoch, index);
			}
		}
		if (declared !== wanted) {
			// Rétablit le modèle : un refus ne doit pas laisser `current` et le C
			// diverger (c'est ce qui s'était produit sur argv-check).
			await revert();
			return { ok: false, code: "type-ignored", message: `rev.ng kept ${declared} for argument ${index}.`, status: 409 };
		}
		return { ok: true, epoch };
	}

	async #applyDiff(
		changes: Change[],
		epoch: number,
	): Promise<{ ok: true; epoch: number } | { ok: false; code: string; message: string; status: number }> {
		const diff = serializeDiff(changes);
		const response = await this.#engineJson("/api/analysis", {
			method: "POST",
			body: JSON.stringify({ analysis: "apply-diff", epoch, configuration: { "apply-diff": diff } }),
			timeoutMs: 120_000,
		});
		if (!response) {
			return { ok: false, code: "engine-down", message: "The engine daemon is not answering.", status: 503 };
		}
		if (response.status === 200 && typeof response.body === "object" && response.body !== null) {
			const body = response.body as { epoch?: unknown };
			const newEpoch = typeof body.epoch === "number" ? body.epoch : await this.#engineEpoch();
			return { ok: true, epoch: newEpoch ?? epoch + 1 };
		}

		const message = describeEngineError(response.body);
		// Le modèle a bougé sous nos pieds, ou le diff ne correspond plus : c'est
		// exactement ce que le contrat appelle `history-conflict`.
		if (/Remove`? does not match|Missing `Remove`/i.test(message)) {
			return { ok: false, code: "history-conflict", message, status: 409 };
		}
		return { ok: false, code: "unsupported-target", message, status: 422 };
	}

	/** Epoch courant du moteur. */
	async #engineEpoch(): Promise<number | null> {
		const response = await this.#engineJson("/api/epoch", { timeoutMs: 15_000 });
		if (!response || response.status !== 200) return null;
		const body = response.body as { epoch?: unknown };
		return typeof body?.epoch === "number" ? body.epoch : null;
	}

	/** Requête JSON vers le daemon ; `null` s'il est injoignable. */
	async #engineJson(
		path: string,
		options: { method?: string; body?: string; timeoutMs?: number } = {},
	): Promise<{ status: number; body: unknown } | null> {
		try {
			const response = await fetch(`${this.#engineBase}${path}`, {
				method: options.method ?? "GET",
				headers: options.body ? { "content-type": "application/json" } : undefined,
				body: options.body,
				signal: AbortSignal.timeout(options.timeoutMs ?? 30_000),
			});
			const text = await response.text();
			let body: unknown = text;
			try {
				body = JSON.parse(text);
			} catch {
				// traceback texte : on garde la chaîne
			}
			return { status: response.status, body };
		} catch {
			this.#daemonAlive = false;
			return null;
		}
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
		if (project.status === "analyzing" && project.startedAt) {
			return { ...project, engine, analysis, elapsedMs: Date.now() - Date.parse(project.startedAt) };
		}
		return { ...project, engine, analysis };
	}

	#finish(project: Project, status: Project["status"], error?: string): void {
		project.status = status;
		project.finishedAt = new Date().toISOString();
		project.elapsedMs = project.startedAt ? Date.parse(project.finishedAt) - Date.parse(project.startedAt) : 0;
		if (error) project.error = error;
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

		// Projet Rizin : même cycle de vie que rev.ng (`analyzing` → `ready`),
		// analyse complète en arrière-plan puis cache de lecture sur le volume.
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
				: project.engine === "ghidra"
					? this.#startGhidraAnalysis(project)
				: this.#analysisStarter({
					binaryPath: `${this.#projectsDir}/${id}/${project.name}`,
					cwd: `${this.#projectsDir}/${id}`,
					cacheDir: this.#cacheDir,
					timeoutMs: project.timeoutMs,
					revngBin: this.#revngBin,
				});
		this.#current = { id, handle };

		void handle.done.then((outcome) => {
			const fresh = this.#store.get(id);
			this.#current = null;
			if (fresh) {
				if (outcome.status === "ready") this.#finish(fresh, "ready");
				else if (outcome.status === "cancelled") this.#finish(fresh, "cancelled");
				else this.#finish(fresh, "failed", outcome.error);
			}
			this.#pump();
		});
	}

	/**
	 * Garantit qu'un daemon vivant sert le projet.
	 *
	 * Un seul démarrage à la fois : si un démarrage est déjà en cours,
	 * `mode: "wait"` l'attend (c'est ce que fait `open`), `mode: "fail-fast"`
	 * répond `engine-restarting` (c'est ce que fait le relais : le client
	 * réessaie). Sans cette règle, deux requêtes simultanées lanceraient deux
	 * démarrages et la seconde tuerait le daemon de la première.
	 */
	async #ensureDaemon(
		id: string,
		mode: "wait" | "fail-fast",
	): Promise<{ ok: true } | { ok: false; code: string; message: string }> {
		const down = {
			ok: false as const,
			code: "engine-down",
			message: "The engine daemon could not be started. Check /data/logs for details.",
		};
		const restarting = {
			ok: false as const,
			code: "engine-restarting",
			message: "The engine daemon is being restarted. Retry in a few seconds.",
		};

		// Deux tours au maximum : le second n'a lieu que si un démarrage lancé pour
		// un AUTRE projet vient de se terminer (il faut alors relancer pour le bon).
		for (let attempt = 0; attempt < 2; attempt += 1) {
			if (this.#daemonServes(id)) return { ok: true };

			if (this.#restarting) {
				if (mode === "fail-fast") return restarting;
				const ready = await this.#restarting;
				if (!ready) return down;
				continue;
			}

			const start = this.#startDaemonFor(id);
			this.#restarting = start;
			this.#startingProjectId = id;
			const ready = await start;
			this.#restarting = null;
			this.#startingProjectId = null;
			return ready ? { ok: true } : down;
		}
		return down;
	}

	/** Vrai si un daemon vivant sert bien ce projet (et pas un autre). */
	#daemonServes(id: string): boolean {
		return this.#daemon !== null && this.#daemonAlive && this.#daemonProjectId === id;
	}

	#daemonIsAlive(): boolean {
		return this.#daemon !== null && this.#daemonAlive;
	}

	/**
	 * Démarre le daemon du projet et attend qu'il réponde.
	 * Le processus est suivi : à sa mort, l'état actif est invalidé pour que la
	 * prochaine requête (ou le prochain `open`) déclenche un redémarrage.
	 */
	async #startDaemonFor(id: string): Promise<boolean> {
		await this.#stopDaemon();

		const port = new URL(this.#engineBase).port;
		let handle: DaemonHandle;
		try {
			handle = this.#daemonStarter({
				projectDir: `${this.#projectsDir}/${id}`,
				cacheDir: this.#cacheDir,
				revngBin: this.#revngBin,
				port: port ? Number(port) : 80,
				logPath: `${this.#logsDir}/engine-${id}.log`,
				logMaxBytes: this.#engineLogMaxBytes,
			});
		} catch {
			this.#daemon = null;
			this.#daemonAlive = false;
			this.#daemonProjectId = null;
			return false;
		}

		this.#daemon = handle;
		// Le projet est mémorisé dès le spawn, mais `#daemonServes` exige aussi
		// `#daemonAlive` (confirmé par `/status`) : entre le lancement et l'écoute,
		// un relais doit voir un moteur indisponible.
		this.#daemonProjectId = id;
		// Pas encore vivant : le processus existe mais n'écoute peut-être pas
		// encore. Tant que l'attente n'a pas abouti, une requête relayée doit
		// voir un moteur indisponible, pas un moteur prêt.
		this.#daemonAlive = false;
		void handle.exited.then(() => {
			if (this.#daemon !== handle) return;
			this.#daemonAlive = false;
			this.#daemon = null;
			this.#daemonProjectId = null;
			// `#activeProjectId` est conservé : c'est lui qui permet de savoir quel
			// projet relancer à la prochaine requête.
		});

		const ready = await this.#daemonWaiter(this.#engineBase, this.#daemonStartTimeoutMs);
		if (!ready) {
			await this.#stopDaemon();
			return false;
		}
		if (this.#daemon === handle) this.#daemonAlive = true;
		return true;
	}

	async #stopDaemon(): Promise<void> {
		if (!this.#daemon) {
			this.#daemonProjectId = null;
			return;
		}
		const daemon = this.#daemon;
		this.#daemon = null;
		this.#daemonAlive = false;
		this.#daemonProjectId = null;
		await daemon.stop();
	}

	/** Arrêt propre : daemon tué, analyse en cours annulée. */
	async shutdown(): Promise<void> {
		this.#indexer.cancel();
		// Moteurs Rizin : aucun processus ne doit survivre à l'arrêt du service.
		await this.#rizin?.stopAll();
		if (this.#current) {
			this.#current.handle.cancel();
			await this.#current.handle.done;
		}
		await this.#stopDaemon();
	}

	get activeProjectId(): string | null {
		return this.#activeProjectId;
	}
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

/** Message lisible à partir d'une erreur du daemon (objet JSON ou traceback texte). */
function describeEngineError(body: unknown): string {
	if (typeof body === "object" && body !== null) {
		const record = body as { message?: unknown };
		if (typeof record.message === "string") return record.message;
	}
	if (typeof body === "string" && body.trim()) return body.trim().slice(0, 500);
	return "The engine refused the edit.";
}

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
