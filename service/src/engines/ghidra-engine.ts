/**
 * `GhidraEngine` — moteur Ghidra, **analyse en une passe** (pas de processus
 * persistant) : `analyzeHeadless` importe le binaire,
 * lance `ExportModel.java` et écrit `model.json` dans le dossier du projet.
 * Le service lit ensuite ce fichier, comme il lit l'index de l'ancien moteur.
 *
 * Choix assumés :
 * - `start` **ne bloque pas** : la route `/open` répond dès que l'analyse est
 *   lancée, comme avant (`queued`/`analyzing` → `ready`). `health` ne dit
 *   `true` qu'une fois `model.json` complet.
 * - Lancement **sans shell** (`spawn` tableau d'arguments), donc pas d'`exec`
 *   cassé par l'`entrypoint.sh` de l'image amont : on appelle directement le
 *   binaire `analyzeHeadless`.
 * - Fichiers en `root` : dans l'image finale le service tourne sous `uv`
 *   (`USER uv`), donc `analyzeHeadless` écrit avec l'utilisateur du service et
 *   le service relit ses propres fichiers sans problème de droits. Le dossier
 *   `ghidra/` est créé par le service avant le lancement.
 */
import { closeSync, cpSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { spawn, type Subprocess } from "bun";
import { readWholeFile } from "../binary";
import { buildGhidraAddressMap } from "./address-map";
import { IMPORT_LOG_MARKER } from "./ghidra-analysis";
import { detectUnknownFormat, importArgs, type ImportOptions } from "./ghidra-import";
import { detectInvalidArchive } from "./ghidra-interop";
import type { Engine, EngineFunction } from "./engine";
import { GhidraSession, SessionError } from "./ghidra-session";
import {
	MODEL_FORMAT_VERSION,
	applyDecompileSnapshot,
	decompileProgress,
	FUNCTION_TARGET,
	functionCallerEntries,
	ghidraFunctions,
	needsDecompile,
	parseGhidraModel,
	type GhidraDecompileSnapshot,
	type GhidraFunction,
	type GhidraFunctionSnapshot,
	type GhidraModel,
} from "./ghidra-model";
export type { GhidraFunctionSnapshot };

/** Nom du projet Ghidra **persistant** (`.gpr` conservé entre les sessions). */
/** Script qui crée `main` depuis l'entrée (avant l'export du modèle). */
export const MAIN_FROM_ENTRY_SCRIPT = "CreateMainFromEntry.java";

/** Analyseurs activés par `analysis: "full"` (script de pré-analyse). */
export const FULL_ANALYSIS_SCRIPT = "SetFullAnalysisOptions.java";

/** Surcharges d'analyseurs de l'import (G11, `docs/CONTRACT-analysis.md` §1) : argument = chemin d'un JSON `{nom: bool}`. */
export const ANALYZER_OPTIONS_SCRIPT = "SetAnalyzerOptions.java";
/** G13 : écrit les octets d'origine d'un programme restauré depuis une archive `.gzf` (`ExtractOriginalFile.java`). */
export const ORIGINAL_FILE_SCRIPT = "ExtractOriginalFile.java";
/** G13 : nom du fichier d'origine extrait, à côté de l'archive, dans le dossier du projet. */
export const ORIGINAL_FILE = "original.bin";
/** G13 : nom sous lequel l'archive reçue est rangée quand le fichier d'origine la remplace. */
export const ARCHIVE_FILE = "archive.gzf";

/** Ops de la session servies pendant une analyse (miroir de `READ_ONLY_OPS` de `UvServer.java`), et les lectures / le contrôle d'`analysis.*`. */
const READ_ONLY_SESSION_OPS = new Set([
	"ping", "decompile", "listing", "mapped", "assemble", "read-bytes", "types.list", "types.get", "function.info",
	"function.frame", "symbols.tree", "symbols.comments", "symbols.bookmarks", "decompiler.slice",
	"search.bytes", "search.instruction", "search.scalar", "search.strings", "search.text", "quit",
	// `analysis.*` : seules la lecture et le contrôle du run passent ; `setOptions` / `run` sont des écritures.
	"analysis.options", "analysis.status", "analysis.cancel", "analysis.log",
	// `scripts.*` (G12) : seuls le suivi (`output`) et l'arrêt d'un run passent ; `run` / `undo` / `redo` sont des écritures.
	"scripts.output", "scripts.stop",
	// `interop.export*` (G13) : lisent l'état courant ; le service refuse lui-même l'export pendant un run (`importSarif` écrit).
	"interop.exportGzf", "interop.exportSarif", "interop.exportC",
	// `diff.read` (G14) : lit les annotations des fonctions source ; `diff.apply` écrit (garde d'écriture).
	"diff.read",
]);
export const isReadOnlySessionOp = (op: string): boolean => READ_ONLY_SESSION_OPS.has(op);

/** Ce qui verrouille les écritures d'un projet : une analyse (G11) ou un script (G12). */
export type WriteLock = "analysis-running" | "script-running";

const LOCK_MESSAGES: Readonly<Record<WriteLock, string>> = {
	"analysis-running": "An analysis is running; try again when it has finished.",
	"script-running": "A script is running; try again when it has finished.",
};

/** L'erreur de garde : même corps qu'une erreur de la session (`{code, message}`), donc même traitement. */
export const writeLockError = (code: WriteLock): SessionError => new SessionError({ code, message: LOCK_MESSAGES[code] });
export const analysisRunningError = (): SessionError => writeLockError("analysis-running");

/** Profondeur d'analyse ghidra (contrat `docs/CONTRACT-analysis.md`). */
export type AnalysisMode = "default" | "full";

/** 2ᵉ argument d'`ExportModel.java` : export allégé, sans décompilation (docs/CONTRACT-decompile.md). */
export const EXPORT_SKIP_DECOMPILE = "skipDecompile";

const PROJECT_NAME = "uv";
/** Sous-dossier du projet Ghidra dans le dossier du projet Ultraviolet. */
const GPR_DIR = "ghidra-gpr";

/** Ce que le moteur attend d'une session (`GhidraSession`, ou un faux dans les tests). */
export interface SessionLike {
	readonly alive: boolean;
	readonly exited: Promise<number>;
	request(op: string, payload?: Record<string, unknown>, timeoutMs?: number): Promise<Record<string, unknown>>;
	close(graceMs?: number): Promise<void>;
	kill(): void;
}

/** Inactivité avant fermeture de la session (`UV_GHIDRA_IDLE_MS`, 10 min par défaut). */
const DEFAULT_IDLE_MS = 10 * 60 * 1000;
/** Script de la session persistante (`docs/CONTRACT-ghidra-session.md`). */
export const SESSION_SCRIPT = "UvServer.java";

interface Job {
	process: Subprocess<"ignore", number, number>;
	/** Résolution à la fin du processus (code de sortie). */
	exited: Promise<number>;
	modelPath: string;
	logPath: string;
}

export class GhidraEngine implements Engine {
	readonly name = "ghidra" as const;
	readonly #analyze: string;
	readonly #scripts: string;
	readonly #log: (message: string) => void;
	readonly #jobs = new Map<string, Job>();
	/** `analyzeHeadless` et dossier des scripts : le diff de versions (G14) lance son propre processus. */
	get analyzePath(): string {
		return this.#analyze;
	}
	get scriptsPath(): string {
		return this.#scripts;
	}
	/**
	 * Cache du modèle **parsé**, clé = chemin de `model.json`. Invalidé quand le
	 * fichier change (`mtimeMs` + `size`), ce qui couvre ré-analyse comme
	 * édition : un `model.json` réécrit est relu à la requête suivante.
	 */
	readonly #cache = new Map<string, { stamp: string; model: GhidraModel }>();
	/** Lecture/stat injectables : les tests comptent les accès sans lancer Ghidra. */
	readonly #readModel: (path: string) => string;
	readonly #statModel: (path: string) => { stamp: string } | null;
	/** Session persistante : **une seule**, celle du projet actif. */
	#session: { projectId: string; session: SessionLike; timer: ReturnType<typeof setTimeout> | null } | null = null;
	readonly #sessionFactory: (cmd: string[], cwd: string) => SessionLike;
	readonly #sessionOption: boolean | undefined;
	readonly #idleMs: number;
	/** Décompilations en cours, clé `<modèle>#<entrée>` : une fonction n'est demandée qu'une fois. */
	readonly #decompiling = new Map<string, Promise<boolean>>();
	/** Génération par fonction : une édition la change, un résultat plus ancien est jeté. */
	readonly #generation = new Map<string, number>();
	/** Requêtes **utilisateur** en cours (`decompile`, `apply`) : le préchauffage leur laisse la place. */
	#userBusy = 0;
	#prewarm: { projectId: string; cancelled: boolean } | null = null;
	readonly #prewarmEnabled: boolean;
	/** Options du décompilateur à rejouer à l'ouverture d'une session (G8) : `null` = rien à rejouer. */
	readonly #sessionInit: ((projectId: string) => Record<string, unknown> | null) | undefined;

	constructor(options: {
		/** `/ghidra/support/analyzeHeadless` (voir `UV_GHIDRA_ANALYZE`). */
		analyze: string;
		/** Dossier des scripts (voir `UV_GHIDRA_SCRIPTS`). */
		scripts: string;
		log?: (message: string) => void;
		/** Remplace `readFileSync` (tests : compter les relectures). */
		readModel?: (path: string) => string;
		/** Remplace `statSync` (tests : simuler une réécriture du modèle). */
		statModel?: (path: string) => { stamp: string } | null;
		/** Session persistante : `false` la désactive (défaut : `UV_GHIDRA_SESSION !== "0"`, lu à chaque édition). */
		session?: boolean;
		/** Remplace le lancement de la session (tests). */
		sessionFactory?: (cmd: string[], cwd: string) => SessionLike;
		/** Inactivité avant fermeture de la session (défaut `UV_GHIDRA_IDLE_MS`, 10 min). */
		idleMs?: number;
		/** Préchauffage du C en tâche de fond (défaut : `UV_GHIDRA_PREWARM !== "0"`). */
		prewarm?: boolean;
		/**
		 * Options du décompilateur stockées du projet (`decompiler-options.json`) : rejouées par
		 * `decompiler.options` **avant** toute autre requête d'une session qui vient de s'ouvrir.
		 */
		sessionInit?: (projectId: string) => Record<string, unknown> | null;
	}) {
		this.#sessionInit = options.sessionInit;
		this.#analyze = options.analyze;
		this.#scripts = options.scripts;
		this.#log = options.log ?? ((message) => console.error(`[ghidra] ${message}`));
		this.#sessionOption = options.session;
		this.#prewarmEnabled = options.prewarm ?? process.env.UV_GHIDRA_PREWARM !== "0";
		this.#idleMs = options.idleMs ?? (Number(process.env.UV_GHIDRA_IDLE_MS) || DEFAULT_IDLE_MS);
		this.#sessionFactory =
			options.sessionFactory ??
			((cmd, cwd) =>
				new GhidraSession(cmd, {
					cwd,
					timeoutMs: Number(process.env.UV_GHIDRA_SESSION_TIMEOUT_MS) || undefined,
				}));
		this.#readModel = options.readModel ?? ((path) => readFileSync(path, "utf8"));
		this.#statModel =
			options.statModel ??
			((path) => {
				try {
					const stat = statSync(path);
					return { stamp: `${stat.mtimeMs}:${stat.size}` };
				} catch {
					return null;
				}
			});
	}

	/** Modèle déjà en mémoire ou lisible sur disque, sans attendre (`null` s'il n'est pas prêt). */
	peekModel(projectId: string, binaryPath: string): GhidraModel | null {
		return this.#cachedModel(this.modelPath(projectId, binaryPath));
	}

	/**
	 * Modèle parsé, depuis le cache quand le fichier n'a pas bougé. Un
	 * `model.json` de 191 Mo (PE) n'est donc lu **qu'une fois** par version.
	 */
	async model(projectId: string, binaryPath: string): Promise<GhidraModel | null> {
		const modelPath = this.modelPath(projectId, binaryPath);
		return this.#cachedModel(modelPath);
	}

	#cachedModel(modelPath: string): GhidraModel | null {
		const stamp = this.#statModel(modelPath);
		if (!stamp) {
			this.#cache.delete(modelPath);
			return null;
		}
		const hit = this.#cache.get(modelPath);
		if (hit && hit.stamp === stamp.stamp) return hit.model;
		const model = parseGhidraModel(this.#readModel(modelPath));
		// Modèle d'une autre version de format (ancien C, options du décompilateur
		// différentes) : on le traite comme absent. `start` verra le `.gpr` et
		// fera une ré-export par réouverture, sans ré-analyser.
		if (model && (model.modelVersion ?? 1) !== MODEL_FORMAT_VERSION) {
			this.#cache.delete(modelPath);
			return null;
		}
		if (model) {
			this.#mergeDecompCache(model, modelPath);
			this.#cache.set(modelPath, { stamp: stamp.stamp, model });
		} else this.#cache.delete(modelPath);
		return model;
	}

	/**
	 * Applique une intention d'édition (`ApplyEdit.java`) sur le projet `.gpr`,
	 * sans ré-analyse, puis **invalide le cache** du modèle : la prochaine
	 * lecture repart du `model.json` réécrit par une passe `ExportModel`
	 * ultérieure, ou du C ré-exporté pour la fonction touchée.
	 *
	 * Renvoie le log et le C ré-exporté (`null` si aucun fichier n'a été écrit).
	 */
	async applyEdit(
		projectId: string,
		binaryPath: string,
		intent: { action: string; target: string; value: string },
	): Promise<{
		ok: boolean;
		log: string;
		code: string | null;
		snapshot: GhidraFunctionSnapshot | null;
		before: string | null;
		after: string | null;
	}> {
		const locked = this.#writesLocked.get(projectId);
		if (locked) throw writeLockError(locked);
		const work = this.#workDir(projectId, binaryPath);
		const intentPath = join(work, "edit-intent.json");
		const outDir = join(work, "edit-out");
		mkdirSync(outDir, { recursive: true });
		writeFileSync(intentPath, JSON.stringify(intent), "utf8");
		const logPath = join(work, "edit.log");
		// Chemin rapide : la session persistante (quelques centaines de ms). Si elle est
		// désactivée, absente ou défaillante, on retombe sur le processus par édition.
		// Le C décompilé de la fonction touchée est périmé dès maintenant (une décompilation déjà
		// demandée à la session rendrait l'ancien état) et le restera après : invalidation des deux côtés.
		this.#invalidateEdited(projectId, binaryPath, intent.target, GhidraEngine.changesCallerCode(intent));
		this.#userBusy += 1;
		let sessionLog: string | null;
		try {
			sessionLog = await this.#applyInSession(projectId, binaryPath, intentPath, outDir);
		} finally {
			this.#userBusy -= 1;
		}
		this.#invalidateEdited(projectId, binaryPath, intent.target, GhidraEngine.changesCallerCode(intent));
		let exitCode = 0;
		let log = sessionLog ?? "";
		if (sessionLog === null) {
			const fd = openSync(logPath, "w");
			const child = spawn({
				cmd: [this.#analyze, ...this.reopenArgs(binaryPath, this.modelPath(projectId, binaryPath), { fullExport: true }), "-postScript", "ApplyEdit.java", intentPath, outDir],
				stdout: fd,
				stderr: fd,
				stdin: "ignore",
				env: { ...process.env, HOME: process.env.HOME ?? "/data/home" },
			});
			exitCode = await child.exited.catch(() => 1);
			log = existsSync(logPath) ? readFileSync(logPath, "utf8") : "";
		}
		// Toute édition change le modèle : le cache doit tomber, même si la
		// passe a échoué (un fichier à moitié écrit ne doit pas être servi).
		this.invalidate(projectId, binaryPath);
		const address = /0x([0-9a-fA-F]+)/.exec(intent.target);
		let code: string | null = null;
		let snapshot: GhidraFunctionSnapshot | null = null;
		if (address) {
			for (const name of readdirSync(outDir)) {
				const matches = name.toLowerCase().includes(address[1]!.toLowerCase());
				if (!matches) continue;
				if (name.toLowerCase().endsWith(".c")) {
					code = readFileSync(join(outDir, name), "utf8");
				}
				if (name.toLowerCase().endsWith(".json")) {
					try {
						snapshot = JSON.parse(readFileSync(join(outDir, name), "utf8")) as GhidraFunctionSnapshot;
					} catch {
						snapshot = null; // instantané illisible : le service gardera le modèle d'avant
					}
				}
			}
		}
		const ok =
			exitCode === 0 &&
			/ApplyEdit: (RETYPE OK|RENAME|COMMENT|SIGNATURE OK|STRUCTURE OK|UV-PATCH)/.test(log) &&
			!/ApplyEdit: ERROR/.test(log);
		// Opérations structurelles : le script rend les états d'unité, seule
		// source fiable du `before`/`after` (le modèle ne les porte pas).
		const structure = /ApplyEdit: STRUCTURE OK before=(\S+) after=(\S+)/.exec(log);
		return {
			ok,
			log,
			code,
			snapshot,
			before: structure ? structure[1]! : null,
			after: structure ? structure[2]! : null,
		};
	}

	// ------------------------------------------------------------ session

	#sessionEnabled(): boolean {
		return this.#sessionOption ?? process.env.UV_GHIDRA_SESSION !== "0";
	}

	/** La session de ce projet est-elle vivante ? */
	hasSession(projectId: string): boolean {
		return this.#session?.projectId === projectId && this.#session.session.alive;
	}

	/**
	 * Ouvre (ou renvoie) la session persistante du projet. Il n'y en a **qu'une** :
	 * ouvrir un autre projet ferme d'abord la précédente. Renvoie `null` — sans
	 * erreur — quand la session est désactivée, qu'il n'y a pas encore de `.gpr`
	 * ou qu'une analyse tourne (le `.gpr` est alors verrouillé par elle).
	 *
	 * Le démarrage (~9 s) n'est pas attendu ici : `request` attend `ready`.
	 */
	async openSession(projectId: string, binaryPath: string): Promise<SessionLike | null> {
		if (!this.#sessionEnabled()) return null;
		if (!existsSync(join(this.gprDir(projectId, binaryPath), `${PROJECT_NAME}.gpr`))) return null;
		const running = this.#jobs.get(projectId);
		if (running && running.process.exitCode === null) return null;
		const current = this.#session;
		if (current?.projectId === projectId && current.session.alive) {
			this.#touch();
			return current.session;
		}
		if (current) await this.#closeCurrentSession();
		// Un appel concurrent a pu créer la session pendant la fermeture ci-dessus.
		const again = this.#session;
		if (again?.projectId === projectId && again.session.alive) return again.session;

		const cwd = this.#workDir(projectId, binaryPath);
		mkdirSync(cwd, { recursive: true });
		const cmd = [this.#analyze, ...this.sessionArgs(binaryPath)];
		this.#log(`session ghidra démarrée pour ${projectId}`);
		const session = this.#sessionFactory(cmd, cwd);
		const entry = { projectId, session, timer: null as ReturnType<typeof setTimeout> | null };
		this.#session = entry;
		void session.exited.then(() => {
			// Processus mort (crash, kill) : on ne garde pas une session fantôme.
			if (this.#session === entry) this.#clearSession();
		});
		this.#touch();
		this.#replayOptions(projectId, session);
		this.#startPrewarm(projectId, binaryPath);
		return session;
	}

	/**
	 * Une session neuve repart des options par défaut : on y rejoue celles du projet. La requête part avant
	 * toute autre (les requêtes d'une session sont servies dans l'ordre) ; un échec est journalisé, jamais fatal.
	 */
	#replayOptions(projectId: string, session: SessionLike): void {
		let options: Record<string, unknown> | null = null;
		try {
			options = this.#sessionInit?.(projectId) ?? null;
		} catch (error) {
			this.#log(`options du décompilateur illisibles pour ${projectId} : ${(error as Error).message}`);
		}
		if (!options) return;
		session.request("decompiler.options", { options }).catch((error: Error) => {
			this.#log(`options du décompilateur non rejouées pour ${projectId} : ${error.message}`);
		});
	}

	/** Ferme la session du projet (toutes si `projectId` est omis). `true` si une session a été fermée. */
	async closeSession(projectId?: string): Promise<boolean> {
		const current = this.#session;
		if (!current) return false;
		if (projectId !== undefined && current.projectId !== projectId) return false;
		await this.#closeCurrentSession();
		return true;
	}

	/** Arguments de la session : `-process` sans analyse, puis `UvServer.java` (`-scriptPath` : `;` entre dossiers). */
	sessionArgs(binaryPath: string): string[] {
		return [
			this.gprDir("", binaryPath),
			PROJECT_NAME,
			"-process",
			"-noanalysis",
			"-scriptPath",
			this.#scripts,
			"-postScript",
			SESSION_SCRIPT,
		];
	}

	async #closeCurrentSession(): Promise<void> {
		const current = this.#session;
		if (!current) return;
		this.#clearSession();
		this.#cancelPrewarm();
		this.#log(`session ghidra fermée pour ${current.projectId}`);
		await current.session.close().catch(() => current.session.kill());
	}

	#clearSession(): void {
		if (this.#session?.timer) clearTimeout(this.#session.timer);
		this.#session = null;
	}

	/** Repousse l'échéance d'inactivité. */
	#touch(): void {
		const current = this.#session;
		if (!current) return;
		if (current.timer) clearTimeout(current.timer);
		current.timer = setTimeout(() => {
			if (this.#session === current) void this.#closeCurrentSession();
		}, this.#idleMs);
		(current.timer as { unref?: () => void }).unref?.();
	}

	/**
	 * Une requête à la session du projet. `null` = pas de session utilisable (désactivée,
	 * absente, morte, délai) : l'appelant a un repli. Une erreur **métier** de la session
	 * (`unknown-function`, `bad-request`) est relancée : la session, elle, est saine.
	 */
	async #sessionRequest(
		projectId: string,
		binaryPath: string,
		op: string,
		payload: Record<string, unknown>,
		timeoutMs?: number,
		internal = false,
	): Promise<Record<string, unknown> | null> {
		// G11 : tant qu'une analyse tourne, seules les lectures et le contrôle du run passent
		// (`internal` : le service lui-même, qui sauvegarde à la fin du run).
		const locked = this.#writesLocked.get(projectId);
		if (!internal && locked && !isReadOnlySessionOp(op)) throw writeLockError(locked);
		let session: SessionLike | null;
		try {
			session = await this.openSession(projectId, binaryPath);
		} catch (error) {
			this.#log(`session ghidra indisponible pour ${projectId} : ${(error as Error).message}`);
			return null;
		}
		if (!session) return null;
		try {
			const body = await session.request(op, payload, timeoutMs);
			this.#touch();
			return body;
		} catch (error) {
			const message = (error as Error).message;
			if (/^(unknown-function|bad-request):/.test(message)) throw error;
			// `types.*` : la session a répondu, elle est saine ; le code et les champs en plus sont
			// l'affaire de l'appelant (`invalid-declaration` + ligne, `type-in-use`…), sans repli.
			// `function.*` (G7) : même règle (`function-not-found`, `invalid-value`, `variable-exists`…).
			// `decompiler.*` (G8) : même règle (`token-not-found`, `invalid-signature`, `cannot-split`…).
			// `symbols.*` (G9) : même règle (`label-not-found`, `address-not-mapped`, `not-manual`…).
			if ((op.startsWith("types.") || op.startsWith("function.") || op.startsWith("decompiler.") || op.startsWith("symbols.") || op.startsWith("search.") || op.startsWith("analysis.") || op.startsWith("scripts.") || op.startsWith("interop.") || op.startsWith("fid.") || op.startsWith("debuginfo.") || op.startsWith("diff.")) && error instanceof SessionError) throw error;
			this.#log(`session ghidra défaillante pour ${projectId} (${message}) : repli sur un processus par requête`);
			if (this.#session?.session === session) this.#clearSession();
			session.kill();
			// Le `.gpr` doit être libre avant le repli : on attend la fin du processus, bornée.
			await Promise.race([session.exited, new Promise((resolve) => setTimeout(resolve, 5_000))]);
			return null;
		}
	}

	/**
	 * Requête brute à la session du projet, pour le listing linéaire (`GhidraLinear`) : `listing`,
	 * `mapped`, `assemble`, `read-bytes`, `write-bytes`. `null` = pas de session utilisable ; un
	 * projet Ghidra n'a **pas** de repli, l'appelant remonte l'erreur.
	 */
	sessionOp(
		projectId: string,
		binaryPath: string,
		op: string,
		payload: Record<string, unknown>,
		timeoutMs?: number,
		internal = false,
	): Promise<Record<string, unknown> | null> {
		return this.#sessionRequest(projectId, binaryPath, op, payload, timeoutMs, internal);
	}

	// ------------------------------------------------ garde d'écriture (G11)

	/** Projets dont l'analyse (`running` / `exporting`) ou un script tourne : toute écriture répond avec le code du verrou. */
	readonly #writesLocked = new Map<string, WriteLock>();

	lockWrites(projectId: string, code: WriteLock = "analysis-running"): void {
		this.#writesLocked.set(projectId, code);
	}

	/** Lève la garde ; avec `code`, seulement si c'est la sienne (une analyse ne lève pas la garde d'un script). */
	unlockWrites(projectId: string, code?: WriteLock): void {
		if (code && this.#writesLocked.get(projectId) !== code) return;
		this.#writesLocked.delete(projectId);
	}

	/** Le code du verrou en place (`null` : aucune garde). */
	writeLock(projectId: string): WriteLock | null {
		return this.#writesLocked.get(projectId) ?? null;
	}

	writesLocked(projectId: string): boolean {
		return this.#writesLocked.has(projectId);
	}

	/**
	 * Applique l'édition dans la session. `null` = pas de session utilisable : l'appelant
	 * retombe sur le processus par édition. Un échec **métier** n'est pas une erreur ici : il
	 * est dans le journal (`ApplyEdit: ERROR`).
	 */
	async #applyInSession(projectId: string, binaryPath: string, intentPath: string, outDir: string): Promise<string | null> {
		const body = await this.#sessionRequest(projectId, binaryPath, "apply", { intentPath, outDir });
		if (body === null) return null;
		return typeof body.log === "string" ? body.log : "";
	}

	// ------------------------------------------- décompilation à la demande (G2)

	/** Cache disque du C : `<projet>/ghidra/decomp/<entrée>.json` (docs/CONTRACT-decompile.md). */
	decompDir(projectId: string, binaryPath: string): string {
		return join(this.#workDir(projectId, binaryPath), "decomp");
	}

	/**
	 * Le nom ou la signature d'une fonction sont écrits dans le C de tous ses appelants : jeton + lien
	 * (`c.function`, cible `/function/…`), résolus par ce nom. Les membres (`/param/`, `/local/`, `/return`) et
	 * les commentaires restent dans la fonction éditée. Les globales, étiquettes et segments passent déjà par
	 * un ré-export complet du modèle (`#wipeDecompCache`).
	 */
	static changesCallerCode(intent: { action: string; target: string }): boolean {
		if (intent.action === "signature") return FUNCTION_TARGET.test(intent.target);
		return intent.action === "rename" && FUNCTION_TARGET.test(intent.target);
	}

	/** Entrée de fonction normalisée comme dans le modèle : minuscules, 8 chiffres au moins. */
	static normalizeEntry(entry: string): string {
		return entry.replace(/^0[xX]/, "").toLowerCase().padStart(8, "0");
	}

	#generationOf(modelPath: string, entry: string): number {
		return (this.#generation.get(`${modelPath}#${entry}`) ?? 0) + (this.#generation.get(`${modelPath}#*`) ?? 0);
	}

	#bumpGeneration(modelPath: string, entry: string): void {
		const key = `${modelPath}#${entry}`;
		this.#generation.set(key, (this.#generation.get(key) ?? 0) + 1);
	}

	/** Fusionne le cache disque dans un modèle fraîchement lu (modèle allégé seulement). */
	#mergeDecompCache(model: GhidraModel, modelPath: string): void {
		if (model.decompileOnDemand !== true) return;
		const dir = join(dirname(modelPath), "decomp");
		let names: string[];
		try {
			names = readdirSync(dir);
		} catch {
			return;
		}
		const byEntry = new Map<string, GhidraFunction>();
		for (const fn of model.functions) byEntry.set(GhidraEngine.normalizeEntry(fn.entry), fn);
		for (const name of names) {
			if (!name.endsWith(".json")) continue;
			const fn = byEntry.get(name.slice(0, -".json".length).toLowerCase());
			if (!fn || !needsDecompile(model, fn)) continue;
			try {
				applyDecompileSnapshot(fn, JSON.parse(readFileSync(join(dir, name), "utf8")) as GhidraDecompileSnapshot);
			} catch {
				// fichier illisible : ignoré, la fonction sera redemandée puis réécrite
			}
		}
	}

	/** Vide tout le cache disque du C d'un projet (le modèle est réécrit : tout est à refaire). */
	#wipeDecompCache(projectId: string, binaryPath: string): void {
		const modelPath = this.modelPath(projectId, binaryPath);
		this.#generation.set(`${modelPath}#*`, (this.#generation.get(`${modelPath}#*`) ?? 0) + 1);
		this.#cancelPrewarm();
		rmSync(this.decompDir(projectId, binaryPath), { recursive: true, force: true });
	}

	/**
	 * Une édition touche une fonction : son C disque est périmé, et un résultat de
	 * décompilation encore en vol aussi. La cible est en adresses Ghidra ; une adresse à
	 * l'intérieur d'une fonction (commentaire d'instruction…) invalide la fonction qui la contient.
	 */
	#invalidateEdited(projectId: string, binaryPath: string, target: string, callers = false): void {
		const match = /0x([0-9a-fA-F]+)/.exec(target);
		if (!match) return;
		const address = Number.parseInt(match[1]!, 16);
		const modelPath = this.modelPath(projectId, binaryPath);
		const entries = new Set<string>([GhidraEngine.normalizeEntry(match[1]!)]);
		// Le nom (ou la signature) d'une fonction est écrit dans le C de ses **appelants** : on les invalide
		// aussi, d'après les références du modèle — jamais tout le cache.
		if (callers) {
			const indexed = this.#cachedModel(modelPath);
			if (indexed) for (const caller of functionCallerEntries(indexed, match[1]!)) entries.add(caller);
		}
		const model = this.#cache.get(modelPath)?.model;
		if (model) {
			for (const fn of model.functions) {
				const entry = Number.parseInt(fn.entry, 16);
				if (Number.isFinite(entry) && address >= entry && address < entry + Math.max(fn.size, 1)) {
					entries.add(GhidraEngine.normalizeEntry(fn.entry));
				}
			}
		}
		for (const entry of entries) {
			this.#bumpGeneration(modelPath, entry);
			rmSync(join(this.decompDir(projectId, binaryPath), `${entry}.json`), { force: true });
		}
	}

	/**
	 * Le C déjà décompilé est périmé (G8) ; il sera redemandé à la session à la prochaine lecture.
	 * - Sans `address` (changement d'options) : tout le projet — `decomp/` supprimé, `decompiled:false` dans le
	 *   modèle en mémoire, décompilations en vol jetées, préchauffage relancé ; le modèle n'est pas refait.
	 *   Un export complet (pas « à la demande ») passe en mode à la demande **en mémoire** pour que le C soit redemandé.
	 * - Avec `address` (Ghidra, `0x101234` ou entrée ; split / merge / override d'appel) : la seule fonction qui la
	 *   contient. Un export complet ne peut pas être rafraîchi fonction par fonction (le `model.json` du disque
	 *   resterait périmé) : rendu `false`, l'appelant ré-exporte.
	 * Rendu : `true` si l'invalidation suffit, `false` si l'appelant doit ré-exporter le modèle.
	 */
	invalidateDecompiled(projectId: string, binaryPath: string, address?: string): boolean {
		const modelPath = this.modelPath(projectId, binaryPath);
		const model = this.#cachedModel(modelPath);
		if (address === undefined) {
			this.#wipeDecompCache(projectId, binaryPath);
			if (model) {
				model.decompileOnDemand = true;
				for (const fn of model.functions) {
					fn.decompiled = false;
					fn.attempted = false;
				}
			}
			this.#startPrewarm(projectId, binaryPath);
			return true;
		}
		if (!model || model.decompileOnDemand !== true) return false;
		this.#invalidateEdited(projectId, binaryPath, address);
		const raw = /0x([0-9a-fA-F]+)/.exec(address)?.[1] ?? address;
		const wanted = Number.parseInt(raw, 16);
		for (const fn of model.functions) {
			const entry = Number.parseInt(fn.entry, 16);
			if (Number.isFinite(entry) && wanted >= entry && wanted < entry + Math.max(fn.size, 1)) {
				fn.decompiled = false;
				fn.attempted = false;
			}
		}
		return true;
	}

	/** Avancement de la décompilation (`done === total` : export complet ou tout fait). */
	decompileStatus(projectId: string, binaryPath: string): { done: number; total: number } | null {
		const model = this.#cachedModel(this.modelPath(projectId, binaryPath));
		return model ? decompileProgress(model) : null;
	}

	/**
	 * S'assure que le C de la fonction (`entry`, adresse Ghidra) est dans le modèle : le demande
	 * à la session s'il n'y est pas, l'écrit sur disque et le fusionne dans le modèle en cache.
	 * `true` = utilisable (déjà là, ou tentative faite, même si le décompilateur a échoué sur
	 * cette fonction) ; `false` = impossible (ni session ni repli, fonction inconnue).
	 * Une requête de l'utilisateur passe devant le préchauffage (`prewarm`).
	 */
	async ensureDecompiled(projectId: string, binaryPath: string, entry: string, options: { prewarm?: boolean } = {}): Promise<boolean> {
		const modelPath = this.modelPath(projectId, binaryPath);
		const wanted = GhidraEngine.normalizeEntry(entry);
		const find = (): { model: GhidraModel; fn: GhidraFunction } | null => {
			const model = this.#cachedModel(modelPath);
			const fn = model?.functions.find((candidate) => GhidraEngine.normalizeEntry(candidate.entry) === wanted);
			return model && fn ? { model, fn } : null;
		};
		const first = find();
		if (!first) return false;
		if (!needsDecompile(first.model, first.fn)) return true;
		const key = `${modelPath}#${wanted}`;
		const running = this.#decompiling.get(key);
		if (running) return running;
		const prewarm = options.prewarm === true;
		const task = (async (): Promise<boolean> => {
			// Une édition pendant la requête rend son résultat périmé : on recommence (3 fois au plus).
			for (let attempt = 0; attempt < 3; attempt += 1) {
				const current = find();
				if (!current) return false;
				if (!needsDecompile(current.model, current.fn)) return true;
				const generation = this.#generationOf(modelPath, wanted);
				if (!prewarm) this.#userBusy += 1;
				let snapshot: GhidraDecompileSnapshot | null;
				try {
					snapshot = await this.#requestDecompile(projectId, binaryPath, wanted, prewarm);
				} finally {
					if (!prewarm) this.#userBusy -= 1;
				}
				if (!snapshot) return false;
				if (this.#generationOf(modelPath, wanted) !== generation) continue;
				const dir = this.decompDir(projectId, binaryPath);
				try {
					mkdirSync(dir, { recursive: true });
					const tmp = join(dir, `${wanted}.json.tmp`);
					writeFileSync(tmp, JSON.stringify(snapshot), "utf8");
					renameSync(tmp, join(dir, `${wanted}.json`));
				} catch (error) {
					this.#log(`cache du C non écrit pour ${wanted} : ${(error as Error).message}`);
				}
				const merged = find();
				if (merged) applyDecompileSnapshot(merged.fn, snapshot);
				return true;
			}
			return false;
		})().finally(() => this.#decompiling.delete(key));
		this.#decompiling.set(key, task);
		return task;
	}

	/** Une décompilation : par la session, à défaut (sauf préchauffage) par un processus. */
	async #requestDecompile(projectId: string, binaryPath: string, entry: string, prewarm: boolean): Promise<GhidraDecompileSnapshot | null> {
		let body: Record<string, unknown> | null;
		try {
			body = await this.#sessionRequest(projectId, binaryPath, "decompile", { address: entry });
		} catch (error) {
			this.#log(`décompilation refusée pour ${entry} : ${(error as Error).message}`);
			return null;
		}
		if (body) return body as unknown as GhidraDecompileSnapshot;
		if (prewarm) return null;
		return this.#decompileViaProcess(projectId, binaryPath, entry);
	}

	#processChain: Promise<unknown> = Promise.resolve();

	/**
	 * Repli sans session (`UV_GHIDRA_SESSION=0`, session morte) : un processus `ApplyEdit.java`
	 * en action `decompile` (≈ 10 s). Sérialisé : deux processus ne rouvrent pas le même `.gpr`.
	 */
	#decompileViaProcess(projectId: string, binaryPath: string, entry: string): Promise<GhidraDecompileSnapshot | null> {
		const run = async (): Promise<GhidraDecompileSnapshot | null> => {
			const work = this.#workDir(projectId, binaryPath);
			const outDir = join(work, "decomp-out");
			mkdirSync(outDir, { recursive: true });
			const intentPath = join(work, "decompile-intent.json");
			writeFileSync(intentPath, JSON.stringify({ action: "decompile", target: `/function/0x${entry}`, value: "" }), "utf8");
			const result = join(outDir, `${entry}.json`);
			rmSync(result, { force: true });
			const logPath = join(work, "decompile.log");
			const fd = openSync(logPath, "w");
			const child = spawn({
				cmd: [
					this.#analyze,
					this.gprDir(projectId, binaryPath),
					PROJECT_NAME,
					"-process",
					"-noanalysis",
					"-scriptPath",
					this.#scripts,
					"-postScript",
					"ApplyEdit.java",
					intentPath,
					outDir,
				],
				stdout: fd,
				stderr: fd,
				stdin: "ignore",
				env: { ...process.env, HOME: process.env.HOME ?? "/data/home" },
			});
			await child.exited.catch(() => 1);
			closeSync(fd);
			try {
				return JSON.parse(readFileSync(result, "utf8")) as GhidraDecompileSnapshot;
			} catch {
				return null;
			}
		};
		const next = this.#processChain.then(run, run);
		this.#processChain = next.catch(() => undefined);
		return next;
	}

	/**
	 * Préchauffage : décompile en tâche de fond les fonctions pas encore faites, **par taille
	 * croissante**, une requête à la fois, et laisse la place à toute requête utilisateur
	 * (`ensureDecompiled` sans `prewarm`, `apply`). S'arrête à la fermeture de la session et au
	 * premier échec. Lancé à chaque ouverture de session.
	 */
	#startPrewarm(projectId: string, binaryPath: string): void {
		if (!this.#prewarmEnabled) return;
		this.#cancelPrewarm();
		const run = { projectId, cancelled: false };
		this.#prewarm = run;
		void (async () => {
			const model = this.#cachedModel(this.modelPath(projectId, binaryPath));
			if (!model || model.decompileOnDemand !== true) return;
			const pending = model.functions
				.filter((fn) => needsDecompile(model, fn))
				.sort((a, b) => a.size - b.size)
				.map((fn) => fn.entry);
			for (const entry of pending) {
				while (this.#userBusy > 0 && !run.cancelled) await new Promise((resolve) => setTimeout(resolve, 10));
				if (run.cancelled || this.#session?.projectId !== projectId) return;
				const ok = await this.ensureDecompiled(projectId, binaryPath, entry, { prewarm: true });
				if (!ok) return;
			}
			if (this.#prewarm === run) this.#prewarm = null;
		})().catch((error: Error) => this.#log(`préchauffage interrompu : ${error.message}`));
	}

	#cancelPrewarm(): void {
		if (this.#prewarm) this.#prewarm.cancelled = true;
		this.#prewarm = null;
	}

	/** Vide le cache d'un projet (les tests s'en servent, les éditions aussi). */
	invalidate(projectId: string, binaryPath: string): void {
		this.#cache.delete(this.modelPath(projectId, binaryPath));
	}

	/** Dossier de travail du moteur pour un projet. */
	#workDir(projectId: string, binaryPath: string): string {
		return join(dirname(binaryPath), "ghidra");
	}

	/**
	 * G11 : `analyze.log` est réécrit à chaque ré-export / réouverture ; le log de **l'import** (celui qui porte
	 * l'analyse) est mis de côté une fois dans `analyze-import.log`, pour le journal d'analyse.
	 */
	#preserveImportLog(work: string): void {
		const kept = join(work, "analyze-import.log");
		const current = join(work, "analyze.log");
		try {
			if (existsSync(kept) || !existsSync(current)) return;
			if (IMPORT_LOG_MARKER.test(readFileSync(current, "utf8"))) writeFileSync(kept, readFileSync(current));
		} catch {
			// le journal est un confort
		}
	}

	/** Texte du log de l'import (G11) : la copie mise de côté, sinon `analyze.log` ; `""` si aucun. */
	importLog(projectId: string, binaryPath: string): string {
		const work = this.#workDir(projectId, binaryPath);
		for (const name of ["analyze-import.log", "analyze.log"]) {
			try {
				if (existsSync(join(work, name))) return readFileSync(join(work, name), "utf8");
			} catch {
				// suivant
			}
		}
		return "";
	}

	/** Dossier du projet Ultraviolet (celui du binaire) : `analysis-events.jsonl`, `debug/`, `analyzers.json`. */
	projectDir(binaryPath: string): string {
		return dirname(binaryPath);
	}

	modelPath(projectId: string, binaryPath: string): string {
		return join(this.#workDir(projectId, binaryPath), "model.json");
	}

	/**
	 * Annulation d'un script (G12). `Program.save()` vide la pile d'annulation de Ghidra et le ré-export ferme la session :
	 * l'étape `uv-script:<runId>` n'y survit pas. L'annulation en bloc repose donc sur une copie du projet (`.gpr`) prise
	 * avant le run, **échangée** avec l'état courant à chaque annulation / rétablissement (un seul dossier, deux états).
	 */
	scriptSnapshotDir(projectId: string, binaryPath: string, runId: string): string {
		return join(dirname(this.gprDir(projectId, binaryPath)), "script-snapshots", runId);
	}

	/** Ferme la session (elle sauvegarde), copie le projet. Les plus anciennes copies au-delà de `keep` sont supprimées. */
	async snapshotScriptState(projectId: string, binaryPath: string, runId: string, keep = 5): Promise<void> {
		await this.closeSession(projectId);
		const source = this.gprDir(projectId, binaryPath);
		const target = this.scriptSnapshotDir(projectId, binaryPath, runId);
		rmSync(target, { recursive: true, force: true });
		mkdirSync(dirname(target), { recursive: true });
		cpSync(source, target, { recursive: true });
		const root = dirname(target);
		const dirs = readdirSync(root)
			.map((name) => ({ name, at: statSync(join(root, name)).mtimeMs }))
			.sort((a, b) => b.at - a.at);
		for (const old of dirs.slice(keep)) rmSync(join(root, old.name), { recursive: true, force: true });
	}

	/** Run sans modification : la copie ne sert à rien. */
	discardScriptSnapshot(projectId: string, binaryPath: string, runId: string): void {
		rmSync(this.scriptSnapshotDir(projectId, binaryPath, runId), { recursive: true, force: true });
	}

	/** Échange le projet et la copie. `false` : plus de copie (écartée ou jamais prise). Le modèle exporté est à refaire par l'appelant. */
	async swapScriptSnapshot(projectId: string, binaryPath: string, runId: string): Promise<boolean> {
		const snapshot = this.scriptSnapshotDir(projectId, binaryPath, runId);
		if (!existsSync(snapshot)) return false;
		await this.closeSession(projectId);
		const current = this.gprDir(projectId, binaryPath);
		const parked = `${snapshot}.swap`;
		rmSync(parked, { recursive: true, force: true });
		renameSync(current, parked);
		try {
			renameSync(snapshot, current);
		} catch (error) {
			renameSync(parked, current);
			throw error;
		}
		renameSync(parked, snapshot);
		return true;
	}

	/** Dossier qui contient le `.gpr` (projet Ghidra persistant). */
	gprDir(projectId: string, binaryPath: string): string {
		void projectId;
		return join(dirname(binaryPath), "ghidra", GPR_DIR);
	}

	/**
	 * Arguments de l'**analyse complète** : import + analyse + export. Le projet
	 * est **conservé** (plus de `-deleteProject`) : c'est ce `.gpr` qui rend la
	 * réouverture possible sans ré-analyser.
	 */
	analysisArgs(
		binaryPath: string,
		modelPath: string,
		analysis: AnalysisMode = "default",
		importOptions?: ImportOptions,
		analyzersFile?: string,
		archive = false,
	): string[] {
		// G13 : une archive `.gzf` est restaurée telle quelle (noms, commentaires, types, signatures) : ni analyse, ni analyseurs,
		// ni `main` créé depuis l'entrée, ni préréglage `full` (docs/CONTRACT-interop.md §1).
		if (archive) {
			return [
				this.gprDir("", binaryPath),
				PROJECT_NAME,
				"-scriptPath",
				this.#scripts,
				"-import",
				binaryPath,
				"-noanalysis",
				// Les octets d'origine du programme (s'ils y sont) : le service lit le fichier pour la carte d'adresses et le listing.
				"-postScript",
				ORIGINAL_FILE_SCRIPT,
				join(dirname(binaryPath), ORIGINAL_FILE),
				"-postScript",
				"ExportModel.java",
				modelPath,
				EXPORT_SKIP_DECOMPILE,
			];
		}
		// `-scriptPath` doit précéder les options de script, et `-preScript`
		// s'exécute **après l'import, avant l'analyse** : c'est là qu'on active
		// les analyseurs désactivés par défaut (`full` seulement).
		return [
			this.gprDir("", binaryPath),
			PROJECT_NAME,
			"-scriptPath",
			this.#scripts,
			...(analysis === "full" ? ["-preScript", FULL_ANALYSIS_SCRIPT] : []),
			// G11 : les surcharges d'analyseurs passent **après** le préréglage (`full`), avant l'analyse.
			...(analyzersFile ? ["-preScript", ANALYZER_OPTIONS_SCRIPT, analyzersFile] : []),
			"-import",
			binaryPath,
			// G5 : `-processor` / `-cspec` / `-loader BinaryLoader` / `-loader-baseAddr`, juste après le fichier.
			...importArgs(importOptions),
			"-postScript",
			MAIN_FROM_ENTRY_SCRIPT,
			"-postScript",
			"ExportModel.java",
			modelPath,
			// Export allégé : le C est demandé à la session fonction par fonction (G2).
			EXPORT_SKIP_DECOMPILE,
		];
	}

	/**
	 * Arguments de **réouverture** : `-process` sur le projet existant, sans
	 * `-import` et **sans analyse** (`-noanalysis`), puis ré-export du modèle.
	 * C'est le chemin des éditions : il ne ré-analyse jamais.
	 */
	reopenArgs(binaryPath: string, modelPath: string, options: { fullExport?: boolean } = {}): string[] {
		return [
			this.gprDir("", binaryPath),
			PROJECT_NAME,
			"-process",
			"-noanalysis",
			"-scriptPath",
			this.#scripts,
			"-postScript",
			"ExportModel.java",
			modelPath,
			// `fullExport` : export complet, C compris (repli sans session : ancien chemin à l'identique).
			...(options.fullExport ? [] : [EXPORT_SKIP_DECOMPILE]),
		];
	}

	/**
	 * Lance l'analyse en tâche de fond. Rejouer `start` sur un projet déjà
	 * analysé (ou en cours) ne relance rien : c'est idempotent.
	 */
	async start(
		projectId: string,
		binaryPath: string,
		analysis: AnalysisMode = "default",
		importOptions?: ImportOptions,
		analyzersFile?: string,
		archive = false,
	): Promise<void> {
		if (this.healthSync(projectId, binaryPath)) return;
		const running = this.#jobs.get(projectId);
		if (running && running.process.exitCode === null) return;
		// Le `.gpr` est verrouillé par la session : elle part avant l'analyse.
		await this.closeSession(projectId);
		// Le modèle va être réécrit (allégé) : le C mis en cache sur disque ne le complète plus.
		this.#wipeDecompCache(projectId, binaryPath);

		const work = this.#workDir(projectId, binaryPath);
		mkdirSync(work, { recursive: true });
		const modelPath = join(work, "model.json");
		const logPath = join(work, "analyze.log");
		this.#preserveImportLog(work);
		const gpr = this.gprDir(projectId, binaryPath);
		mkdirSync(gpr, { recursive: true });

		// Projet `.gpr` déjà présent : **réouverture** (`-process -noanalysis`),
		// jamais une seconde analyse. C'est ce qui rend l'édition utilisable.
		const reopening = existsSync(join(gpr, `${PROJECT_NAME}.gpr`));
		// Migration de version : le script a changé, donc le cache de compilation
		// du volume doit tomber avant de relancer (sinon l'ancien `.class` gagne).
		if (this.needsMigration(projectId, binaryPath)) this.#clearScriptCache();
		const args = reopening
			? this.reopenArgs(binaryPath, modelPath)
			: this.analysisArgs(binaryPath, modelPath, analysis, importOptions, analyzersFile, archive);
		this.#log(reopening ? `réouverture de ${binaryPath} (sans analyse)` : `analyse de ${binaryPath} (${this.#analyze})`);
		// Les sorties de Ghidra vont dans le log du projet : utiles au diagnostic
		// et lisibles par l'opérateur (`docker exec … cat …/ghidra/analyze.log`).
		const fd = openSync(logPath, "w");
		const child = spawn({
			cmd: [this.#analyze, ...args],
			stdout: fd,
			stderr: fd,
			stdin: "ignore",
			env: { ...process.env, HOME: process.env.HOME ?? "/data/home" },
		});
		this.#jobs.set(projectId, { process: child, exited: child.exited, modelPath, logPath });
		this.#log(`analyse lancée pour ${projectId} (log ${logPath})`);
	}

	/**
	 * **Ré-export complet** du modèle, sans réanalyse : même commande qu'une
	 * réouverture (`-process -noanalysis`), mais forcée même si le modèle
	 * courant est sain — une globale ou un segment touché change le C de
	 * plusieurs fonctions, donc l'instantané d'une seule ne suffit pas.
	 *
	 * Renvoie la durée mesurée en millisecondes.
	 */
	async reexport(projectId: string, binaryPath: string): Promise<number> {
		const started = Date.now();
		// Même raison : le ré-export rouvre le `.gpr`. La session est rouverte ensuite
		// (en tâche de fond) si elle existait : la prochaine édition ne paie pas le démarrage.
		const hadSession = await this.closeSession(projectId);
		this.#wipeDecompCache(projectId, binaryPath); // le modèle est réécrit : tout le C est à redemander
		const work = this.#workDir(projectId, binaryPath);
		const modelPath = join(work, "model.json");
		const logPath = join(work, "analyze.log");
		this.#preserveImportLog(work);
		const gpr = this.gprDir(projectId, binaryPath);
		const fd = openSync(logPath, "w");
		const child = spawn({
			cmd: [this.#analyze, ...this.reopenArgs(binaryPath, modelPath)],
			stdout: fd,
			stderr: fd,
			stdin: "ignore",
			env: { ...process.env, HOME: process.env.HOME ?? "/data/home" },
		});
		this.#jobs.set(projectId, { process: child, exited: child.exited, modelPath, logPath });
		this.#log(`ré-export complet demandé pour ${projectId} (globale ou segment touché)`);
		await child.exited.catch(() => undefined);
		this.invalidate(projectId, binaryPath);
		if (hadSession) void this.openSession(projectId, binaryPath).catch(() => undefined);
		return Date.now() - started;
	}

	/**
	 * Attend la fin de l'analyse et dit si `model.json` est complet. Déterministe
	 * (on attend la sortie du processus, sans sondage) ; le service applique son
	 * propre délai maximal par-dessus.
	 */
	/**
	 * Ghidra a-t-il refusé le fichier faute de loader (`No load spec found`) ? Lu dans le log de la
	 * dernière passe : le code de sortie d'`analyzeHeadless` vaut 0 même dans ce cas.
	 */
	unknownFormat(projectId: string): boolean {
		const job = this.#jobs.get(projectId);
		if (!job) return false;
		try {
			return detectUnknownFormat(readFileSync(job.logPath, "utf8"));
		} catch {
			return false;
		}
	}

	/** G13 : le log de la dernière passe dit-il que le fichier n'est pas une archive (`detectInvalidArchive`) ? */
	invalidArchive(projectId: string): boolean {
		const job = this.#jobs.get(projectId);
		if (!job) return false;
		try {
			return detectInvalidArchive(readFileSync(job.logPath, "utf8"));
		} catch {
			return false;
		}
	}

	async completion(projectId: string): Promise<boolean> {
		const job = this.#jobs.get(projectId);
		if (!job) return false;
		await job.exited.catch(() => undefined);
		// La **version** fait partie du succès : une ré-export qui produit encore
		// l'ancien format (cache de script périmé) ne doit pas passer pour finie.
		return this.#complete(job.modelPath) && this.modelVersionAt(job.modelPath) === MODEL_FORMAT_VERSION;
	}

	/**
	 * Version de format lue dans l'**en-tête** de `model.json` (`modelVersion`
	 * est la première clé, écrite par `ExportModel`), sans parser le fichier :
	 * sur un PE le modèle pèse 191 Mo, on ne le relit pas pour ça.
	 */
	modelVersionAt(modelPath: string): number | null {
		let fd: number | null = null;
		try {
			fd = openSync(modelPath, "r");
			const buffer = Buffer.alloc(64);
			const read = readSync(fd, buffer, 0, buffer.length, 0);
			const head = buffer.subarray(0, read).toString("utf8");
			const match = /"modelVersion"\s*:\s*(\d+)/.exec(head);
			// Pas de champ = modèle v1 (avant l'introduction de la version).
			return match ? Number.parseInt(match[1]!, 10) : 1;
		} catch {
			return null;
		} finally {
			if (fd !== null) closeSync(fd);
		}
	}

	/**
	 * Ghidra compile les scripts dans `$HOME/.config/ghidra/ghidra_*_PUBLIC/osgi/
	 * compiled-bundles` — **sur le volume**, donc le `.class` d'une version
	 * précédente survit à la mise à jour de l'image et ré-exporte l'ancien
	 * format (constaté : réouverture OK, `model.json` toujours v1). On purge ce
	 * cache uniquement lors d'une migration : c'est exactement le cas où le
	 * script a changé.
	 */
	#clearScriptCache(): void {
		const configDir = join(process.env.HOME ?? "/data/home", ".config", "ghidra");
		if (!existsSync(configDir)) return;
		for (const entry of readdirSync(configDir)) {
			const bundles = join(configDir, entry, "osgi", "compiled-bundles");
			if (existsSync(bundles)) {
				rmSync(bundles, { recursive: true, force: true });
				this.#log(`cache de scripts compilés purgé (${bundles})`);
			}
		}
	}

	/** Un modèle existe-t-il mais dans une autre version de format ? */
	needsMigration(projectId: string, binaryPath: string): boolean {
		const version = this.modelVersionAt(this.modelPath(projectId, binaryPath));
		return version !== null && version !== MODEL_FORMAT_VERSION;
	}

	/** Santé : `model.json` présent, complet **et** de la version courante. */
	async health(projectId: string): Promise<boolean> {
		const job = this.#jobs.get(projectId);
		if (!job) return false;
		return this.#complete(job.modelPath);
	}

	#complete(modelPath: string): boolean {
		try {
			return statSync(modelPath).size > 0;
		} catch {
			return false;
		}
	}

	/** Variante synchrone, utilisée par `start` (idempotence). */
	healthSync(projectId: string, binaryPath: string): boolean {
		const modelPath = this.modelPath(projectId, binaryPath);
		// La version fait partie de la santé : un modèle v1 est « pas prêt »,
		// ce qui déclenche la ré-export par réouverture dans `start`.
		return this.#complete(modelPath) && this.modelVersionAt(modelPath) === MODEL_FORMAT_VERSION;
	}

	async stop(projectId: string): Promise<void> {
		await this.closeSession(projectId);
		const job = this.#jobs.get(projectId);
		if (!job) return;
		try {
			job.process.kill();
		} catch {
			// déjà terminé
		}
		this.#jobs.delete(projectId);
	}

	/** Fonctions lues dans `model.json`, adresses ramenées dans notre espace. */
	async functions(projectId: string, binaryPath?: string): Promise<EngineFunction[]> {
		const job = this.#jobs.get(projectId);
		const modelPath = job?.modelPath ?? (binaryPath ? this.modelPath(projectId, binaryPath) : null);
		if (!modelPath) throw new Error("no model.json for this project");
		const model = this.#cachedModel(modelPath);
		if (!model) throw new Error("model.json is not ready or not readable");
		const binary = binaryPath ?? this.#binaryOf(modelPath);
		const map = buildGhidraAddressMap(readWholeFile(binary), model);
		return ghidraFunctions(model, map);
	}

	/** Le binaire est le frère du dossier `ghidra/` (même dossier de projet). */
	#binaryOf(modelPath: string): string {
		const projectDir = dirname(dirname(modelPath));
		const files = readdirSync(projectDir).filter((name) => name !== "ghidra");
		if (files.length === 0) throw new Error("binary not found next to ghidra/");
		return join(projectDir, files[0]!);
	}

	/** Modèle complet (pointeurs de tokens, disasm…) — utilisé par les blocs suivants. */
}
