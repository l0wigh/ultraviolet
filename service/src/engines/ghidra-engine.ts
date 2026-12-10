/**
 * `GhidraEngine` — moteur Ghidra, **analyse en une passe** (pas de processus
 * persistant, contrairement à Rizin) : `analyzeHeadless` importe le binaire,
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
import { closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { spawn, type Subprocess } from "bun";
import { readWholeFile } from "../binary";
import { buildAddressMap } from "./address-map";
import type { Engine, EngineFunction } from "./engine";
import { GhidraSession } from "./ghidra-session";
import {
	MODEL_FORMAT_VERSION,
	ghidraFunctions,
	parseGhidraModel,
	type GhidraFunctionSnapshot,
	type GhidraModel,
} from "./ghidra-model";
export type { GhidraFunctionSnapshot };

/** Nom du projet Ghidra **persistant** (`.gpr` conservé entre les sessions). */
/** Script qui crée `main` depuis l'entrée (avant l'export du modèle). */
export const MAIN_FROM_ENTRY_SCRIPT = "CreateMainFromEntry.java";

/** Analyseurs activés par `analysis: "full"` (script de pré-analyse). */
export const FULL_ANALYSIS_SCRIPT = "SetFullAnalysisOptions.java";

/** Profondeur d'analyse ghidra (contrat `docs/CONTRACT-analysis.md`). */
export type AnalysisMode = "default" | "full";

const PROJECT_NAME = "uv";
/** Sous-dossier du projet Ghidra dans le dossier du projet Ultraviolet. */
const GPR_DIR = "ghidra-gpr";

/** Ce que le moteur attend d'une session (`GhidraSession`, ou un faux dans les tests). */
export interface SessionLike {
	readonly alive: boolean;
	readonly exited: Promise<number>;
	request(op: string, payload?: Record<string, unknown>): Promise<Record<string, unknown>>;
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
	}) {
		this.#analyze = options.analyze;
		this.#scripts = options.scripts;
		this.#log = options.log ?? ((message) => console.error(`[ghidra] ${message}`));
		this.#sessionOption = options.session;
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
		if (model) this.#cache.set(modelPath, { stamp: stamp.stamp, model });
		else this.#cache.delete(modelPath);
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
		const work = this.#workDir(projectId, binaryPath);
		const intentPath = join(work, "edit-intent.json");
		const outDir = join(work, "edit-out");
		mkdirSync(outDir, { recursive: true });
		writeFileSync(intentPath, JSON.stringify(intent), "utf8");
		const logPath = join(work, "edit.log");
		// Chemin rapide : la session persistante (quelques centaines de ms). Si elle est
		// désactivée, absente ou défaillante, on retombe sur le processus par édition.
		const sessionLog = await this.#applyInSession(projectId, binaryPath, intentPath, outDir);
		let exitCode = 0;
		let log = sessionLog ?? "";
		if (sessionLog === null) {
			const fd = openSync(logPath, "w");
			const child = spawn({
				cmd: [this.#analyze, ...this.reopenArgs(binaryPath, this.modelPath(projectId, binaryPath)), "-postScript", "ApplyEdit.java", intentPath, outDir],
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
		return session;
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
	 * Applique l'édition dans la session. `null` = pas de session utilisable (désactivée,
	 * absente, morte, délai) : l'appelant retombe sur le processus par édition. Un
	 * échec **métier** n'est pas une erreur ici : il est dans le journal (`ApplyEdit: ERROR`).
	 */
	async #applyInSession(projectId: string, binaryPath: string, intentPath: string, outDir: string): Promise<string | null> {
		let session: SessionLike | null;
		try {
			session = await this.openSession(projectId, binaryPath);
		} catch (error) {
			this.#log(`session ghidra indisponible pour ${projectId} : ${(error as Error).message}`);
			return null;
		}
		if (!session) return null;
		try {
			const body = await session.request("apply", { intentPath, outDir });
			this.#touch();
			return typeof body.log === "string" ? body.log : "";
		} catch (error) {
			this.#log(`session ghidra défaillante pour ${projectId} (${(error as Error).message}) : repli sur un processus par édition`);
			if (this.#session?.session === session) this.#clearSession();
			session.kill();
			// Le `.gpr` doit être libre avant le repli : on attend la fin du processus, bornée.
			await Promise.race([session.exited, new Promise((resolve) => setTimeout(resolve, 5_000))]);
			return null;
		}
	}

	/** Vide le cache d'un projet (les tests s'en servent, les éditions aussi). */
	invalidate(projectId: string, binaryPath: string): void {
		this.#cache.delete(this.modelPath(projectId, binaryPath));
	}

	/** Dossier de travail du moteur pour un projet. */
	#workDir(projectId: string, binaryPath: string): string {
		return join(dirname(binaryPath), "ghidra");
	}

	modelPath(projectId: string, binaryPath: string): string {
		return join(this.#workDir(projectId, binaryPath), "model.json");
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
	analysisArgs(binaryPath: string, modelPath: string, analysis: AnalysisMode = "default"): string[] {
		// `-scriptPath` doit précéder les options de script, et `-preScript`
		// s'exécute **après l'import, avant l'analyse** : c'est là qu'on active
		// les analyseurs désactivés par défaut (`full` seulement).
		return [
			this.gprDir("", binaryPath),
			PROJECT_NAME,
			"-scriptPath",
			this.#scripts,
			...(analysis === "full" ? ["-preScript", FULL_ANALYSIS_SCRIPT] : []),
			"-import",
			binaryPath,
			"-postScript",
			MAIN_FROM_ENTRY_SCRIPT,
			"-postScript",
			"ExportModel.java",
			modelPath,
		];
	}

	/**
	 * Arguments de **réouverture** : `-process` sur le projet existant, sans
	 * `-import` et **sans analyse** (`-noanalysis`), puis ré-export du modèle.
	 * C'est le chemin des éditions : il ne ré-analyse jamais.
	 */
	reopenArgs(binaryPath: string, modelPath: string): string[] {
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
		];
	}

	/**
	 * Lance l'analyse en tâche de fond. Rejouer `start` sur un projet déjà
	 * analysé (ou en cours) ne relance rien : c'est idempotent.
	 */
	async start(projectId: string, binaryPath: string, analysis: AnalysisMode = "default"): Promise<void> {
		if (this.healthSync(projectId, binaryPath)) return;
		const running = this.#jobs.get(projectId);
		if (running && running.process.exitCode === null) return;
		// Le `.gpr` est verrouillé par la session : elle part avant l'analyse.
		await this.closeSession(projectId);

		const work = this.#workDir(projectId, binaryPath);
		mkdirSync(work, { recursive: true });
		const modelPath = join(work, "model.json");
		const logPath = join(work, "analyze.log");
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
			: this.analysisArgs(binaryPath, modelPath, analysis);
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
		const work = this.#workDir(projectId, binaryPath);
		const modelPath = join(work, "model.json");
		const logPath = join(work, "analyze.log");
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
		const map = buildAddressMap(readWholeFile(binary));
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
