/**
 * Pilotage des processus rev.ng : analyse initiale (`revng project init`) et
 * daemon (`revng project daemon`).
 *
 * Précautions non négociables, apprises au spike (spike/NOTES.md) et confirmées
 * par le plantage en usage réel :
 *  - le cache rev.ng doit vivre sous /data, sinon il part dans /root/.cache/revng
 *    et survit mal au redémarrage du conteneur → on passe toujours `--cache-dir` ;
 *  - une analyse est tuée avec tout son groupe de processus : `revng` est un
 *    lanceur Python qui essaie des outils externes, tuer le seul PID parent
 *    laisserait des enfants orphelins et enchaînerait l'analyse suivante en
 *    concurrence. On démarre donc en `detached` (chef de groupe) et on tue -PID ;
 *  - **les core dumps sont désactivés** (`ulimit -c 0`) : un daemon qui plantait
 *    laissait un `core` de 131 Mo dans le dossier du projet, de quoi remplir le
 *    volume de données ;
 *  - la sortie du daemon va dans un journal borné sous /data/logs : sans cela,
 *    un plantage ne laissait aucune trace exploitable.
 */
import { appendFileSync, existsSync, mkdirSync, renameSync, rmSync, statSync } from "node:fs";
import { dirname } from "node:path";

export type AnalysisOutcome =
	| { status: "ready" }
	| { status: "failed"; error: string }
	| { status: "cancelled" };

export interface AnalysisHandle {
	pid: number;
	done: Promise<AnalysisOutcome>;
	cancel: () => void;
}

export interface DaemonHandle {
	pid: number;
	/** Résout avec le code de sortie quand le processus meurt (plantage inclus). */
	exited: Promise<number>;
	stop: () => Promise<void>;
	/** Journal borné où stdout/stderr sont écrits. */
	logPath: string;
}

/** Tue le groupe de processus entier ; ignore un groupe déjà disparu. */
export function killProcessGroup(pid: number): void {
	try {
		process.kill(-pid, "SIGKILL");
	} catch {
		try {
			process.kill(pid, "SIGKILL");
		} catch {
			// déjà mort : rien à faire
		}
	}
}

/** Vrai si le processus existe encore. */
export function isProcessAlive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
}

export const formatTimeout = (timeoutMs: number): string => {
	const minutes = timeoutMs / 60_000;
	const rounded = Number.isInteger(minutes) ? String(minutes) : minutes.toFixed(1);
	return `Analysis timed out after ${rounded} min`;
};

/**
 * Journal de taille plafonnée : au-delà de `maxBytes`, l'ancien fichier est
 * renommé en `.1` (un seul niveau de rotation, suffisant pour un daemon local).
 */
export class CappedLog {
	readonly path: string;
	readonly #maxBytes: number;
	#size: number;

	constructor(path: string, maxBytes: number) {
		this.path = path;
		this.#maxBytes = maxBytes;
		mkdirSync(dirname(path), { recursive: true });
		this.#size = existsSync(path) ? statSync(path).size : 0;
	}

	append(chunk: Uint8Array | string): void {
		const text = typeof chunk === "string" ? chunk : new TextDecoder().decode(chunk);
		if (!text) return;
		try {
			appendFileSync(this.path, text);
			this.#size += text.length;
			if (this.#size > this.#maxBytes) this.#rotate();
		} catch {
			// un journal qui échoue ne doit jamais faire tomber le service
		}
	}

	#rotate(): void {
		try {
			rmSync(`${this.path}.1`, { force: true });
			renameSync(this.path, `${this.path}.1`);
			this.#size = 0;
			appendFileSync(this.path, "--- log rotated ---\n");
		} catch {
			this.#size = 0;
		}
	}
}

/** Recopie un flux du processus vers le journal borné, jusqu'à la fin du flux. */
function pipeToLog(stream: ReadableStream<Uint8Array> | number | undefined, log: CappedLog): void {
	if (!(stream instanceof ReadableStream)) return;
	void (async () => {
		try {
			for await (const chunk of stream) log.append(chunk);
		} catch {
			// flux interrompu : le processus est mort, rien à ajouter
		}
	})();
}

/**
 * `revng` lance des outils externes ; on l'exécute derrière un shell qui coupe
 * les core dumps puis `exec` (même PID, donc le kill de groupe reste valable).
 */
const noCoreDumps = (args: string[]): string[] => [
	"bash",
	"-c",
	'ulimit -c 0 2>/dev/null; exec "$@"',
	"--",
	...args,
];

/**
 * Lance `revng project --cache-dir <cache> init <binaire>` dans `cwd`.
 * Résout `done` exactement une fois : succès, échec, timeout ou annulation.
 */
export function startAnalysis(options: {
	binaryPath: string;
	cwd: string;
	cacheDir: string;
	timeoutMs: number;
	revngBin: string;
}): AnalysisHandle {
	const proc = Bun.spawn(
		noCoreDumps([
			options.revngBin,
			"project",
			"--cache-dir",
			options.cacheDir,
			"init",
			options.binaryPath,
		]),
		{
			cwd: options.cwd,
			detached: true,
			stdout: "pipe",
			stderr: "pipe",
			env: { ...process.env, HOME: options.cwd },
		},
	);

	let settled = false;
	let timer: ReturnType<typeof setTimeout> | undefined;
	let resolveDone!: (outcome: AnalysisOutcome) => void;
	const done = new Promise<AnalysisOutcome>((resolve) => {
		resolveDone = resolve;
	});

	const settle = (outcome: AnalysisOutcome): void => {
		if (settled) return;
		settled = true;
		if (timer !== undefined) clearTimeout(timer);
		resolveDone(outcome);
	};

	// Le timeout est armé dès le lancement : il couvre aussi les phases où le
	// moteur n'écrit plus rien mais continue de calculer (cf. spike : 30 min de
	// silence sur un binaire statique).
	timer = setTimeout(() => {
		killProcessGroup(proc.pid);
		settle({ status: "failed", error: formatTimeout(options.timeoutMs) });
	}, options.timeoutMs);

	const stderrChunks: string[] = [];
	if (proc.stderr instanceof ReadableStream) {
		void (async () => {
			const decoder = new TextDecoder();
			for await (const chunk of proc.stderr as ReadableStream<Uint8Array>) {
				stderrChunks.push(decoder.decode(chunk));
			}
		})();
	}

	void proc.exited.then((code) => {
		if (settled) return;
		if (code === 0) {
			settle({ status: "ready" });
			return;
		}
		const tail = stderrChunks.join("").trim().split("\n").filter(Boolean).at(-1);
		settle({ status: "failed", error: tail ? tail.slice(0, 500) : `Analysis failed (exit code ${code})` });
	});

	return {
		pid: proc.pid,
		done,
		cancel: () => {
			if (settled) return;
			killProcessGroup(proc.pid);
			settle({ status: "cancelled" });
		},
	};
}

/**
 * Lance le daemon rev.ng dans le dossier du projet actif.
 * Il écoute sur 127.0.0.1 dans le conteneur : il n'est jamais publié.
 * stdout/stderr vont dans un journal borné ; le processus est suivi via `exited`.
 */
export function startDaemon(options: {
	projectDir: string;
	cacheDir: string;
	revngBin: string;
	port: number;
	host?: string;
	logPath: string;
	logMaxBytes: number;
}): DaemonHandle {
	const host = options.host ?? "127.0.0.1";
	const log = new CappedLog(options.logPath, options.logMaxBytes);
	log.append(`\n=== daemon start ${new Date().toISOString()} ${host}:${options.port}\n`);

	const proc = Bun.spawn(
		noCoreDumps([
			options.revngBin,
			"project",
			"--cache-dir",
			options.cacheDir,
			"daemon",
			"-b",
			`${host}:${options.port}`,
		]),
		{
			cwd: options.projectDir,
			detached: true,
			stdout: "pipe",
			stderr: "pipe",
			env: { ...process.env, HOME: options.projectDir },
		},
	);

	pipeToLog(proc.stdout, log);
	pipeToLog(proc.stderr, log);

	const exited = proc.exited.then((code) => {
		log.append(`=== daemon exit ${new Date().toISOString()} code=${code}\n`);
		return code;
	});

	return {
		pid: proc.pid,
		exited,
		logPath: log.path,
		stop: async () => {
			killProcessGroup(proc.pid);
			await proc.exited.catch(() => undefined);
		},
	};
}

/** Attend que `/status` réponde ; rend false si le daemon n'est pas prêt à temps. */
export async function waitForDaemon(baseUrl: string, timeoutMs: number): Promise<boolean> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		try {
			const response = await fetch(`${baseUrl}/status`, { signal: AbortSignal.timeout(1_000) });
			if (response.ok) {
				await response.body?.cancel();
				return true;
			}
		} catch {
			// pas encore prêt
		}
		await Bun.sleep(250);
	}
	return false;
}
