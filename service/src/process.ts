/**
 * Processus : petits utilitaires partagés par les moteurs et l'émulation.
 *
 * Ils vivaient dans le module du moteur retiré ; ils n'ont rien à voir avec un
 * moteur en particulier, d'où ce fichier neutre.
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

/**
 * Lance un analyseur externe et rend un handle : PID, promesse de résultat
 * (`ready` / `failed` / `cancelled`) et annulation.
 *
 * Générique à dessein : les tests branchent un faux analyseur dessus pour
 * exercer la file, le timeout et l'annulation sans moteur réel, et le même code
 * sert en production. Le processus est chef de groupe (`detached`) afin que
 * `killProcessGroup` emporte ses enfants.
 */
export function startAnalyzer(options: {
	command: string[];
	cwd: string;
	timeoutMs: number;
	/** Désactive les core dumps : un plantage ne doit pas remplir le volume. */
	noCoreDumps?: boolean;
}): AnalysisHandle {
	const command = options.noCoreDumps === false ? options.command : ["sh", "-c", `ulimit -c 0; exec "$@"`, "analyzer", ...options.command];
	const proc = Bun.spawn(command, {
		cwd: options.cwd,
		detached: true,
		stdout: "pipe",
		stderr: "pipe",
		env: { ...process.env, HOME: options.cwd },
	});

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
