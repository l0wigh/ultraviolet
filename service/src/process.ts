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
