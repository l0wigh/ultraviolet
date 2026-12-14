/**
 * Session Ghidra persistante (`docs/CONTRACT-ghidra-session.md`) : un
 * `analyzeHeadless -process … -postScript UvServer.java` gardé vivant, une
 * requête JSON par ligne sur stdin. Les réponses sont les lignes `UVRPC {json}`
 * de stdout ; tout le reste de stdout est le log de Ghidra et est ignoré.
 *
 * Le démarrage (JVM + ouverture du `.gpr`) prend ~9 s : `request` attend la
 * ligne `ready`. Une session qui meurt, dépasse un délai ou ne démarre pas ne
 * reste jamais suspendue : toutes les requêtes en cours sont rejetées.
 */
import { spawn } from "bun";

export interface SpawnLike {
	stdin: { write(text: string): void; end(): void };
	stdout: ReadableStream<Uint8Array>;
	exited: Promise<number>;
	kill(): void;
}

export interface GhidraSessionOptions {
	/** Remplace le lancement du processus (tests). */
	spawn?: (cmd: string[], cwd?: string) => SpawnLike;
	/** Répertoire de travail : sans aucun `.java` (Ghidra y cherche d'abord le script). */
	cwd?: string;
	/** Délai par requête (défaut 120 s). Dépassé, le processus est tué. */
	timeoutMs?: number;
	/** Délai du démarrage jusqu'à `ready` (défaut 180 s). Dépassé, le processus est tué. */
	startupMs?: number;
}

type Body = Record<string, unknown>;

/**
 * Réponse `ok:false` de la session : le message reste `<code>: <message>` (compatibilité), le corps
 * complet est joint pour les opérations qui rendent des champs en plus (`types.*` : `line`, `column`,
 * `usages`…).
 */
export class SessionError extends Error {
	readonly code: string;
	readonly body: Body;
	constructor(body: Body) {
		super(`${String(body.code)}: ${String(body.message)}`);
		this.name = "SessionError";
		this.code = String(body.code);
		this.body = body;
	}
}

interface Pending {
	resolve: (body: Body) => void;
	reject: (error: Error) => void;
	timer: ReturnType<typeof setTimeout>;
}

const TAG = "UVRPC ";

export class GhidraSession {
	readonly #proc: SpawnLike;
	readonly #pending = new Map<string, Pending>();
	readonly #timeoutMs: number;
	readonly #ready: Promise<void>;
	readonly #exited: Promise<number>;
	#seq = 0;
	#dead = false;
	#isReady = false;
	#markReady!: () => void;
	#failReady!: (error: Error) => void;
	#startupTimer: ReturnType<typeof setTimeout> | null = null;

	constructor(cmd: string[], options: GhidraSessionOptions = {}) {
		this.#timeoutMs = options.timeoutMs ?? 120_000;
		this.#ready = new Promise<void>((resolve, reject) => {
			this.#markReady = resolve;
			this.#failReady = reject;
		});
		// Personne n'attend forcément `ready` : un rejet ne doit pas être « non géré ».
		this.#ready.catch(() => undefined);
		this.#proc = (options.spawn ?? defaultSpawn)(cmd, options.cwd);
		this.#exited = this.#proc.exited.catch(() => 1);
		const startupMs = options.startupMs ?? 180_000;
		this.#startupTimer = setTimeout(() => {
			if (this.#isReady || this.#dead) return;
			this.#failReady(new Error("timeout: ready"));
			this.#die(new Error("session exited"));
			this.#proc.kill();
		}, startupMs);
		void this.#read();
		void this.#exited.then(() => this.#die(new Error("session exited")));
	}

	get alive(): boolean {
		return !this.#dead;
	}

	/** Résolue à la fin du processus (code de sortie). */
	get exited(): Promise<number> {
		return this.#exited;
	}

	/** Attend `ready` (la session répond ensuite aux requêtes). Rejette si elle meurt avant. */
	whenReady(): Promise<void> {
		return this.#ready;
	}

	async request(op: string, payload: Body = {}, timeoutMs?: number): Promise<Body> {
		if (this.#dead) throw new Error("session exited");
		await this.#ready;
		if (this.#dead) throw new Error("session exited");
		const id = String(++this.#seq);
		return new Promise<Body>((resolve, reject) => {
			const timer = setTimeout(() => {
				this.#pending.delete(id);
				reject(new Error(`timeout: ${op}`));
				// Une session qui ne répond plus n'est pas réutilisable : on la tue, et
				// les autres requêtes en vol sont rejetées.
				this.#die(new Error("session exited"));
				this.#proc.kill();
			}, timeoutMs ?? this.#timeoutMs);
			this.#pending.set(id, { resolve, reject, timer });
			try {
				this.#proc.stdin.write(JSON.stringify({ id, op, ...payload }) + "\n");
			} catch {
				clearTimeout(timer);
				this.#pending.delete(id);
				reject(new Error("session exited"));
			}
		});
	}

	/**
	 * Fermeture propre : `quit`, puis on attend la sortie du processus ; au-delà de
	 * `graceMs` il est tué. Sans effet sur une session déjà morte.
	 */
	async close(graceMs = 5_000): Promise<void> {
		if (this.#dead) return;
		const quit = this.request("quit").catch(() => undefined);
		await Promise.race([quit, sleep(graceMs)]);
		const exitedInTime = await Promise.race([this.#exited.then(() => true), sleep(graceMs).then(() => false)]);
		if (!exitedInTime) this.#proc.kill();
		try {
			this.#proc.stdin.end();
		} catch {
			// pipe déjà fermé
		}
		this.#die(new Error("session exited"));
	}

	/** Tue le processus sans cérémonie (le `.gpr` reste durable : chaque édition est déjà sauvegardée). */
	kill(): void {
		this.#die(new Error("session exited"));
		this.#proc.kill();
	}

	async #read(): Promise<void> {
		const decoder = new TextDecoder();
		let buffer = "";
		try {
			for await (const chunk of this.#proc.stdout) {
				buffer += decoder.decode(chunk, { stream: true });
				let newline: number;
				while ((newline = buffer.indexOf("\n")) >= 0) {
					const line = buffer.slice(0, newline).replace(/\r$/, "");
					buffer = buffer.slice(newline + 1);
					if (line.startsWith(TAG)) this.#onReply(line.slice(TAG.length));
				}
			}
		} catch {
			// flux fermé : la fin du processus est traitée par `exited`
		}
	}

	#onReply(text: string): void {
		let reply: { id?: string | null; ok?: boolean; body?: Body };
		try {
			reply = JSON.parse(text) as typeof reply;
		} catch {
			return; // ligne cassée : du log, pas une réponse
		}
		if (reply.id == null) {
			if (!this.#isReady) {
				this.#isReady = true;
				if (this.#startupTimer) clearTimeout(this.#startupTimer);
				this.#markReady();
			}
			return;
		}
		const pending = this.#pending.get(reply.id);
		if (!pending) return;
		this.#pending.delete(reply.id);
		clearTimeout(pending.timer);
		const body = reply.body ?? {};
		if (reply.ok) pending.resolve(body);
		else pending.reject(new SessionError(body));
	}

	#die(error: Error): void {
		this.#dead = true;
		if (this.#startupTimer) clearTimeout(this.#startupTimer);
		this.#failReady(error);
		for (const [id, pending] of this.#pending) {
			clearTimeout(pending.timer);
			pending.reject(error);
			this.#pending.delete(id);
		}
	}
}

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

function defaultSpawn(cmd: string[], cwd?: string): SpawnLike {
	const child = spawn({
		cmd,
		cwd,
		stdin: "pipe",
		stdout: "pipe",
		stderr: "ignore",
		env: { ...process.env, HOME: process.env.HOME ?? "/data/home" },
	});
	return {
		stdin: {
			write: (text) => {
				child.stdin.write(text);
				child.stdin.flush();
			},
			end: () => void child.stdin.end(),
		},
		stdout: child.stdout,
		exited: child.exited,
		kill: () => child.kill(),
	};
}
