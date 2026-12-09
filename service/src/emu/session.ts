/**
 * Sessions d'émulation côté service (bloc E2).
 *
 * Une session = un processus `uv_emu.py` + un binaire **avec la surcouche
 * `patches.json`** + un dossier de travail `/data/emu/<projectId>/<sessionId>`.
 *
 * Règles du bloc :
 *  - une session par projet (une nouvelle remplace la précédente), **2 au
 *    total** (D5) : au-delà, `emu_busy` ;
 *  - fermeture = `quit`, puis `killProcessGroup`, puis suppression du dossier ;
 *  - un démon qui meurt donne `emu_daemon_died` sur la commande en cours, l'état
 *    passe à `faulted`, et le service ne plante pas.
 */
import type { Subprocess } from "bun";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { killProcessGroup } from "../process";
import { buildAddressMap, isPieElf } from "../engines/address-map";
import { applyOverlay, patchSignature, type Patch } from "../patches";
import type { EmuReply, EmuState } from "./protocol";

/** Sessions simultanées, tous projets confondus (D5). */
export const MAX_EMU_SESSIONS = 2;

/** Délai d'une commande au démon (le contrat en donne 30 s côté démon). */
const DEFAULT_COMMAND_TIMEOUT_MS = 35_000;

/** Délai du long-poll `GET /state` (25 s, réglable en test). */
const DEFAULT_STATE_TIMEOUT_MS = 25_000;

export interface EmuOptions {
	/** Racine des dossiers de session (`/data/emu`). */
	emuDir: string;
	/** Interpréteur du démon (`UV_EMU_PYTHON`). */
	python?: string;
	/** Script du démon (`UV_EMU_DAEMON`). */
	daemon?: string;
	/** Racine des rootfs (`UV_EMU_ROOTFS`), le sous-dossier est `x8664_linux`. */
	rootfs?: string;
	commandTimeoutMs?: number;
	stateTimeoutMs?: number;
	maxSessions?: number;
}

/** Erreur du contrat, avec son code et son statut HTTP. */
export class EmuError extends Error {
	readonly code: string;
	readonly status: number;
	constructor(code: string, message: string, status = 409) {
		super(message);
		this.code = code;
		this.status = status;
	}
}

/** Attente d'un changement d'état (`seq > after`). */
interface Waiter {
	after: number;
	resolve: (state: EmuState) => void;
	timer: ReturnType<typeof setTimeout>;
}

class DaemonClient {
	readonly #process: Subprocess<"pipe", "pipe", "pipe">;
	#chain: Promise<unknown> = Promise.resolve();
	#counter = 0;
	#dead = false;
	#buffer = "";
	readonly #pending = new Map<number, { resolve: (reply: EmuReply) => void; reject: (error: Error) => void }>();

	constructor(command: string[], cwd: string) {
		// `env` explicite : `Bun.spawn` fige sinon l'environnement du démarrage
		// du service, et les `UV_EMU_*` (ou un réglage de test) seraient ignorés.
		this.#process = Bun.spawn(command, {
			cwd,
			stdin: "pipe",
			stdout: "pipe",
			stderr: "pipe",
			env: { ...process.env },
		});
		void this.#read();
	}

	get pid(): number {
		return this.#process.pid;
	}

	get dead(): boolean {
		return this.#dead;
	}

	async #read(): Promise<void> {
		const decoder = new TextDecoder();
		try {
			for await (const chunk of this.#process.stdout as ReadableStream<Uint8Array>) {
				this.#buffer += decoder.decode(chunk, { stream: true });
				let index = this.#buffer.indexOf("\n");
				while (index >= 0) {
					const line = this.#buffer.slice(0, index).trim();
					this.#buffer = this.#buffer.slice(index + 1);
					if (line !== "") this.#dispatch(line);
					index = this.#buffer.indexOf("\n");
				}
			}
		} catch {
			// Flux fermé : traité comme une mort du démon, ci-dessous.
		}
		this.#die();
	}

	#dispatch(line: string): void {
		let reply: EmuReply;
		try {
			reply = JSON.parse(line) as EmuReply;
		} catch {
			return;
		}
		const pending = this.#pending.get(reply.id);
		if (!pending) return;
		this.#pending.delete(reply.id);
		pending.resolve(reply);
	}

	#die(): void {
		if (this.#dead) return;
		this.#dead = true;
		for (const [, pending] of this.#pending) {
			pending.reject(new EmuError("emu_daemon_died", "The emulation daemon exited.", 409));
		}
		this.#pending.clear();
	}

	/** Envoie une commande, sérialisée : une seule en vol. */
	call(payload: Record<string, unknown>, timeoutMs: number): Promise<EmuReply> {
		const run = this.#chain.then(() => this.#send(payload, timeoutMs));
		this.#chain = run.then(
			() => undefined,
			() => undefined,
		);
		return run;
	}

	#send(payload: Record<string, unknown>, timeoutMs: number): Promise<EmuReply> {
		if (this.#dead) {
			return Promise.reject(new EmuError("emu_daemon_died", "The emulation daemon exited.", 409));
		}
		this.#counter += 1;
		const id = this.#counter;
		return new Promise<EmuReply>((resolve, reject) => {
			const timer = setTimeout(() => {
				this.#pending.delete(id);
				reject(new EmuError("emu_limit", "The emulation command timed out.", 409));
			}, timeoutMs);
			this.#pending.set(id, {
				resolve: (reply) => {
					clearTimeout(timer);
					resolve(reply);
				},
				reject: (error) => {
					clearTimeout(timer);
					reject(error);
				},
			});
			try {
				this.#process.stdin.write(`${JSON.stringify({ id, ...payload })}\n`);
				void this.#process.stdin.flush();
			} catch {
				this.#pending.delete(id);
				clearTimeout(timer);
				reject(new EmuError("emu_daemon_died", "The emulation daemon exited.", 409));
			}
		});
	}

	async kill(): Promise<void> {
		if (this.#dead) return;
		try {
			await Promise.race([
				this.call({ cmd: "quit" }, 1_000).catch(() => undefined),
				Bun.sleep(1_000),
			]);
		} catch {
			// Déjà mort : on continue vers le kill, qui est idempotent.
		}
		try {
			killProcessGroup(this.#process.pid);
		} catch {
			// Processus déjà terminé.
		}
		try {
			this.#process.kill();
		} catch {
			// Idem.
		}
		await Promise.race([this.#process.exited.catch(() => undefined), Bun.sleep(500)]);
		this.#die();
	}
}

/** Une session : son client, son état courant, son dossier de travail. */
export class EmuSession {
	readonly projectId: string;
	readonly sessionId: string;
	readonly dir: string;
	readonly base: number;
	/** Empreinte des patchs du binaire chargé (voir `patchSignature`). */
	patchSignature = "";
	#client: DaemonClient;
	#state: EmuState;
	#waiters: Waiter[] = [];
	#stateTimeoutMs: number;
	#commandTimeoutMs: number;
	#closed = false;

	constructor(
		projectId: string,
		sessionId: string,
		dir: string,
		base: number,
		client: DaemonClient,
		state: EmuState,
		options: { stateTimeoutMs: number; commandTimeoutMs: number },
	) {
		this.projectId = projectId;
		this.sessionId = sessionId;
		this.dir = dir;
		this.base = base;
		this.#client = client;
		this.#state = { ...state, seq: Math.max(1, state.seq) };
		this.#stateTimeoutMs = options.stateTimeoutMs;
		this.#commandTimeoutMs = options.commandTimeoutMs;
	}

	get state(): EmuState {
		return this.#state;
	}

	get alive(): boolean {
		return !this.#closed && !this.#client.dead;
	}

	get pid(): number {
		return this.#client.pid;
	}

	/** Envoie une commande synchrone et met l'état courant à jour. */
	async command(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
		try {
			const reply = await this.#client.call(payload, this.#commandTimeoutMs);
			if (!reply.ok) {
				throw new EmuError(reply.error, reply.message, reply.error === "emu_not_running" ? 409 : 400);
			}
			const answer = reply as Record<string, unknown>;
			this.#absorb(answer);
			// La réponse porte l'état **du service**, pas celui du démon : même
			// `seq` que `GET /state`, strictement croissant.
			return answer.state ? { ...answer, state: this.#state } : answer;
		} catch (error) {
			if (error instanceof EmuError && error.code === "emu_daemon_died") {
				this.#fail("The emulation daemon exited.");
				throw error;
			}
			throw error;
		}
	}

	/**
	 * `cont` **asynchrone** : la réponse HTTP part tout de suite avec
	 * `status: running`, et la fin se lit au long-poll.
	 */
	async continueAsync(payload: Record<string, unknown> = {}): Promise<EmuState> {
		if (this.#closed) throw new EmuError("emu_not_running", "No emulation session is running.", 409);
		if (this.#client.dead) {
			this.#fail("The emulation daemon exited.");
			throw new EmuError("emu_daemon_died", "The emulation daemon exited.", 409);
		}
		this.#publish({ ...this.#state, status: "running", reason: null });
		void this.#client
			.call({ cmd: "cont", ...payload }, this.#commandTimeoutMs)
			.then((reply) => {
				if (!reply.ok) {
					this.#fail(reply.message);
					return;
				}
				this.#absorb(reply as Record<string, unknown>);
			})
			.catch(() => {
				this.#fail("The emulation daemon exited.");
			});
		return this.#state;
	}

	/** Attend `seq > after`, au plus `stateTimeoutMs` (long-poll). */
	waitForState(after: number, timeoutMs = this.#stateTimeoutMs): Promise<EmuState> {
		if (this.#state.seq > after) return Promise.resolve(this.#state);
		return new Promise<EmuState>((resolve) => {
			const waiter: Waiter = {
				after,
				resolve,
				timer: setTimeout(() => {
					this.#waiters = this.#waiters.filter((entry) => entry !== waiter);
					resolve(this.#state);
				}, timeoutMs),
			};
			this.#waiters.push(waiter);
		});
	}

	#absorb(reply: Record<string, unknown>): void {
		const state = reply.state as EmuState | undefined;
		if (state && typeof state.seq === "number") this.#publish(state);
	}

	#fail(message: string): void {
		if (this.#closed) return;
		this.#publish({
			...this.#state,
			status: "faulted",
			reason: "fault",
			fault: { kind: "other", address: "0x0", pc: this.#state.pc, text: message },
		});
	}

	#publish(state: EmuState): void {
		// `seq` est la clé du long-poll : il ne recule ni ne stagne, même quand
		// le démon répond avec son propre compteur.
		this.#state = { ...state, seq: Math.max(state.seq, this.#state.seq + 1) };
		// **Tout** doit raisonner sur `this.#state` : filtrer ou résoudre avec le
		// `state` brut du démon réveillait les mauvais long-polls et leur rendait
		// un seq inférieur à celui déjà servi (l'UI rejette alors l'état et reste
		// bloquée sur `running`).
		const ready = this.#waiters.filter((waiter) => this.#state.seq > waiter.after);
		this.#waiters = this.#waiters.filter((waiter) => this.#state.seq <= waiter.after);
		for (const waiter of ready) {
			clearTimeout(waiter.timer);
			waiter.resolve(this.#state);
		}
	}

	async close(): Promise<void> {
		if (this.#closed) return;
		this.#closed = true;
		for (const waiter of this.#waiters) {
			clearTimeout(waiter.timer);
			waiter.resolve(this.#state);
		}
		this.#waiters = [];
		await this.#client.kill();
		rmSync(this.dir, { recursive: true, force: true });
	}
}

export interface StartEmuInput {
	projectId: string;
	projectName: string;
	/** Binaire d'origine (sans les patchs). */
	binary: Uint8Array;
	/** Patchs du projet : la session émule le binaire **patché**. */
	patches: readonly Patch[];
	stdin?: string;
	/** `tty` (défaut) : un `read` rend une ligne ; `pipe` : tout ce qui est là. */
	stdinMode?: "tty" | "pipe";
	argv?: readonly string[];
	env?: Record<string, string>;
	mode?: "process" | "function";
	entry?: string;
	args?: readonly string[];
}

export class EmuManager {
	readonly #options: Required<Omit<EmuOptions, "maxSessions">> & { maxSessions: number };
	#sessions = new Map<string, EmuSession>();
	#counter = 0;

	constructor(options: EmuOptions) {
		this.#options = {
			emuDir: options.emuDir,
			python: options.python ?? process.env.UV_EMU_PYTHON ?? "/opt/uv-emu/bin/python",
			daemon: options.daemon ?? process.env.UV_EMU_DAEMON ?? "/app/emu/uv_emu.py",
			rootfs: options.rootfs ?? process.env.UV_EMU_ROOTFS ?? "/opt/uv-emu/rootfs",
			commandTimeoutMs: options.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS,
			stateTimeoutMs: options.stateTimeoutMs ?? DEFAULT_STATE_TIMEOUT_MS,
			maxSessions: options.maxSessions ?? MAX_EMU_SESSIONS,
		};
	}

	get options(): { stateTimeoutMs: number } {
		return { stateTimeoutMs: this.#options.stateTimeoutMs };
	}

	session(projectId: string): EmuSession | undefined {
		const session = this.#sessions.get(projectId);
		return session?.alive ? session : undefined;
	}

	sessions(): EmuSession[] {
		return [...this.#sessions.values()].filter((session) => session.alive);
	}

	/** Démarre (ou remplace) la session du projet. */
	async start(input: StartEmuInput): Promise<EmuSession> {
		const alive = this.sessions();
		if (!this.#sessions.has(input.projectId) && alive.length >= this.#options.maxSessions) {
			throw new EmuError("emu_busy", `At most ${this.#options.maxSessions} emulation sessions can run at once.`, 409);
		}
		await this.stop(input.projectId);

		this.#counter += 1;
		const sessionId = `${Date.now().toString(36)}${this.#counter.toString(36)}`;
		const dir = join(this.#options.emuDir, input.projectId, sessionId);
		mkdirSync(dir, { recursive: true });

		// Binaire **patché** : la session émule ce que l'interface montre.
		const overlaid = input.patches.length > 0 ? applyOverlay(input.binary, 0, input.patches) : input.binary;
		const binaryPath = join(dir, input.projectName);
		writeFileSync(binaryPath, overlaid);
		const map = buildAddressMap(overlaid);
		const pie = isPieElf(overlaid);

		const rootfs = join(this.#options.rootfs, "x8664_linux");
		const client = new DaemonClient([this.#options.python, this.#options.daemon], dir);
		try {
			const reply = await client.call(
				{
					cmd: "load",
					binary: binaryPath,
					rootfs,
					base: `0x${map.base.toString(16)}`,
					// ET_DYN : le démon en a besoin pour écrire un profil
					// `[OS64] load_address` (contrat) ; ET_EXEC : il force 0.
					pie,
					argv: input.argv ?? [],
					env: input.env ?? {},
					stdin_b64: Buffer.from(input.stdin ?? "", "utf8").toString("base64"),
					stdinMode: input.stdinMode ?? "tty",
					mode: input.mode ?? "process",
					...(input.entry ? { entry: input.entry } : {}),
					...(input.args ? { args: input.args } : {}),
				},
				this.#options.commandTimeoutMs,
			);
			if (!reply.ok) {
				throw new EmuError(reply.error, reply.message, 400);
			}
			const state = (reply as Record<string, unknown>).state as EmuState;
			const session = new EmuSession(input.projectId, sessionId, dir, map.base, client, state, {
				stateTimeoutMs: this.#options.stateTimeoutMs,
				commandTimeoutMs: this.#options.commandTimeoutMs,
			});
			session.patchSignature = patchSignature(input.patches);
			this.#sessions.set(input.projectId, session);
			return session;
		} catch (error) {
			await client.kill();
			rmSync(dir, { recursive: true, force: true });
			if (error instanceof EmuError) throw error;
			throw new EmuError(
				"emu_daemon_died",
				`The emulation daemon could not start: ${error instanceof Error ? error.message : String(error)}`,
				409,
			);
		}
	}

	async stop(projectId: string): Promise<boolean> {
		const session = this.#sessions.get(projectId);
		if (!session) return false;
		this.#sessions.delete(projectId);
		await session.close();
		return true;
	}

	async stopAll(): Promise<void> {
		const ids = [...this.#sessions.keys()];
		for (const id of ids) await this.stop(id);
	}
}
