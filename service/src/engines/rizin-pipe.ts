/**
 * Protocole pipe de `rizin -q0`, **partagé** par `RizinEngine` (moteur rizin)
 * et `LinearDisassembler` (listing linéaire hors analyse).
 *
 * rizin `-q0` écrit `\x00` après chaque commande : on envoie une commande,
 * on lit jusqu'au marqueur, une seule commande en vol à la fois. Tout ce qui
 * est ici a été prouvé par `RizinEngine` ; le module existe pour que le
 * listing linéaire ne réimplémente pas (mal) la même chose.
 */
import type { Subprocess } from "bun";

export const MARKER = "\u0000";

export interface Pending {
	resolve: (value: string) => void;
	reject: (error: Error) => void;
	/** Ignorer une réponse vide (marqueur parasite) et attendre la suivante. */
	skipEmpty: boolean;
}

/** État minimal d'un processus rizin piloté au pipe. */
export interface PipeSession {
	process: Subprocess<"pipe", "pipe", "inherit">;
	/** File sérialisée : une commande à la fois. */
	queue: Promise<unknown>;
	pending: Pending | null;
	buffer: string;
	alive: boolean;
}

export function createPipeSession(process: Subprocess<"pipe", "pipe", "inherit">): PipeSession {
	return { process, queue: Promise.resolve(), pending: null, buffer: "", alive: true };
}

/** Lit la sortie jusqu'au marqueur et résout la commande en vol. */
export async function pumpPipe(
	session: PipeSession,
	onExit: () => void,
): Promise<void> {
	const decoder = new TextDecoder();
	try {
		for await (const chunk of session.process.stdout as unknown as AsyncIterable<Uint8Array>) {
			session.buffer += decoder.decode(chunk, { stream: true });
			let index = session.buffer.indexOf(MARKER);
			while (index >= 0) {
				const payload = session.buffer.slice(0, index);
				session.buffer = session.buffer.slice(index + 1);
				const pending = session.pending;
				if (pending?.skipEmpty && payload.length === 0) {
					// marqueur parasite (démarrage, commande sans sortie)
					session.pending = pending;
				} else if (pending) {
					session.pending = null;
					pending.resolve(payload);
				}
				index = session.buffer.indexOf(MARKER);
			}
		}
	} catch {
		// flux fermé : traité ci-dessous.
	}
	session.alive = false;
	const pending = session.pending;
	session.pending = null;
	pending?.reject(new Error("The rizin process exited."));
	onExit();
}

/**
 * Jette ce qui traîne dans le tampon quand aucune commande n'est en vol.
 *
 * rizin `-q0` émet un marqueur NUL **au démarrage**, avant toute commande, et
 * une commande invalide n'émet qu'un marqueur vide : sans ce nettoyage, le
 * marqueur de démarrage vole la réponse de la première commande.
 */
export function discardStale(session: PipeSession): void {
	if (session.pending) return;
	const last = session.buffer.lastIndexOf(MARKER);
	if (last < 0) return;
	session.buffer = session.buffer.slice(last + 1);
}

/** Envoie une commande, renvoie sa sortie brute. Sérialisé par session. */
export async function runOnPipe(
	session: PipeSession,
	command: string,
	options: { timeoutMs: number; skipEmpty?: boolean },
): Promise<string> {
	if (!session.alive) throw new Error("The rizin process is not running.");
	const previous = session.queue;
	let release: () => void = () => undefined;
	session.queue = new Promise<void>((resolve) => {
		release = () => resolve();
	});
	await previous.catch(() => undefined);
	try {
		discardStale(session);
		return await new Promise<string>((resolve, reject) => {
			const timer = setTimeout(() => {
				session.pending = null;
				reject(new Error(`rizin did not answer "${command}" in ${options.timeoutMs} ms.`));
			}, options.timeoutMs);
			session.pending = {
				skipEmpty: options.skipEmpty === true,
				resolve: (value: string) => {
					clearTimeout(timer);
					resolve(value);
				},
				reject: (error: Error) => {
					clearTimeout(timer);
					reject(error);
				},
			};
			session.process.stdin.write(`${command}\n`);
			void session.process.stdin.flush?.();
		});
	} finally {
		release();
	}
}
