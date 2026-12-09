/** Types partagés du contrat bloc 1 (docs/CONTRACT-bloc1.md). */

export type ProjectStatus = "queued" | "analyzing" | "ready" | "failed" | "cancelled";

export interface Project {
	/** Identifiant court, sûr dans une URL. */
	id: string;
	/** Nom du fichier importé. */
	name: string;
	/** Taille en octets. */
	size: number;
	sha256: string;
	status: ProjectStatus;
	/**
	 * Moteur du projet, choisi à l'import. Absent ou inconnu : projet d'un moteur
	 * retiré, présenté `failed` et qui ne s'ouvre plus (`engine-removed`).
	 */
	engine?: "rizin" | "ghidra";
	/**
	 * Profondeur d'analyse **ghidra**, choisie à l'import (contrat
	 * `docs/CONTRACT-analysis.md`). Absent = `default` : c'est le cas de tous
	 * les projets créés avant ce bloc, et on ne les ré-analyse pas.
	 */
	analysis?: "default" | "full";
	/** Date ISO 8601. */
	createdAt: string;
	startedAt?: string;
	finishedAt?: string;
	/** Durée écoulée (en cours) ou totale. */
	elapsedMs?: number;
	/** Limite appliquée à cette analyse. */
	timeoutMs: number;
	/** Message anglais quand le statut est `failed`. */
	error?: string;
}

export interface ApiError {
	error: { code: string; message: string };
}

export const json = (body: unknown, status = 200, headers: Record<string, string> = {}): Response =>
	new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json; charset=utf-8", ...headers },
	});

export const apiError = (code: string, message: string, status: number): Response =>
	json({ error: { code, message } } satisfies ApiError, status);
