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
	 * Moteur du projet, choisi à l'import. Absent ou autre que `ghidra` (valeur héritée lue sur
	 * le disque, conservée telle quelle par le store) : projet d'un moteur
	 * retiré, présenté `failed` et qui ne s'ouvre plus (`engine-removed`).
	 */
	engine?: "ghidra" | (string & {});
	/**
	 * Profondeur d'analyse **ghidra**, choisie à l'import (contrat
	 * `docs/CONTRACT-analysis.md`). Absent = `default` : c'est le cas de tous
	 * les projets créés avant ce bloc, et on ne les ré-analyse pas.
	 */
	analysis?: "default" | "full";
	/**
	 * G11 — surcharges d'analyseurs choisies à l'import (`{nom: activé}`, `docs/CONTRACT-analysis.md` §1), appliquées
	 * après le préréglage `analysis`. Ghidra seulement ; absent = aucune (la vue renvoie `{}`).
	 */
	analyzers?: Record<string, boolean>;
	/**
	 * G5 — options d'import **ghidra** (`docs/CONTRACT-import.md`). `language` : `x86:LE:64:default`,
	 * `ARM:LE:32:v8`… (`-processor`) ; absent = Ghidra choisit. Un projet d'avant G5 n'en porte aucun.
	 */
	language?: string;
	/** Spécification de compilateur (`-cspec`) : `gcc`, `windows`, `default`. */
	compiler?: string;
	/** `auto` (Ghidra reconnaît le format) ou `raw` (`BinaryLoader`). Absent = `auto`. */
	loader?: "auto" | "raw";
	/** Adresse de chargement d'un import `raw`, `0x` + hexadécimal minuscule. */
	baseAddress?: string;
	/** G13 : le projet vient d'une archive Ghidra (`.gzf`), importée telle quelle, sans analyse. Absent pour les autres. */
	source?: "gzf";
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
	/** Code stable de l'échec quand l'interface doit réagir (`unknown-format`) ; absent pour une erreur générique. */
	code?: string;
}

export interface ApiError {
	/** `extra` : champs en plus du contrat (`line`, `column`, `usageCount`, `usages`…). */
	error: { code: string; message: string; [extra: string]: unknown };
}

export const json = (body: unknown, status = 200, headers: Record<string, string> = {}): Response =>
	new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json; charset=utf-8", ...headers },
	});

export const apiError = (code: string, message: string, status: number, extra: Record<string, unknown> = {}): Response =>
	json({ error: { code, message, ...extra } } satisfies ApiError, status);
