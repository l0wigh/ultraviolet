/**
 * Configuration du service, entièrement pilotée par l'environnement.
 * Les valeurs par défaut correspondent à l'image « tout-en-un » (bloc 1) :
 * données sous /data, service sur 7777, daemon l'ancien moteur sur 127.0.0.1:8000.
 */

const int = (value: string | undefined, fallback: number): number => {
	if (value === undefined || value.trim() === "") return fallback;
	const parsed = Number(value);
	return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : fallback;
};

export const DATA_DIR = process.env.UV_DATA_DIR ?? "/data";
export const PROJECTS_DIR = `${DATA_DIR}/projects`;
export const CACHE_DIR = `${DATA_DIR}/cache`;
export const STATE_FILE = `${DATA_DIR}/state.json`;
export const LOGS_DIR = `${DATA_DIR}/logs`;

/** Limite de temps d'une analyse (30 min par défaut). */
export const ANALYSIS_TIMEOUT_MS = int(process.env.UV_ANALYSIS_TIMEOUT_MS, 30 * 60_000);

/**
 * Plancher de délai pour `analysis: "full"` : les analyseurs supplémentaires
 * allongent nettement l'analyse (mesuré : voir `docs/CONTRACT-analysis.md`).
 * Ne s'applique qu'aux projets `full` ; un `UV_ANALYSIS_TIMEOUT_MS` plus grand
 * l'emporte.
 */
export const FULL_ANALYSIS_TIMEOUT_MS = int(process.env.UV_FULL_ANALYSIS_TIMEOUT_MS, 60 * 60_000);
/** Taille maximale d'un import (200 Mo par défaut). */
export const MAX_UPLOAD_BYTES = int(process.env.UV_MAX_UPLOAD_MB, 200) * 1024 * 1024;
/** Port d'écoute du service dans le conteneur. */
export const SERVICE_PORT = int(process.env.UV_SERVICE_PORT, 7777);
/** Port du daemon référence : jamais publié, seulement joignable dans le conteneur. */
export const ENGINE_PORT = int(process.env.UV_ENGINE_PORT, 8000);
export const ENGINE_HOST = process.env.UV_ENGINE_HOST ?? "127.0.0.1";
export const ENGINE_BASE = `http://${ENGINE_HOST}:${ENGINE_PORT}`;

/** Binaire l'ancien moteur. Surchargeable pour les tests (faux revng qui dort). */
export const REVNG_BIN = process.env.UV_REVNG_BIN ?? "revng";
/** Racine des fichiers statiques de l'interface. */
export const WEB_ROOT = process.env.UV_WEB_ROOT ?? `${import.meta.dir}/../../web/dist`;
/** Digest court du moteur, exposé par /api/uv/health. */
export const ENGINE_DIGEST = process.env.UV_ENGINE_DIGEST ?? "unknown";
export const SERVICE_VERSION = process.env.UV_VERSION ?? "0.1.0";
/** Taille maximale d'un journal de daemon avant rotation (5 Mo par défaut). */
export const ENGINE_LOG_MAX_BYTES = int(process.env.UV_ENGINE_LOG_MAX_BYTES, 5 * 1024 * 1024);
/**
 * Attente maximale d'une requête dans la file du moteur (180 s par défaut).
 * Les requêtes vers le daemon sont sérialisées : une seule en vol, les autres
 * patientent ; au-delà de ce délai on répond 503 engine-busy plutôt que de
 * laisser le navigateur pendu.
 */
export const ENGINE_QUEUE_TIMEOUT_MS = int(process.env.UV_ENGINE_QUEUE_TIMEOUT_MS, 180_000);
/** Attente maximale du démarrage du daemon après `open`. */
export const DAEMON_START_TIMEOUT_MS = int(process.env.UV_DAEMON_START_TIMEOUT_MS, 30_000);
