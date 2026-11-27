/**
 * Source « moteur » : le daemon rev.ng, atteint via le relais du service local
 * (`/api/uv/engine`). Aucune URL directe n'est utilisée par l'interface.
 *
 * Contrat réel, relevé dans spike/NOTES.md §4 (branche spike/backend,
 * commit f880e5f) et vérifié contre le daemon du projet `ls` (epoch 9) :
 *
 *   GET  /api/epoch   → {epoch}
 *   GET  /api/model   → {epoch, model: "<YAML rev.ng v15>"}
 *   POST /api/artifact {artifact, epoch, format:"json"|"tar", objects?: [chemin]}
 *
 * Ce qui casse une implémentation naïve :
 *  - **jamais d'en-tête `x-project-id`** : en storage local le daemon répond 500
 *    (`LocalStorageProvider supports only one project`) ;
 *  - les objets sont des **chemins** (`/function/0x404870:Code_x86_64`), pas des
 *    noms — un nom donne 500 `Failed deserializing ObjectID` ;
 *  - `format:"json"` pour 1 à quelques objets → `{ "<chemin>": "<PTML>" }` ;
 *    `tar` seulement pour un lot (aligné sur 10 240 octets : 10 Ko même pour 1) ;
 *  - **409 EpochError** : relire `/api/epoch` et rejouer la requête **une fois** ;
 *  - **500** : corps = traceback Python en `text/plain` → jamais parsé, on remonte
 *    le statut seul ;
 *  - 400 : corps JSON propre `{type, message}`.
 */
import { ArtifactQueue } from "../lib/artifact-queue";
import { fetchFunctions } from "./reads";
import type { FunctionSummary, ProjectSource, PtmlKind, PtmlPage, SourceStatus } from "./types";

export interface DaemonOptions {
  /** Base du relais (`/api/uv/engine`) en production ; URL directe en test d'intégration. */
  baseUrl: string;
  artifacts?: { c: string; disassembly: string };
  /** Délai maximal d'une requête d'artefact (les gros lots sont lents). */
  timeoutMs?: number;
  /**
   * File d'attente des artefacts : une seule requête en vol à la fois, parce
   * que le daemon ne supporte pas les appels simultanés.
   */
  queue?: ArtifactQueue;
}

/** Erreur du daemon, déjà mise en forme pour l'interface. */
export class DaemonError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "DaemonError";
  }
}

export function createDaemonSource(options: DaemonOptions): ProjectSource {
  const baseUrl = options.baseUrl.replace(/\/$/, "");
  const artifacts = options.artifacts ?? { c: "emit-c", disassembly: "disassemble" };
  const timeoutMs = options.timeoutMs ?? 120_000;
  const queue = options.queue ?? new ArtifactQueue();

  const status: SourceStatus = {
    kind: "daemon",
    label: "Local engine",
    detail: baseUrl,
    ok: true,
  };

  let knownEpoch: number | null = null;

  const readEpoch = async (signal?: AbortSignal): Promise<number> => {
    const response = await fetch(`${baseUrl}/api/epoch`, { signal });
    if (!response.ok) throw new DaemonError(response.status, `/api/epoch: HTTP ${response.status}`);
    const payload = (await response.json()) as { epoch?: number };
    knownEpoch = payload.epoch ?? 0;
    return knownEpoch;
  };

  /** 500 = traceback texte (non lu) ; 400/409 = JSON propre `{error:{code,message}}`. */
  const fail = async (path: string, response: Response): Promise<never> => {
    if (response.status === 409) {
      try {
        const payload = (await response.json()) as { error?: { code?: string; message?: string } };
        if (payload?.error?.message) throw new DaemonError(409, payload.error.message);
      } catch (cause) {
        if (cause instanceof DaemonError) throw cause;
      }
      throw new DaemonError(409, `${path}: HTTP 409`);
    }
    if (response.status === 400) {
      try {
        const payload = (await response.json()) as { type?: string; message?: string };
        throw new DaemonError(400, `${payload.type ?? "MalformedRequestError"} — ${payload.message ?? "request rejected"}`);
      } catch (cause) {
        if (cause instanceof DaemonError) throw cause;
      }
    }
    if (response.status === 500) throw new DaemonError(500, `${path}: engine internal error (HTTP 500)`);
    throw new DaemonError(response.status, `${path}: HTTP ${response.status}`);
  };

  const postArtifact = async (body: unknown, signal?: AbortSignal): Promise<Response> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const onAbort = () => controller.abort();
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      return await fetch(`${baseUrl}/api/artifact`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    }
  };

  /** Requête d'artefact en JSON, avec la reprise 409 (relire l'epoch, rejouer une fois). */
  const fetchArtifact = async (artifactId: string, objectPath: string, signal?: AbortSignal): Promise<string> => {
    const epoch = knownEpoch ?? (await readEpoch(signal));
    let response = await postArtifact({ artifact: artifactId, epoch, format: "json", objects: [objectPath] }, signal);
    if (response.status === 409) {
      // Deux 409 différents : `EpochError` du daemon (à rejouer après relecture
      // de l'epoch) et `no-active-project` du service (inutile de réessayer).
      const body = (await response.clone().json().catch(() => ({}))) as { error?: { code?: string } };
      if (body?.error?.code !== "no-active-project") {
        const fresh = await readEpoch(signal);
        response = await postArtifact({ artifact: artifactId, epoch: fresh, format: "json", objects: [objectPath] }, signal);
      }
    }
    if (!response.ok) await fail(`/api/artifact ${artifactId}`, response);
    const payload = (await response.json()) as Record<string, string>;
    const value = payload[objectPath] ?? Object.values(payload)[0];
    if (typeof value !== "string") throw new DaemonError(200, `artifact response carried no content for ${objectPath}`);
    return value;
  };

  /**
   * Toute demande d'artefact passe par la file : c'est le seul point d'entrée
   * vers `/api/artifact`, donc l'unicité vaut pour toutes les vues (C, asm).
   */
  const artifactJson = (artifactId: string, objectPath: string, signal?: AbortSignal): Promise<string> =>
    queue.run(() => fetchArtifact(artifactId, objectPath, signal), signal);

  return {
    status,
    /**
     * Liste des fonctions : `/api/uv/index/functions` (JSON prêt à l'emploi),
     * et non plus le YAML de `/api/model` — 670 Ko pour `ls`, bien plus sur un
     * gros binaire.
     */
    async listFunctions(signal) {
      const indexed = await fetchFunctions(signal);
      if (!indexed.ready) throw new DaemonError(202, "The function index is still building");
      knownEpoch = indexed.epoch;
      status.epoch = indexed.epoch;
      const functions: FunctionSummary[] = indexed.value.map((entry) => ({
        id: entry.id,
        name: entry.name,
        address: entry.address,
        size: entry.size ?? 0,
        kind: entry.id.includes(":Code_") ? "function" : "imported",
        ...(entry.relayOf ? { relayOf: entry.relayOf } : {}),
      }));
      if (functions.length === 0) throw new DaemonError(200, "/api/uv/index/functions: no function returned");
      status.detail = `epoch ${indexed.epoch} · ${functions.length} functions`;
      return functions;
    },
    async getPtml(id: string, kind: PtmlKind, signal): Promise<PtmlPage> {
      return { kind, html: await artifactJson(kind === "c" ? artifacts.c : artifacts.disassembly, id, signal) };
    },
  };
}
