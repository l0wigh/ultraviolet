/**
 * Client du service local Ultraviolet (`/api/uv/*`), même origine que l'interface.
 *
 * Contrat : briefs/ultraviolet-bloc1-contract.md.
 * Toute erreur du service arrive sous la forme
 * `{ "error": { "code": "<slug>", "message": "<texte anglais>" } }` ; on la
 * remonte telle quelle dans un `ServiceError` pour que l'interface affiche le
 * message du service plutôt qu'une paraphrase.
 */
import { normalizeEditState } from "../lib/edit-state";
import type {
  CommandCompletion,
  CommandHelp,
  CommandMode,
  CommandResult,
  CurrentValue,
  EditAction,
  EditState,
  LinearListing,
  Project,
  ServiceErrorBody,
  SourceKind,
  TypesPayload,
  Engine,
} from "./types";

/** Préfixe des routes du service. */
export const API_BASE = "/api/uv";

/**
 * Base du relais vers le daemon du projet ouvert. Le service l'annonce lui-même
 * au `POST /open` ; c'est la valeur de repli, identique au contrat.
 */
export const ENGINE_BASE = `${API_BASE}/engine`;

/** Erreur de service, déjà mise en forme pour l'interface. */
export class ServiceError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ServiceError";
  }
}

/**
 * Une réponse d'erreur peut être du JSON (`{error:{code,message}}`) ou du texte
 * (proxy, coupure réseau). On ne suppose jamais sa forme.
 */
async function toServiceError(response: Response): Promise<ServiceError> {
  const fallbackCode = response.status === 413 ? "payload-too-large" : `http-${response.status}`;
  try {
    const body = (await response.json()) as ServiceErrorBody;
    const code = body?.error?.code ?? fallbackCode;
    const message = body?.error?.message ?? `Request failed with status ${response.status}`;
    return new ServiceError(response.status, code, message);
  } catch {
    return new ServiceError(response.status, fallbackCode, `Request failed with status ${response.status}`);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, init);
  if (!response.ok) throw await toServiceError(response);
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export interface Health {
  ok: boolean;
  version: string;
  engine: string;
}

export interface OpenResult {
  engineBase: string;
}

export interface UploadOptions {
  /** Moteur d'analyse demandé (`revng` par défaut, comme le contrat). */
  engine?: Engine;
  /** Profondeur d'analyse (ghidra seulement) ; ignorée par les autres moteurs. */
  analysis?: "default" | "full";
  signal?: AbortSignal;
}

export const service = {
  /** `GET /api/uv/health` — version du service et digest court du moteur. */
  health(signal?: AbortSignal): Promise<Health> {
    return request<Health>("/health", { signal });
  },

  /** `GET /api/uv/projects` — la plus récente d'abord. */
  listProjects(signal?: AbortSignal): Promise<Project[]> {
    return request<Project[]>("/projects", { signal });
  },

  /** `POST /api/uv/projects` — multipart, champ `file`, réponse `201 Project`. */
  async upload(file: File, options: UploadOptions = {}): Promise<Project> {
    const body = new FormData();
    body.append("file", file, file.name);
    // le service choisit le moteur d'analyse à l'import (`default` ou `rizin`)
    body.append("engine", options.engine ?? "revng");
    // `analysis` n'est envoyé que si l'appelant le demande (ghidra)
    if (options.analysis) body.append("analysis", options.analysis);
    return request<Project>("/projects", { method: "POST", body, signal: options.signal });
  },

  /**
   * `GET /api/uv/disasm/linear` — listing linéaire autour d'une adresse, y
   * compris hors fonction (pages `before`/`after` bornées par le service).
   */
  linearDisasm(
    address: string,
    options: { before?: number; after?: number; signal?: AbortSignal } = {},
  ): Promise<LinearListing> {
    const params = new URLSearchParams({ address });
    if (options.before !== undefined) params.set("before", String(options.before));
    if (options.after !== undefined) params.set("after", String(options.after));
    return request<LinearListing>(`/disasm/linear?${params.toString()}`, { signal: options.signal });
  },

  /**
   * `POST /api/uv/command` — une seule porte pour les touches P/U/C/D/A et la
   * barre de commandes : le service parse, applique et décrit les effets.
   */
  runCommand(line: string, mode: CommandMode = "uv", signal?: AbortSignal): Promise<CommandResult> {
    return request<CommandResult>("/command", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ line, mode }),
      signal,
    });
  },

  /**
   * `GET /api/uv/command/complete` — suggestions et aide de la ligne en cours.
   * Ne bloque jamais la saisie : l'appelant ignore les erreurs.
   */
  completeCommand(line: string, mode: CommandMode = "uv", signal?: AbortSignal): Promise<CommandCompletion> {
    const params = new URLSearchParams({ line, mode });
    return request<CommandCompletion>(`/command/complete?${params.toString()}`, { signal });
  },

  /** `GET /api/uv/command/help` — aide et autocomplétion (une fois par session). */
  commandHelp(signal?: AbortSignal): Promise<CommandHelp> {
    return request<CommandHelp>("/command/help", { signal });
  },

  /** `GET /api/uv/projects/:id`. */
  getProject(id: string, signal?: AbortSignal): Promise<Project> {
    return request<Project>(`/projects/${encodeURIComponent(id)}`, { signal });
  },

  /** `POST /api/uv/projects/:id/cancel` → projet `cancelled`. */
  cancelProject(id: string, signal?: AbortSignal): Promise<Project> {
    return request<Project>(`/projects/${encodeURIComponent(id)}/cancel`, { method: "POST", signal });
  },

  /** `DELETE /api/uv/projects/:id` → 204. */
  async deleteProject(id: string, signal?: AbortSignal): Promise<void> {
    await request<void>(`/projects/${encodeURIComponent(id)}`, { method: "DELETE", signal });
  },

  /** `POST /api/uv/projects/:id/open` → `{ engineBase }`. */
  openProject(id: string, signal?: AbortSignal): Promise<OpenResult> {
    return request<OpenResult>(`/projects/${encodeURIComponent(id)}/open`, { method: "POST", signal });
  },

  /* --- Édition (bloc Édition) ---------------------------------------- */

  /** `GET /api/uv/edits` — historique persistant du projet actif. */
  getEdits(signal?: AbortSignal): Promise<EditState> {
    return request<EditState>("/edits", { signal });
  },

  /**
   * `POST /api/uv/edits` — on envoie une intention, jamais un diff : le service
   * traduit et applique. `value` vide sur `comment` supprime le commentaire.
   */
  async applyEdit(action: EditAction, target: string, value: string, signal?: AbortSignal): Promise<EditState> {
    const payload = await request<unknown>("/edits", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ action, target, value }),
      signal,
    });
    return normalizeEditState(payload);
  },

  /** `GET /api/uv/types` — types applicables, pour l'autocomplétion. */
  getTypes(signal?: AbortSignal): Promise<TypesPayload> {
    return request<TypesPayload>("/types", { signal });
  },

  /** `GET /api/uv/edits/current?target=…` — nom et type courants d'une cible. */
  getCurrentValue(target: string, signal?: AbortSignal): Promise<CurrentValue> {
    return request<CurrentValue>(`/edits/current?target=${encodeURIComponent(target)}`, { signal });
  },

  /** `POST /api/uv/edits/undo` — 409 `nothing-to-undo` si la pile est vide. */
  async undoEdit(signal?: AbortSignal): Promise<EditState> {
    return normalizeEditState(await request<unknown>("/edits/undo", { method: "POST", signal }));
  },

  /** `POST /api/uv/edits/redo` — 409 `nothing-to-redo` si la pile est vide. */
  async redoEdit(signal?: AbortSignal): Promise<EditState> {
    return normalizeEditState(await request<unknown>("/edits/redo", { method: "POST", signal }));
  },
};

/** Deux sources seulement : le moteur du projet ouvert, ou la démo embarquée. */
export function sourceKindForDemo(demo: boolean): SourceKind {
  return demo ? "samples" : "daemon";
}
