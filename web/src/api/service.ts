/**
 * Client du service local Ultraviolet (`/api/uv/*`), même origine que l'interface.
 *
 * Contrat : briefs/ultraviolet-bloc1-contract.md.
 * Toute erreur du service arrive sous la forme
 * `{ "error": { "code": "<slug>", "message": "<texte anglais>" } }` ; on la
 * remonte telle quelle dans un `ServiceError` pour que l'interface affiche le
 * message du service plutôt qu'une paraphrase.
 */
import { carriesEditHistory, normalizeEditState } from "../lib/edit-state";
import type {
  CommandCompletion,
  CommandHelp,
  PatchList,
  PatchMutation,
  PatchPreview,
  PatchRequest,
  CommandMode,
  CommandResult,
  CurrentValue,
  EditAction,
  EditState,
  LinearListing,
  ImportLoader,
  Project,
  ServiceErrorBody,
  UvLanguage,
  TypesPayload,
  Engine,
  RzFunctionInfo,
  RzTypeInfo,
  RzOptionsPayload,
  ScriptInfo,
  ScriptOutput,
  ScriptRunStarted,
  ScriptSource,
} from "./types";

/** Préfixe des routes du service. */
export const API_BASE = "/api/uv";

/**
 * Base du relais vers le daemon du projet ouvert. Le service l'annonce lui-même
 * au `POST /open` ; c'est la valeur de repli, identique au contrat.
 */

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
  engines: { rizin: string; ghidra: string };
}

export interface OpenResult {
  engineBase: string;
}

export interface UploadOptions {
  /** Moteur d'analyse demandé (`ancien moteur` par défaut, comme le contrat). */
  engine?: Engine;
  /** Profondeur d'analyse (ghidra seulement) ; ignorée par les autres moteurs. */
  analysis?: "default" | "full";
  /** Surcharges d'analyseurs Ghidra (`{ nom: bool }`, G11) appliquées après le préréglage ; vide ou absent : rien n'est envoyé. */
  analyzers?: Record<string, boolean>;
  /** Langage Ghidra (`ARM:LE:32:v8`), ghidra seulement ; absent : détecté par le loader. */
  language?: string;
  /** Compilateur du langage (`default`, `gcc`…). */
  compiler?: string;
  /** Adresse de base hexadécimale (`0x08000000`) ; le service ne l'accepte qu'avec `loader: "raw"`. */
  baseAddress?: string;
  /** `raw` : BinaryLoader (firmware brut), le langage est alors obligatoire. */
  loader?: ImportLoader;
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

  /** `GET /api/uv/languages` — langages Ghidra de l'installation, testés d'abord. */
  listLanguages(signal?: AbortSignal): Promise<UvLanguage[]> {
    return request<UvLanguage[]>("/languages", { signal });
  },

  /** `POST /api/uv/projects` — multipart, champ `file`, réponse `201 Project`. */
  async upload(file: File, options: UploadOptions = {}): Promise<Project> {
    const body = new FormData();
    body.append("file", file, file.name);
    // le service choisit le moteur d'analyse à l'import (`default` ou `rizin`)
    body.append("engine", options.engine ?? "rizin");
    // `analysis` n'est envoyé que si l'appelant le demande (ghidra)
    if (options.analysis) body.append("analysis", options.analysis);
    if (options.analyzers && Object.keys(options.analyzers).length > 0) body.append("analyzers", JSON.stringify(options.analyzers));
    // options d'import avancées (G5) : chacune n'est envoyée que si l'appelant la fixe
    if (options.language) body.append("language", options.language);
    if (options.compiler) body.append("compiler", options.compiler);
    if (options.baseAddress) body.append("baseAddress", options.baseAddress);
    if (options.loader) body.append("loader", options.loader);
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

  /* --- Patching --- */

  /** `GET /api/uv/patches` — liste triée par adresse et état de synchronisation. */
  patches(signal?: AbortSignal): Promise<PatchList> {
    return request<PatchList>("/patches", { signal });
  },

  /** `POST /api/uv/patches` — écrit (ou prévisualise avec `dryRun`). */
  async createPatch(body: PatchRequest, signal?: AbortSignal): Promise<PatchMutation | { preview: PatchPreview }> {
    return request<PatchMutation | { preview: PatchPreview }>("/patches", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal,
    });
  },

  /** `DELETE /api/uv/patches/<id>` — revert d'un patch. */
  revertPatch(id: string, signal?: AbortSignal): Promise<PatchMutation> {
    return request<PatchMutation>(`/patches/${encodeURIComponent(id)}`, { method: "DELETE", signal });
  },

  /** `DELETE /api/uv/patches` — revert de tous les patchs. */
  async revertAllPatches(signal?: AbortSignal): Promise<Omit<PatchMutation, "patch">> {
    return request<Omit<PatchMutation, "patch">>("/patches", { method: "DELETE", signal });
  },

  /**
   * URL d'export (`?format=dif` pour le format IDA). Lien direct : le
   * téléchargement est géré par le navigateur, aucun `fetch` nécessaire.
   */
  patchExportUrl(format?: "dif"): string {
    return `${API_BASE}/patches/export${format === "dif" ? "?format=dif" : ""}`;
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
    // le service pousse l'état d'historique avec la réponse ; un service plus ancien ne le fait pas :
    // on le relit plutôt que de griser « Undo » (UV-003)
    return carriesEditHistory(payload) ? normalizeEditState(payload) : this.getEdits(signal).then(normalizeEditState);
  },

  /** `GET /api/uv/types` — types applicables, pour l'autocomplétion. */
  getTypes(signal?: AbortSignal): Promise<TypesPayload> {
    return request<TypesPayload>("/types", { signal });
  },

  /** `GET /api/uv/rizin/function?target=…` — état du menu fonctions (T3). */
  rizinFunctionInfo(target: string, signal?: AbortSignal): Promise<RzFunctionInfo> {
    return request<RzFunctionInfo>(`/rizin/function?target=${encodeURIComponent(target)}`, { signal });
  },

  /** `GET /api/uv/rizin/type?name=…` — définition et usages d'un type (T5). */
  rizinTypeInfo(name: string, signal?: AbortSignal): Promise<RzTypeInfo> {
    return request<RzTypeInfo>(`/rizin/type?name=${encodeURIComponent(name)}`, { signal });
  },

  /** `GET /api/uv/rizin/options` — options décompilateur rizin (T6). */
  rizinOptions(signal?: AbortSignal): Promise<RzOptionsPayload> {
    return request<RzOptionsPayload>("/rizin/options", { signal });
  },

  /** `PUT /api/uv/rizin/options` — `{ key, value }` validé par le service. */
  setRizinOption(key: string, value: boolean | number, signal?: AbortSignal): Promise<RzOptionsPayload> {
    return request<RzOptionsPayload>("/rizin/options", {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ key, value }),
      signal,
    });
  },

  /** `GET /api/uv/edits/current?target=…` — nom et type courants d'une cible. */
  getCurrentValue(target: string, signal?: AbortSignal): Promise<CurrentValue> {
    return request<CurrentValue>(`/edits/current?target=${encodeURIComponent(target)}`, { signal });
  },

  /** `POST /api/uv/edits/undo` — 409 `nothing-to-undo` si la pile est vide. */
  async undoEdit(signal?: AbortSignal): Promise<EditState> {
    const payload = await request<unknown>("/edits/undo", { method: "POST", signal });
    return carriesEditHistory(payload) ? normalizeEditState(payload) : this.getEdits(signal).then(normalizeEditState);
  },

  /** `POST /api/uv/edits/redo` — 409 `nothing-to-redo` si la pile est vide. */
  async redoEdit(signal?: AbortSignal): Promise<EditState> {
    const payload = await request<unknown>("/edits/redo", { method: "POST", signal });
    return carriesEditHistory(payload) ? normalizeEditState(payload) : this.getEdits(signal).then(normalizeEditState);
  },

  /** Scripts Ghidra (G12, `docs/CONTRACT-scripts.md`) : bibliothèque, éditeur, exécution. */
  scripts: {
    /** `GET /api/uv/scripts` — bibliothèque user + builtin, triée par le service. */
    async list(signal?: AbortSignal): Promise<ScriptInfo[]> {
      const payload = await request<{ scripts: ScriptInfo[] }>("/scripts", { signal });
      return payload.scripts;
    },

    /** `GET /api/uv/scripts/source?path=…` — texte UTF-8 (512 Ko au plus). */
    source(path: string, signal?: AbortSignal): Promise<ScriptSource> {
      return request<ScriptSource>(`/scripts/source?${new URLSearchParams({ path }).toString()}`, { signal });
    },

    /** `PUT /api/uv/scripts` — écrit (ou crée) un script user ; `403 read-only-script` pour un builtin. */
    save(path: string, source: string, signal?: AbortSignal): Promise<ScriptInfo> {
      return request<ScriptInfo>("/scripts", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ path, source }),
        signal,
      });
    },

    /** `POST /api/uv/scripts/run` — `202 {runId, startedAt}` ; `args` : chaîne (découpée par le service) ou tableau. */
    run(path: string, args?: string | string[], signal?: AbortSignal): Promise<ScriptRunStarted> {
      const text = typeof args === "string" ? args.trim() : args;
      const body: { path: string; args?: string | string[] } = { path };
      if (text !== undefined && text.length > 0) body.args = text;
      return request<ScriptRunStarted>("/scripts/run", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
        signal,
      });
    },

    /** `GET /api/uv/scripts/run/<id>/output?after=<seq>` — `after` = dernier `seq` déjà reçu ; absent : depuis le début. */
    output(runId: string, after?: number, signal?: AbortSignal): Promise<ScriptOutput> {
      const query = after === undefined ? "" : `?after=${after}`;
      return request<ScriptOutput>(`/scripts/run/${encodeURIComponent(runId)}/output${query}`, { signal });
    },

    /** `POST /api/uv/scripts/run/<id>/stop` — `{stopped:false}` si le run était déjà fini. */
    stop(runId: string, signal?: AbortSignal): Promise<{ stopped: boolean }> {
      return request<{ stopped: boolean }>(`/scripts/run/${encodeURIComponent(runId)}/stop`, { method: "POST", signal });
    },
  },
};

