/**
 * Client de l'interop Ghidra (bloc G13, `docs/CONTRACT-interop.md` § 2 et § 3) : export de l'état courant
 * (archive, annotations, source C) et import d'annotations dans le projet ouvert.
 */
import { API_BASE } from "./service";

export type ExportFormat = "gzf" | "sarif" | "c";

export interface ExportedFile {
  blob: Blob;
  /** Nom pris dans `Content-Disposition` (repli : `program.gzf`, `program.sarif`, `program-c.zip`). */
  filename: string;
}

export interface ImportSarifResult {
  imported: boolean;
  epoch: number;
  functions: number;
}

/** Erreur du service d'interop : le message est celui du service, affiché tel quel. */
export class InteropApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "InteropApiError";
  }
}

const FALLBACK_NAME: Record<ExportFormat, string> = { gzf: "program.gzf", sarif: "program.sarif", c: "program-c.zip" };

/** Nom de fichier d'un en-tête `Content-Disposition` (`filename*=UTF-8''…` d'abord, puis `filename="…"`). */
export function filenameFromDisposition(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const star = /filename\*\s*=\s*(?:[A-Za-z0-9-]+)?'[^']*'([^;]+)/i.exec(header);
  if (star) {
    try {
      const decoded = decodeURIComponent(star[1].trim());
      if (decoded) return decoded;
    } catch {
      /* encodage invalide : on lit le nom simple */
    }
  }
  const plain = /filename\s*=\s*(?:"([^"]*)"|([^;]+))/i.exec(header);
  const name = (plain?.[1] ?? plain?.[2] ?? "").trim();
  // jamais de chemin : seul le dernier segment sert de nom
  const last = name.split(/[\\/]/).pop() ?? "";
  return last || fallback;
}

async function failure(response: Response): Promise<InteropApiError> {
  let code = `http-${response.status}`;
  let message = `Request failed (${response.status})`;
  try {
    const body = (await response.json()) as { error?: { code?: string; message?: string }; code?: string; message?: string } | null;
    const error = body?.error ?? body ?? {};
    code = error.code ?? code;
    message = error.message ?? message;
  } catch {
    /* corps non JSON : message générique */
  }
  return new InteropApiError(code, message, response.status);
}

export const ghidraInterop = {
  /** `GET /projects/:id/export?format=…` — le corps entier est lu en mémoire (Blob), pas de lien direct. */
  async export(projectId: string, format: ExportFormat, signal?: AbortSignal): Promise<ExportedFile> {
    const response = await fetch(`${API_BASE}/projects/${encodeURIComponent(projectId)}/export?format=${format}`, { signal });
    if (!response.ok) throw await failure(response);
    const blob = await response.blob();
    return { blob, filename: filenameFromDisposition(response.headers.get("Content-Disposition"), FALLBACK_NAME[format]) };
  },

  /** `POST /projects/:id/import-sarif` — multipart, champ `file`. */
  async importSarif(projectId: string, file: File, signal?: AbortSignal): Promise<ImportSarifResult> {
    const body = new FormData();
    body.append("file", file, file.name);
    const response = await fetch(`${API_BASE}/projects/${encodeURIComponent(projectId)}/import-sarif`, { method: "POST", body, signal });
    if (!response.ok) throw await failure(response);
    return (await response.json()) as ImportSarifResult;
  },
};
