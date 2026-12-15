/**
 * Lecture du code d'un projet : désassemblage, décompilation, renommage et
 * commentaires (routes `/code/*` du service).
 */
import { API_BASE, ServiceError } from "./service";
import type { CodeDecompile, CodeDisasm } from "./types";

async function toError(response: Response): Promise<ServiceError> {
  const fallback = `http-${response.status}`;
  try {
    const body = (await response.json()) as { error?: { code?: string; message?: string } };
    return new ServiceError(
      response.status,
      body?.error?.code ?? fallback,
      body?.error?.message ?? `Request failed with status ${response.status}`,
    );
  } catch {
    return new ServiceError(response.status, fallback, `Request failed with status ${response.status}`);
  }
}

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, init);
  if (!response.ok) throw await toError(response);
  return (await response.json()) as T;
}

export interface CodeSource {
  disasm(functionId: string, signal?: AbortSignal): Promise<CodeDisasm>;
  decompile(functionId: string, signal?: AbortSignal): Promise<CodeDecompile>;
  /** `PUT /code/comment { address, text }` ; `text: ""` supprime le commentaire. */
  comment(address: string, text: string): Promise<{ address: string; text: string }>;
  /** `POST /code/rename { function, name }` → `{ function, name }`. */
  rename(functionId: string, name: string): Promise<{ function: string; name: string }>;
}

export const serviceCodeSource: CodeSource = {
  disasm: (functionId, signal) => json<CodeDisasm>(`/code/disasm?function=${encodeURIComponent(functionId)}`, { signal }),
  decompile: (functionId, signal) =>
    json<CodeDecompile>(`/code/decompile?function=${encodeURIComponent(functionId)}`, { signal }),
  comment: (address, text) =>
    json<{ address: string; text: string }>("/code/comment", {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ address, text }),
    }),
  rename: (functionId, name) =>
    json<{ function: string; name: string }>("/code/rename", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ function: functionId, name }),
    }),
};
