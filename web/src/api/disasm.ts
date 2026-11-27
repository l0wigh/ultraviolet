/**
 * Désassembleur : lignes d'une fonction, résolution d'adresse ou de nom,
 * xrefs d'adresse et formats d'opérandes.
 *
 * Ces routes ne passent pas par le moteur d'artefacts (sauf les octets, lus
 * comme dans le hex viewer) : elles n'entrent donc pas dans la règle « une seule
 * requête d'artefact à la fois ».
 */
import { API_BASE, ServiceError } from "./service";
import type {
  AddressXrefs,
  DisasmLines,
  DisplayState,
  OperandFormat,
  ResolveResult,
} from "./types";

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

export interface DisasmSource {
  lines(functionId: string, signal?: AbortSignal): Promise<DisasmLines>;
  resolve(q: string, signal?: AbortSignal): Promise<ResolveResult>;
  xrefs(address: string, signal?: AbortSignal): Promise<AddressXrefs>;
  display(signal?: AbortSignal): Promise<DisplayState>;
  setDisplay(key: string, format: OperandFormat | null): Promise<DisplayState>;
}

export const serviceDisasmSource: DisasmSource = {
  lines: (functionId, signal) =>
    json<DisasmLines>(`/disasm/lines?function=${encodeURIComponent(functionId)}`, { signal }),
  resolve: (q, signal) => json<ResolveResult>(`/resolve?q=${encodeURIComponent(q)}`, { signal }),
  xrefs: (address, signal) =>
    json<AddressXrefs>(`/xrefs/address?address=${encodeURIComponent(address)}`, { signal }),
  display: (signal) => json<DisplayState>("/display", { signal }),
  setDisplay: (key, format) =>
    json<DisplayState>("/display", {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ key, format }),
    }),
};

export type { OperandFormat };
