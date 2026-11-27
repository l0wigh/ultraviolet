/**
 * Accès au binaire importé : informations, octets et correspondance
 * adresse ↔ offset.
 *
 * Ces routes lisent le fichier directement côté service : elles ne passent pas
 * par la file du moteur, donc elles n'entrent pas dans la règle « une seule
 * requête d'artefact à la fois ». L'interface se limite elle-même à une seule
 * requête `bytes` en vol (voir `lib/hex-cache.ts`).
 */
import { API_BASE, ServiceError } from "./service";
import type { BinaryInfo, Location } from "./types";

/** Taille maximale d'une lecture, imposée par le contrat. */
export const MAX_PAGE_BYTES = 65_536;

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

/** `GET /api/uv/binary/info`. */
export async function fetchBinaryInfo(signal?: AbortSignal): Promise<BinaryInfo> {
  const response = await fetch(`${API_BASE}/binary/info`, { signal });
  if (!response.ok) throw await toError(response);
  return (await response.json()) as BinaryInfo;
}

/**
 * `GET /api/uv/binary/bytes` : renvoie les octets bruts, tronqués à la fin du
 * fichier. `length` est plafonné à 64 Kio.
 */
export async function fetchBinaryBytes(offset: number, length: number, signal?: AbortSignal): Promise<ArrayBuffer> {
  const asked = Math.min(length, MAX_PAGE_BYTES);
  const response = await fetch(`${API_BASE}/binary/bytes?offset=${offset}&length=${asked}`, { signal });
  if (!response.ok) throw await toError(response);
  return await response.arrayBuffer();
}

/** `GET /api/uv/binary/locate` : par adresse virtuelle ou par offset de fichier. */
export async function fetchLocation(
  query: { address: string } | { offset: number },
  signal?: AbortSignal,
): Promise<Location> {
  const params =
    "address" in query ? `address=${encodeURIComponent(query.address)}` : `offset=${query.offset}`;
  const response = await fetch(`${API_BASE}/binary/locate?${params}`, { signal });
  if (!response.ok) throw await toError(response);
  return (await response.json()) as Location;
}

/** Source binaire du service, injectable dans les composants. */
export interface BinarySource {
  info(signal?: AbortSignal): Promise<BinaryInfo>;
  bytes(offset: number, length: number, signal?: AbortSignal): Promise<ArrayBuffer>;
  locate(query: { address: string } | { offset: number }, signal?: AbortSignal): Promise<Location>;
}

export const serviceBinarySource: BinarySource = {
  info: fetchBinaryInfo,
  bytes: fetchBinaryBytes,
  locate: fetchLocation,
};
