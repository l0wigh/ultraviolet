/**
 * Décodage de la sortie d'un script (G12) : chunks `{seq, fd, b64}` du service, UTF-8 en base64.
 * Un caractère multi-octets peut tomber à cheval sur deux chunks du même flux : un décodeur
 * **par descripteur**, en mode flux, garde les octets en attente.
 */
import type { ScriptChunk } from "../api/types";

export interface OutputLine {
  seq: number;
  fd: 1 | 2;
  text: string;
}

function bytesOf(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

/** Décode un seul bloc base64 en UTF-8 ; un base64 invalide donne le texte vide. */
export function decodeBase64Utf8(b64: string): string {
  try {
    return new TextDecoder("utf-8").decode(bytesOf(b64));
  } catch {
    return "";
  }
}

export class ChunkDecoder {
  private readonly decoders = new Map<number, TextDecoder>();

  decode(chunk: ScriptChunk): OutputLine {
    let decoder = this.decoders.get(chunk.fd);
    if (!decoder) {
      decoder = new TextDecoder("utf-8");
      this.decoders.set(chunk.fd, decoder);
    }
    try {
      return { seq: chunk.seq, fd: chunk.fd, text: decoder.decode(bytesOf(chunk.b64), { stream: true }) };
    } catch {
      return { seq: chunk.seq, fd: chunk.fd, text: "" };
    }
  }
}
