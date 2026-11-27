/**
 * Aides pures du hex viewer : formatage, décalage des pages, valeur
 * little-endian, lecture d'une demande « Aller à ».
 *
 * Rien ici ne touche au réseau : c'est testable directement et le composant
 * reste mince.
 */

export const ROW_BYTES = 16;
export const PAGE_BYTES = 65_536;
/** Nombre de pages gardées en mémoire (32 × 64 Kio = 2 Mio). */
export const MAX_PAGES = 32;

/** "0x4120a8" → nombre, ou `null` si la chaîne n'est pas une adresse. */
export function parseAddress(text: string): number | null {
  if (!/^0x[0-9a-f]+$/i.test(text.trim())) return null;
  const value = Number.parseInt(text.trim().slice(2), 16);
  return Number.isFinite(value) ? value : null;
}

export function toHex(value: number, width: number): string {
  return value.toString(16).padStart(width, "0");
}

/** Offset d'une ligne, sur 8 chiffres comme les débugueurs. */
export function formatOffset(offset: number): string {
  return toHex(offset, 8);
}

/** Adresse virtuelle affichable, ou `—` quand la ligne n'est pas chargée. */
export function formatAddress(address: string | null): string {
  return address ?? "—";
}

export function toHexDump(bytes: Uint8Array): string {
  return [...bytes].map((byte) => toHex(byte, 2)).join(" ");
}

/** Octet imprimable, sinon `.` (comme les éditeurs hexadécimaux usuels). */
export function printable(byte: number): string {
  return byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ".";
}

/** Lecture little-endian de `width` octets ; `null` si la place manque. */
export function readLittleEndian(bytes: Uint8Array, index: number, width: 1 | 2 | 4 | 8): number | bigint | null {
  if (index < 0 || index + width > bytes.length) return null;
  let value = 0n;
  for (let position = width - 1; position >= 0; position -= 1) {
    value = (value << 8n) | BigInt(bytes[index + position]);
  }
  return width === 8 ? value : Number(value);
}

/** Représentation d'une valeur pour la barre d'état. */
export function formatValue(value: number | bigint | null): string {
  if (value === null) return "—";
  return typeof value === "bigint" ? `${value.toString()} (0x${value.toString(16)})` : `${value} (0x${value.toString(16)})`;
}

export type GoToResult =
  | { kind: "offset"; offset: number }
  | { kind: "address"; address: number }
  | { kind: "error"; message: string };

/**
 * Analyse d'une demande « Aller à ».
 *
 * - `0x…` est une **adresse virtuelle** (elle sera convertie par `locate`) ;
 * - un entier décimal, ou `+n`, est un **offset de fichier**.
 *
 * Le contrat ne tranche pas le cas d'un nombre nu : le nombre nu est traité
 * comme un offset, ce qui est l'usage courant dans un éditeur hexadécimal.
 */
export function parseGoTo(input: string, size: number): GoToResult {
  const text = input.trim();
  if (text.length === 0) {
    return { kind: "error", message: "Enter an address (0x…) or an offset (decimal or +n)." };
  }

  if (/^0x[0-9a-f]+$/i.test(text)) {
    const address = Number.parseInt(text.slice(2), 16);
    if (!Number.isFinite(address)) {
      return { kind: "error", message: `“${text}” is not a valid address.` };
    }
    return { kind: "address", address };
  }

  if (/^\+\d+$/.test(text) || /^\d+$/.test(text)) {
    const offset = Number.parseInt(text.replace("+", ""), 10);
    if (offset >= size) {
      return { kind: "error", message: `Offset ${offset} is past the end of the file (${size} bytes).` };
    }
    return { kind: "offset", offset };
  }

  if (/^-/.test(text)) {
    return { kind: "error", message: "Offset must be positive." };
  }

  return { kind: "error", message: "Enter an address (0x…) or an offset (decimal or +n)." };
}

/** Section qui contient cet offset, si le service en connaît les bornes. */
export function sectionAt(
  sections: { name: string; fileOffset: number; fileSize: number }[],
  offset: number,
): { name: string; fileOffset: number; fileSize: number } | null {
  for (const section of sections) {
    if (offset >= section.fileOffset && offset < section.fileOffset + section.fileSize) return section;
  }
  return null;
}

/** Numéro de page d'un offset. */
export function pageOf(offset: number): number {
  return Math.floor(offset / PAGE_BYTES);
}

/** Pages nécessaires pour couvrir `[start, end]` (inclus). */
export function pagesFor(start: number, end: number): number[] {
  const first = pageOf(start);
  const last = pageOf(Math.max(start, end));
  const pages: number[] = [];
  for (let page = first; page <= last; page += 1) pages.push(page);
  return pages;
}

/** Adresse virtuelle d'un offset de fichier, d'après les segments du modèle. */
export function addressOfOffset(
  segments: { address: string; memorySize: number; fileOffset: number; fileSize: number }[],
  offset: number,
): string | null {
  for (const segment of segments) {
    if (offset >= segment.fileOffset && offset < segment.fileOffset + segment.fileSize) {
      const base = Number.parseInt(segment.address, 16);
      if (!Number.isFinite(base)) return null;
      return `0x${(base + (offset - segment.fileOffset)).toString(16)}`;
    }
  }
  return null;
}

/** Plages des chaînes connues, pour teinter les octets correspondants. */
export function stringRanges(strings: { fileOffset: number; length: number }[]): [number, number][] {
  return strings
    .filter((entry) => entry.length > 0)
    .map((entry) => [entry.fileOffset, entry.fileOffset + entry.length] as [number, number])
    .sort((a, b) => a[0] - b[0]);
}

/** Test d'appartenance à une plage, par dichotomie. */
export function inRanges(ranges: [number, number][], offset: number): boolean {
  let low = 0;
  let high = ranges.length - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    const [start, end] = ranges[middle];
    if (offset < start) high = middle - 1;
    else if (offset >= end) low = middle + 1;
    else return true;
  }
  return false;
}
