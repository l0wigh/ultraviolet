/**
 * Correspondance adresse ↔ patch, **source unique** du surlignage.
 *
 * Un patch couvre `address` → `address + patched.length/2` (un octet par paire
 * hexadécimale) ; `original` et `patched` ont la même longueur par contrat.
 */
import type { Patch } from "../api/types";

const addressValue = (address: string): number => {
  const parsed = Number.parseInt(address.replace(/^0x/i, ""), 16);
  return Number.isFinite(parsed) ? parsed : Number.NaN;
};

/** Patch qui couvre cette adresse du service, ou `null`. */
export function patchAt(patches: readonly Patch[], address: string): Patch | null {
  const value = addressValue(address);
  if (!Number.isFinite(value)) return null;
  for (const patch of patches) {
    const start = addressValue(patch.address);
    if (!Number.isFinite(start)) continue;
    const end = start + Math.ceil(patch.patched.length / 2);
    if (value >= start && value < end) return patch;
  }
  return null;
}

/** Patch qui couvre cet **offset de fichier** (Hex), ou `null`. */
export function patchAtOffset(patches: readonly Patch[], offset: number): Patch | null {
  for (const patch of patches) {
    const end = patch.offset + Math.ceil(patch.patched.length / 2);
    if (offset >= patch.offset && offset < end) return patch;
  }
  return null;
}
