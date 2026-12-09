/**
 * Superpose le code **patché** aux lignes d'une vue de fonction. Les lignes
 * patchées viennent du Listing linéaire (`/disasm/linear`), qui applique déjà
 * les patchs (`wx` en `io.cache`) quel que soit le moteur : une seule source,
 * mêmes résultats sur rizin, Ghidra et l'ancien moteur.
 */
import type { LinearLine, Patch, RzInstruction } from "../api/types";
import type { DisasmRow } from "./disasm";
import { branchKindOf } from "./branch";
import { escapeHtml } from "./disasm";

export interface Span {
  start: number;
  end: number;
}

const value = (address: string) => Number.parseInt(address.replace(/^0x/i, ""), 16);

export function patchSpans(patches: readonly Patch[]): Span[] {
  return patches
    .map((patch) => ({ start: value(patch.address), end: value(patch.address) + Math.ceil(patch.patched.length / 2) }))
    .filter((span) => Number.isFinite(span.start))
    .sort((a, b) => a.start - b.start);
}

const inSpan = (address: string, spans: readonly Span[]) => {
  const v = value(address);
  return spans.some((span) => v >= span.start && v < span.end);
};

/**
 * Retire les lignes dont l'adresse tombe dans une plage patchée **pour laquelle
 * on a reçu des lignes patchées**, puis insère ces lignes à leur place (tri par
 * adresse). Rend `rows` tel quel (même référence) si rien ne change.
 */
export function overlayPatched<T extends { address: string }>(
  rows: readonly T[],
  spans: readonly Span[],
  patched: readonly T[],
): T[] {
  const served = spans.filter((span) => patched.some((line) => inSpan(line.address, [span])));
  if (served.length === 0) return rows as T[];
  const kept = rows.filter((row) => !inSpan(row.address, served));
  const added = patched.filter((line) => inSpan(line.address, served));
  return [...kept, ...added].sort((a, b) => value(a.address) - value(b.address));
}

/** Ligne du Listing linéaire → instruction rizin/Ghidra. */
export function linearToRz(line: LinearLine): RzInstruction {
  const [mnemonic = "", ...rest] = line.disasm.trim().split(/\s+/);
  const kind = branchKindOf(mnemonic);
  const target =
    kind === "jump" || kind === "cjump" || kind === "call"
      ? (line.disasm.match(/0x[0-9a-f]+/gi)?.pop()?.toLowerCase() ?? undefined)
      : undefined;
  return {
    address: line.address.toLowerCase(),
    bytes: line.bytes,
    mnemonic,
    operands: rest.join(" "),
    kind,
    target,
    tokens: [{ text: line.disasm, token: "" }],
  };
}

/** Ligne du Listing linéaire → ligne de `DisasmView`. */
export function linearToDisasmRow(line: LinearLine): DisasmRow {
  return {
    location: "",
    address: line.address.toLowerCase(),
    section: line.section,
    bytes: line.bytes,
    comment: line.comment ?? null,
    html: escapeHtml(line.disasm),
    text: line.disasm,
    tokens: [],
    operands: [],
    reference: null,
  };
}
