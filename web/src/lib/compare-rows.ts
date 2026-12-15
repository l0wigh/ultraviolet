/**
 * Lignes du tableau des correspondances du Compare (G14) : une ligne par paire (`matches`), puis une par
 * fonction sans correspondance (`unmatched`, source puis destination), dans l'ordre du service.
 */
import type { DiffResult } from "../api/ghidra-diff";

export type CompareRowStatus = "identical" | "changed" | "unmatched";
export type CompareFilter = "all" | CompareRowStatus;

export interface CompareRow {
  key: string;
  status: CompareRowStatus;
  /** Pour un `unmatched` : le côté qui porte la fonction. */
  side?: "source" | "destination";
  sourceName?: string;
  sourceAddress?: string;
  destinationName?: string;
  destinationAddress?: string;
  /** `null` : pas de score (fonction sans correspondance). */
  score: number | null;
}

export function buildRows(result: DiffResult | null): CompareRow[] {
  if (!result) return [];
  const rows: CompareRow[] = result.matches.map((match) => ({
    key: `m:${match.sourceAddress}:${match.destinationAddress}`,
    status: match.status,
    sourceName: match.sourceFunction,
    sourceAddress: match.sourceAddress,
    destinationName: match.destinationFunction,
    destinationAddress: match.destinationAddress,
    score: match.score,
  }));
  const bySide = (side: "source" | "destination") => result.unmatched.filter((entry) => entry.side === side);
  for (const side of ["source", "destination"] as const) {
    for (const entry of bySide(side)) {
      rows.push({
        key: `u:${side}:${entry.address}`,
        status: "unmatched",
        side,
        ...(side === "source"
          ? { sourceName: entry.function, sourceAddress: entry.address }
          : { destinationName: entry.function, destinationAddress: entry.address }),
        score: null,
      });
    }
  }
  return rows;
}

export interface CompareCounts {
  all: number;
  changed: number;
  identical: number;
  unmatched: number;
}

export function countRows(rows: readonly CompareRow[]): CompareCounts {
  const counts: CompareCounts = { all: rows.length, changed: 0, identical: 0, unmatched: 0 };
  for (const row of rows) counts[row.status] += 1;
  return counts;
}

/** Le texte du filtre (déjà en minuscules) figure dans un nom ou une adresse, d'un côté ou de l'autre. */
export function rowMatchesQuery(row: CompareRow, needle: string): boolean {
  if (needle === "") return true;
  return [row.sourceName, row.sourceAddress, row.destinationName, row.destinationAddress].some((value) => value?.toLowerCase().includes(needle));
}

/** Seules les paires (pas les `unmatched`) peuvent être transférées. */
export const isTransferable = (row: CompareRow): boolean => row.status !== "unmatched";
