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

/** Raisons de `skipped` (`docs/CONTRACT-diff.md` §5-6) après lesquelles le nom de la fonction destination n'a pas été écrit. */
const NAME_SKIP_REASONS = new Set(["No function at this address.", "Source function not found.", "Name already used.", "Name is not valid."]);
/** Nom par défaut de Ghidra : `diff.read` ne le transmet pas, il n'est donc jamais écrit dans la destination. */
const DEFAULT_NAME = /^FUN_[0-9a-f]+$/i;

const sameAddress = (left: string, right: string): boolean => left.toLowerCase() === right.toLowerCase();

/**
 * Les noms que `POST /diff/apply` (`what` ∋ names) a écrits dans la destination : adresse destination → nom.
 * La réponse ne les liste pas ; on les déduit des paires envoyées (le nom source remplace celui de la destination)
 * moins les adresses signalées dans `skipped` pour une raison de nom, puis on **vérifie** le compte contre `counts.names`.
 * `null` : la déduction ne tombe pas juste (ou la réponse n'a pas de `counts`) — l'appelant ne touche pas au tableau.
 */
export function appliedNameChanges(
  sent: readonly CompareRow[],
  response: { counts?: { names?: number }; skipped?: readonly { address: string; reason: string }[] },
): Map<string, string> | null {
  if (typeof response.counts?.names !== "number") return null;
  const blocked = (address: string) => (response.skipped ?? []).some((entry) => NAME_SKIP_REASONS.has(entry.reason) && sameAddress(entry.address, address));
  const changes = new Map<string, string>();
  for (const row of sent) {
    const { sourceName, destinationName, destinationAddress } = row;
    if (!isTransferable(row) || !sourceName || !destinationAddress || DEFAULT_NAME.test(sourceName)) continue;
    if (sourceName === destinationName || blocked(destinationAddress)) continue;
    changes.set(destinationAddress, sourceName);
  }
  return changes.size === response.counts.names ? changes : null;
}

/** Le résultat avec les noms destination de `changes` (adresse destination → nom) ; les compteurs et les adresses ne bougent pas. */
export function withDestinationNames(result: DiffResult, changes: ReadonlyMap<string, string>): DiffResult {
  if (changes.size === 0) return result;
  return {
    ...result,
    matches: result.matches.map((match) => {
      const name = changes.get(match.destinationAddress);
      return name === undefined ? match : { ...match, destinationFunction: name };
    }),
  };
}
