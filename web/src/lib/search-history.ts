/**
 * Historique des recherches du panneau Search (G10) : 5 dernières par projet, dans `localStorage`
 * sous `uv-search-history:<projectId>`. Une entrée garde le mode, le motif et les options utiles
 * pour rejouer la recherche telle quelle.
 */
import { SEARCH_MODES, type SearchEncoding, type SearchHistoryEntry, type SearchMode } from "../api/ghidra-search";

export const SEARCH_HISTORY_LIMIT = 5;

export const searchHistoryKey = (projectId: string): string => `uv-search-history:${projectId}`;

const ENCODINGS: readonly SearchEncoding[] = ["ascii", "utf8", "utf16"];

/** Entrée relue du stockage : tout ce qui n'a pas la forme attendue est écarté. */
function sanitize(raw: unknown): SearchHistoryEntry | null {
  if (typeof raw !== "object" || raw === null) return null;
  const value = raw as Record<string, unknown>;
  if (typeof value.query !== "string" || !SEARCH_MODES.includes(value.mode as SearchMode)) return null;
  const entry: SearchHistoryEntry = { mode: value.mode as SearchMode, query: value.query };
  if (typeof value.regex === "boolean") entry.regex = value.regex;
  if (value.base === "hex" || value.base === "dec") entry.base = value.base;
  if (typeof value.minLength === "number" && Number.isInteger(value.minLength)) entry.minLength = value.minLength;
  if (ENCODINGS.includes(value.encoding as SearchEncoding)) entry.encoding = value.encoding as SearchEncoding;
  if (typeof value.referencedOnly === "boolean") entry.referencedOnly = value.referencedOnly;
  return entry;
}

export function loadSearchHistory(projectId: string): SearchHistoryEntry[] {
  try {
    const raw = window.localStorage.getItem(searchHistoryKey(projectId));
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map(sanitize)
      .filter((entry): entry is SearchHistoryEntry => entry !== null)
      .slice(0, SEARCH_HISTORY_LIMIT);
  } catch {
    return [];
  }
}

/** Deux entrées sont la même recherche si mode, motif et options coïncident. */
export const sameSearch = (a: SearchHistoryEntry, b: SearchHistoryEntry): boolean =>
  a.mode === b.mode &&
  a.query === b.query &&
  (a.regex ?? false) === (b.regex ?? false) &&
  (a.base ?? "hex") === (b.base ?? "hex") &&
  a.minLength === b.minLength &&
  (a.encoding ?? "ascii") === (b.encoding ?? "ascii") &&
  (a.referencedOnly ?? false) === (b.referencedOnly ?? false);

/** Ajoute en tête (sans doublon), garde 5 entrées, écrit le stockage et rend la nouvelle liste. */
export function pushSearchHistory(projectId: string, entry: SearchHistoryEntry): SearchHistoryEntry[] {
  const next = [entry, ...loadSearchHistory(projectId).filter((existing) => !sameSearch(existing, entry))].slice(0, SEARCH_HISTORY_LIMIT);
  try {
    window.localStorage.setItem(searchHistoryKey(projectId), JSON.stringify(next));
  } catch {
    // stockage plein ou refusé : l'historique de la session reste affiché
  }
  return next;
}

const MODE_SHORT: Record<SearchMode, string> = {
  bytes: "bytes",
  instruction: "inst",
  scalar: "scalar",
  text: "text",
  strings: "strings",
};

/** `<mode>: <motif>` (`strings: (all)` pour la liste complète des chaînes). */
export function historyLabel(entry: SearchHistoryEntry): string {
  return `${MODE_SHORT[entry.mode]}: ${entry.query.trim() === "" ? "(all)" : entry.query}`;
}
