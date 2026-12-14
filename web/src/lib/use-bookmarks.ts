/**
 * Signets du projet Ghidra (G9, `docs/CONTRACT-symbols.md` § 2.3) : lecture, index par adresse, navigation
 * précédent / suivant. Se relit à chaque epoch et à chaque `SYMBOLS_CHANGED_EVENT`.
 *
 * Les clés de `byAddress` / `typeByAddress` sont **normalisées** (`0x` + hexadécimal minuscule, sans zéros de
 * tête) : pour interroger la carte avec l'adresse d'une ligne, passer par `normalizeAddress(ligne.address)`.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  SYMBOLS_CHANGED_EVENT,
  ghidraSymbols,
  type Bookmark,
  type BookmarkType,
} from "../api/ghidra-symbols";

/** `0x00401A` → `0x401a` ; une valeur qui n'est pas un nombre est seulement mise en minuscules. */
export function normalizeAddress(address: string): string {
  try {
    return `0x${BigInt(address).toString(16)}`;
  } catch {
    return address.trim().toLowerCase();
  }
}

/** Gravité d'affichage quand plusieurs signets partagent une adresse (le plus grave gagne). */
const SEVERITY: Record<BookmarkType, number> = { Error: 4, Warning: 3, Note: 2, Analysis: 1, Info: 0 };

export function mostSevere(types: readonly BookmarkType[]): BookmarkType | undefined {
  let best: BookmarkType | undefined;
  for (const type of types) if (best === undefined || SEVERITY[type] > SEVERITY[best]) best = type;
  return best;
}

export function groupByAddress(bookmarks: readonly Bookmark[]): Map<string, Bookmark[]> {
  const map = new Map<string, Bookmark[]>();
  for (const bookmark of bookmarks) {
    const key = normalizeAddress(bookmark.address);
    const list = map.get(key);
    if (list) list.push(bookmark);
    else map.set(key, [bookmark]);
  }
  return map;
}

const asBig = (address: string): bigint | null => {
  try {
    return BigInt(address);
  } catch {
    return null;
  }
};

/**
 * Adresse (du service) du signet suivant `from` (strictement supérieure), avec retour au premier ;
 * `null` sans signet. Sans `from`, le premier.
 */
export function nextBookmarkAddress(bookmarks: readonly Bookmark[], from?: string | null): string | null {
  const sorted = sortedAddresses(bookmarks);
  if (sorted.length === 0) return null;
  const origin = from ? asBig(from) : null;
  if (origin === null) return sorted[0].address;
  return (sorted.find((entry) => entry.value > origin) ?? sorted[0]).address;
}

/** Adresse du signet précédent `from` (strictement inférieure), avec retour au dernier. Sans `from`, le dernier. */
export function prevBookmarkAddress(bookmarks: readonly Bookmark[], from?: string | null): string | null {
  const sorted = sortedAddresses(bookmarks);
  if (sorted.length === 0) return null;
  const origin = from ? asBig(from) : null;
  if (origin === null) return sorted[sorted.length - 1].address;
  const before = sorted.filter((entry) => entry.value < origin);
  return (before.length > 0 ? before[before.length - 1] : sorted[sorted.length - 1]).address;
}

function sortedAddresses(bookmarks: readonly Bookmark[]): { address: string; value: bigint }[] {
  const seen = new Set<string>();
  const out: { address: string; value: bigint }[] = [];
  for (const bookmark of bookmarks) {
    const value = asBig(bookmark.address);
    if (value === null) continue;
    const key = value.toString(16);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ address: bookmark.address, value });
  }
  return out.sort((a, b) => (a.value < b.value ? -1 : a.value > b.value ? 1 : 0));
}

export interface UseBookmarks {
  bookmarks: Bookmark[];
  /** Signets par adresse normalisée. */
  byAddress: ReadonlyMap<string, Bookmark[]>;
  /** Type affiché en gouttière par adresse normalisée (le plus grave si plusieurs). */
  typeByAddress: ReadonlyMap<string, BookmarkType>;
  next: (address?: string | null) => string | null;
  prev: (address?: string | null) => string | null;
  refresh: () => void;
  loading: boolean;
  error: string | null;
}

const errorText = (cause: unknown): string => (cause instanceof Error ? cause.message : String(cause));

/**
 * @param enabled `false` (Rizin, capacité absente, démo) : aucune requête, aucun signet.
 * @param epochToken change à chaque projet / epoch : relit la liste.
 */
export function useBookmarks(enabled: boolean, epochToken: string | number = 0): UseBookmarks {
  const [bookmarks, setBookmarks] = useState<Bookmark[]>([]);
  const [loading, setLoading] = useState(enabled);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const firstLoad = useRef(true);

  const refresh = useCallback(() => setTick((value) => value + 1), []);

  useEffect(() => {
    if (!enabled) return;
    const onChanged = () => setTick((value) => value + 1);
    window.addEventListener(SYMBOLS_CHANGED_EVENT, onChanged);
    return () => window.removeEventListener(SYMBOLS_CHANGED_EVENT, onChanged);
  }, [enabled]);

  useEffect(() => {
    if (!enabled) {
      setBookmarks([]);
      setLoading(false);
      setError(null);
      return;
    }
    const controller = new AbortController();
    // relecture silencieuse : la liste reste affichée pendant le rechargement
    if (firstLoad.current) setLoading(true);
    ghidraSymbols
      .bookmarks(undefined, controller.signal)
      .then((body) => {
        firstLoad.current = false;
        setBookmarks(body.bookmarks);
        setError(null);
        setLoading(false);
      })
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return;
        firstLoad.current = false;
        setError(errorText(cause));
        setLoading(false);
      });
    return () => controller.abort();
  }, [enabled, epochToken, tick]);

  const byAddress = useMemo(() => groupByAddress(bookmarks), [bookmarks]);
  const typeByAddress = useMemo(() => {
    const map = new Map<string, BookmarkType>();
    for (const [address, list] of byAddress) {
      const type = mostSevere(list.map((bookmark) => bookmark.type));
      if (type) map.set(address, type);
    }
    return map;
  }, [byAddress]);
  const next = useCallback((address?: string | null) => nextBookmarkAddress(bookmarks, address), [bookmarks]);
  const prev = useCallback((address?: string | null) => prevBookmarkAddress(bookmarks, address), [bookmarks]);

  return { bookmarks, byAddress, typeByAddress, next, prev, refresh, loading, error };
}

/** Carte `type` par adresse interrogeable avec l'adresse brute d'une ligne (la clé est normalisée à la lecture). */
export class AddressTypeMap extends Map<string, BookmarkType> {
  override get(address: string): BookmarkType | undefined {
    return super.get(normalizeAddress(address));
  }
  override has(address: string): boolean {
    return super.has(normalizeAddress(address));
  }
}

export function addressTypeMap(source: ReadonlyMap<string, BookmarkType>): ReadonlyMap<string, BookmarkType> {
  return new AddressTypeMap(source);
}
