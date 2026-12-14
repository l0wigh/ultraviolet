/** Onglet `Bookmarks` du panneau latéral (Ghidra, G9, SPEC § 1.2) : filtre, précédent / suivant, type, liste. */
import { useEffect, useMemo, useRef, useState } from "react";
import { BOOKMARK_FILTERS, ghidraSymbols, notifySymbolsChanged, type Bookmark, type BookmarkFilter, type BookmarkType } from "../api/ghidra-symbols";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";
import { fuzzyMatch } from "../lib/fuzzy";
import { normalizeAddress, useBookmarks } from "../lib/use-bookmarks";
import { SECONDARY_CLASS } from "./InlineRefPopover";
import { Segmented } from "./Segmented";

/** Teinte du badge et fond à 18 % : jetons existants uniquement. */
const BADGE_CLASS: Record<BookmarkType, string> = {
  Note: "bg-iris-bright/18 text-iris-bright",
  Error: "bg-danger/18 text-danger",
  Warning: "bg-amber/18 text-amber",
  Analysis: "bg-mint/18 text-mint",
  Info: "bg-glass-white-10 text-t2",
};

export function BookmarkTypeBadge({ type }: { type: BookmarkType }) {
  return (
    <span
      data-bookmark-type={type}
      className={`inline-flex min-w-[52px] shrink-0 items-center justify-center rounded px-1.5 py-[1px] font-mono text-[calc(9.5px*var(--uv-ui-scale))] font-medium ${BADGE_CLASS[type]}`}
    >
      {type}
    </span>
  );
}

// Sombre : `elevated` + contour ; clair : violet pâle (`ultraviolet-core` à 12 %).
const SELECTED_CLASS =
  "bg-elevated outline outline-[1px] outline-border [html[data-theme=light]_&]:bg-[color-mix(in_oklab,var(--color-ultraviolet-core)_12%,transparent)]";

const errorText = (cause: unknown): string => (cause instanceof Error ? cause.message : String(cause));

interface Props {
  /** Change à chaque projet/epoch : relit les signets. */
  epochToken: string | number;
  capabilities?: CapabilityGate;
  /** Navigation à l'adresse d'un signet (même mécanisme que la liste des fonctions). */
  onGoToAddress: (address: string) => void;
  /** Nombre de signets, pour le badge de l'onglet. */
  onCount?: (count: number | null) => void;
}

export function BookmarksPanel({ epochToken, capabilities = PERMISSIVE_GATE, onGoToAddress, onCount }: Props) {
  const { bookmarks, next, prev, loading, error } = useBookmarks(true, epochToken);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<BookmarkFilter>("All");
  const [selected, setSelected] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const onCountRef = useRef(onCount);
  onCountRef.current = onCount;

  useEffect(() => {
    onCountRef.current?.(loading && bookmarks.length === 0 ? null : bookmarks.length);
  }, [bookmarks.length, loading]);

  const shown = useMemo(
    () =>
      bookmarks.filter((bookmark) => {
        if (filter !== "All" && bookmark.type !== filter) return false;
        if (query.trim().length === 0) return true;
        return [bookmark.address, bookmark.category, bookmark.comment, bookmark.type].some((text) => fuzzyMatch(query, text) !== null);
      }),
    [bookmarks, filter, query],
  );

  const selectedBookmark = bookmarks.find((bookmark) => bookmark.id === selected) ?? null;

  const open = (bookmark: Bookmark) => {
    setSelected(bookmark.id);
    onGoToAddress(bookmark.address);
  };

  // ↑ / ↓ : signet précédent / suivant (adresse du signet courant, sinon début / fin)
  const step = (direction: "prev" | "next") => {
    const from = selectedBookmark?.address ?? null;
    const address = direction === "next" ? next(from) : prev(from);
    if (!address) return;
    const target = normalizeAddress(address);
    const bookmark = bookmarks.find((entry) => normalizeAddress(entry.address) === target);
    if (bookmark) open(bookmark);
    else onGoToAddress(address);
  };

  const remove = async (bookmark: Bookmark) => {
    setActionError(null);
    try {
      await ghidraSymbols.removeBookmark(bookmark.id);
      notifySymbolsChanged();
    } catch (cause) {
      setActionError(errorText(cause));
    }
  };

  const canRemove = capabilities.can("symbols", "bookmark-delete");

  return (
    <div data-bookmarks-panel className="flex min-h-0 min-w-0 flex-1 flex-col">
      <div className="flex flex-col gap-1.5 border-b border-glass-white-10 p-2">
        <div className="flex items-center gap-1.5">
          <input
            autoComplete="off"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Filter bookmarks…"
            aria-label="Filter bookmarks…"
            className="h-[calc(26px*var(--uv-ui-scale))] min-w-0 flex-1 rounded-md border border-border bg-well px-3 py-0 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-soft-quartz placeholder:text-dim-fog focus:border-horizon-glow focus:outline-none"
          />
          <button type="button" aria-label="Previous bookmark" title="Previous bookmark" disabled={bookmarks.length === 0} onClick={() => step("prev")} className={`${SECONDARY_CLASS} w-[26px] shrink-0 !px-0`}>
            ↑
          </button>
          <button type="button" aria-label="Next bookmark" title="Next bookmark" disabled={bookmarks.length === 0} onClick={() => step("next")} className={`${SECONDARY_CLASS} w-[26px] shrink-0 !px-0`}>
            ↓
          </button>
        </div>
        <div className="min-w-0 rounded-lg border border-border bg-well p-[2px] [&_button]:!px-1.5">
          <Segmented
            label="Bookmark type"
            size="sm"
            bare
            segments={BOOKMARK_FILTERS.map((entry) => ({ id: entry, label: entry, pressed: filter === entry, onClick: () => setFilter(entry) }))}
          />
        </div>
      </div>

      {actionError ? (
        <p role="alert" className="border-b border-danger-line bg-[color-mix(in_oklab,var(--color-danger)_10%,transparent)] px-3 py-1.5 text-[calc(11px*var(--uv-ui-scale))] text-danger">
          {actionError}
        </p>
      ) : null}

      <div className="min-h-0 min-w-0 flex-1 overflow-y-auto p-1.5" role="listbox" aria-label="Bookmark list">
        {loading && bookmarks.length === 0 ? (
          <p className="p-1.5 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">Loading…</p>
        ) : error ? (
          <p className="p-1.5 text-[calc(12px*var(--uv-ui-scale))] text-danger">{error}</p>
        ) : bookmarks.length === 0 ? (
          <p className="p-1.5 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">No bookmarks yet. Press Ctrl+D on any line.</p>
        ) : shown.length === 0 ? (
          <p className="p-1.5 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">No bookmark matches</p>
        ) : (
          shown.map((bookmark) => {
            const active = bookmark.id === selected;
            return (
              <div
                key={bookmark.id}
                role="option"
                aria-selected={active}
                data-bookmark-row={bookmark.id}
                className={`group flex items-start gap-1 rounded-md ${active ? SELECTED_CLASS : "hover:bg-glass-white-04"}`}
              >
                <button
                  type="button"
                  onClick={() => open(bookmark)}
                  title={`${bookmark.type} — ${bookmark.address}${bookmark.comment ? ` — ${bookmark.comment}` : ""}`}
                  className="flex min-w-0 flex-1 flex-col gap-0.5 rounded-md px-2 py-1 text-left focus-visible:outline focus-visible:outline-[1px] focus-visible:outline-horizon-glow"
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <BookmarkTypeBadge type={bookmark.type} />
                    <span className="font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t3">{bookmark.address}</span>
                    <span className="ml-auto min-w-0 truncate text-[calc(10.5px*var(--uv-ui-scale))] text-t3">{bookmark.category}</span>
                  </span>
                  {bookmark.comment ? <span className="truncate text-[calc(11.5px*var(--uv-ui-scale))] text-t1">{bookmark.comment}</span> : null}
                </button>
                {!bookmark.readOnly && canRemove ? (
                  <button
                    type="button"
                    aria-label={`Remove bookmark at ${bookmark.address}`}
                    title="Remove"
                    onClick={() => void remove(bookmark)}
                    className="mt-1 shrink-0 rounded px-1.5 text-[calc(11px*var(--uv-ui-scale))] leading-none text-t3 opacity-0 hover:text-danger focus-visible:opacity-100 group-hover:opacity-100"
                  >
                    ×
                  </button>
                ) : null}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
