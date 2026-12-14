/** Liste des résultats du panneau Search (G10, SPEC § 1) : lignes denses de 28 px, adresse | fonction | extrait. */
import { useEffect, useRef } from "react";
import type { SearchResult } from "../api/ghidra-search";

// Sombre : `elevated` ; clair : violet pâle (`ultraviolet-core` à 12 %).
const SELECTED_CLASS =
  "bg-elevated text-t1 [html[data-theme=light]_&]:bg-[color-mix(in_oklab,var(--color-ultraviolet-core)_12%,transparent)]";

/** Extrait avec la correspondance surlignée (`match` : indices UTF-16, bornés à la longueur de l'extrait). */
export function HighlightedPreview({ result }: { result: SearchResult }) {
  const { preview, match } = result;
  if (!match) return <>{preview}</>;
  const start = Math.min(Math.max(match.start, 0), preview.length);
  const end = Math.min(Math.max(start + match.length, start), preview.length);
  if (end === start) return <>{preview}</>;
  return (
    <>
      {preview.slice(0, start)}
      <mark className="rounded-[2px] bg-horizon-glow/35 text-t1">{preview.slice(start, end)}</mark>
      {preview.slice(end)}
    </>
  );
}

interface Props {
  results: readonly SearchResult[];
  selected: number;
  onSelect: (index: number) => void;
  /** Clic sur une ligne : navigation. */
  onOpen: (result: SearchResult) => void;
}

export function SearchResults({ results, selected, onSelect, onOpen }: Props) {
  const list = useRef<HTMLDivElement | null>(null);

  // la sélection au clavier reste visible dans la liste défilante
  useEffect(() => {
    const row = list.current?.querySelector<HTMLElement>(`[data-result-index="${selected}"]`);
    row?.scrollIntoView?.({ block: "nearest" });
  }, [selected]);

  return (
    <div ref={list} role="listbox" aria-label="Search results" className="min-h-0 flex-1 overflow-y-auto">
      {results.map((result, index) => {
        const active = index === selected;
        return (
          <div
            key={`${result.address}:${result.kind}:${result.line ?? ""}:${index}`}
            role="option"
            aria-selected={active}
            data-result-index={index}
            data-kind={result.kind}
            onClick={() => {
              onSelect(index);
              onOpen(result);
            }}
            className={`flex h-[28px] cursor-pointer items-center gap-2 border-b border-glass-white-02 px-3 py-[5px] font-mono text-[calc(12px*var(--uv-ui-scale))] ${
              active ? SELECTED_CLASS : "bg-transparent text-t2 hover:bg-glass-white-04 hover:text-t1"
            }`}
          >
            <span title={result.address} className="w-[84px] shrink-0 truncate text-[calc(11px*var(--uv-ui-scale))] text-t3">
              {result.address}
            </span>
            <span title={result.function} className={`w-[116px] shrink-0 truncate ${result.function ? "text-iris-soft" : "text-t3"}`}>
              {result.function || "—"}
            </span>
            <span title={result.preview} className="min-w-0 flex-1 truncate">
              <HighlightedPreview result={result} />
            </span>
          </div>
        );
      })}
    </div>
  );
}
