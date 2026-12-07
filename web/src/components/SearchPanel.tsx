import { useEffect, useRef, useState } from "react";
import type { IndexSource } from "../api/indexSource";
import type { SearchHit } from "../api/types";
import { highlightParts } from "../lib/fuzzy";
import { useIndex } from "../lib/useIndex";

interface Props {
  index: IndexSource;
  /** Change à chaque epoch : relance la recherche après une édition. */
  epochToken: string | number;
  onOpenHit: (hit: SearchHit) => void;
  onClose: () => void;
}

/**
 * Recherche dans le code (`Ctrl+Shift+F`) : résultats groupés par fonction,
 * terme surligné dans l'extrait, `Indexing… N / M functions` pendant la
 * construction de l'index, `Showing first N results` quand le service tronque.
 */
export function SearchPanel({ index, epochToken, onOpenHit, onClose }: Props) {
  const [query, setQuery] = useState("");
  const [term, setTerm] = useState("");
  const panel = useRef<HTMLDivElement | null>(null);

  // Le contrat demande de ne pas lancer les recherches « en rafale » : une
  // frappe sur deux part sans être utile, on attend une pause de 250 ms.
  useEffect(() => {
    const timer = window.setTimeout(() => setTerm(query.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [query]);

  const search = useIndex(
    (signal) => index.search(term, 200, signal),
    [term, epochToken],
    { enabled: term.length >= 2 },
  );

  useEffect(() => {
    const onPointerDown = (event: PointerEvent) => {
      const node = event.target as Node | null;
      if (node && panel.current?.contains(node)) return;
      onClose();
    };
    document.addEventListener("pointerdown", onPointerDown, true);
    return () => document.removeEventListener("pointerdown", onPointerDown, true);
  }, [onClose]);

  const hits = search.value?.results ?? [];
  const groups = new Map<string, { name: string; hits: SearchHit[] }>();
  for (const hit of hits) {
    const group = groups.get(hit.function) ?? { name: hit.name, hits: [] };
    group.hits.push(hit);
    groups.set(hit.function, group);
  }

  return (
    <div className="absolute inset-0 z-20 bg-[var(--color-scrim)]" data-testid="search-backdrop">
      <div
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-label="Search in code"
        className="ml-auto mr-6 mt-14 flex h-[70%] w-[520px] flex-col overflow-hidden rounded-2xl border border-glass-white-10 bg-night-violet shadow-xl"
      >
        <input
          autoComplete="off"
          autoFocus
          value={query}
          aria-label="Search in code"
          placeholder="Search in decompiled C (2 characters minimum)"
          onChange={(event) => setQuery(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Escape") {
              event.preventDefault();
              onClose();
            }
          }}
          className="border-b border-glass-white-10 bg-transparent px-4 py-3 font-mono text-[calc(13px*var(--uv-ui-scale))] text-soft-quartz placeholder:text-dim-fog focus:outline-none"
        />

        <div className="min-h-0 flex-1 overflow-y-auto">
          {search.status && !search.value ? (
            <p className="px-4 py-3 text-[calc(12px*var(--uv-ui-scale))] text-lilac-beam" role="status">
              Indexing… {search.status.done} / {search.status.total} functions
            </p>
          ) : null}
          {search.error ? (
            <p role="alert" className="px-4 py-3 text-[calc(12px*var(--uv-ui-scale))] text-danger">
              {search.error}
            </p>
          ) : null}
          {term.length > 0 && term.length < 2 ? (
            <p className="px-4 py-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">Type at least 2 characters.</p>
          ) : null}
          {search.value && hits.length === 0 ? (
            <p className="px-4 py-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">No match.</p>
          ) : null}

          {search.value?.truncated ? (
            <p className="px-4 py-2 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog" role="note">
              Showing first {hits.length} results
            </p>
          ) : null}

          {[...groups.entries()].map(([id, group]) => (
            <section key={id} className="border-b border-glass-white-10/60 pb-1">
              <h3 className="px-4 pt-2 font-mono text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px] text-lilac-beam">
                {group.name}
              </h3>
              <ul>
                {group.hits.map((hit) => (
                  <li key={`${hit.function}-${hit.line}`}>
                    <button
                      type="button"
                      onClick={() => onOpenHit(hit)}
                      className="flex w-full items-start gap-2 px-4 py-1 text-left font-mono text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac hover:bg-glass-white-04 hover:text-soft-quartz"
                    >
                      <span className="w-[42px] shrink-0 text-right text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">{hit.line}</span>
                      <span className="truncate">
                        {highlightParts(hit.text, term).map((part, index) =>
                          part.match ? (
                            <mark key={index} className="bg-horizon-glow/40 text-soft-quartz">
                              {part.text}
                            </mark>
                          ) : (
                            <span key={index}>{part.text}</span>
                          ),
                        )}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}
