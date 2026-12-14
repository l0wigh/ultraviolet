/**
 * Liste d'analyseurs Ghidra (G11, `docs/CONTRACT-analysis.md` § 1 et § 7) : filtre, puis une ligne par
 * analyseur — case, nom (tel que Ghidra le nomme) et description. Partagée par l'import (catalogue,
 * section « Advanced ») et par le tiroir `Analysis` du workspace (liste du programme).
 */
import { useMemo, useState } from "react";
import type { AnalyzerOption } from "../api/ghidra-analysis";

const CHECKBOX_CLASS = "h-3 w-3 shrink-0 accent-[var(--color-uv-solid)]";

interface Props {
  analyzers: AnalyzerOption[];
  /** État coché affiché pour un analyseur (le parent décide : valeur du service, surcharge, préréglage). */
  isChecked: (analyzer: AnalyzerOption) => boolean;
  onToggle: (analyzer: AnalyzerOption, enabled: boolean) => void;
  disabled?: boolean;
  /** Nom accessible de la liste et du filtre (« Analyzers » par défaut). */
  label?: string;
  /** Hauteur maximale de la zone qui défile (classe Tailwind) ; la liste est toujours bornée. */
  maxHeightClass?: string;
}

export function AnalyzerList({ analyzers, isChecked, onToggle, disabled = false, label = "Analyzers", maxHeightClass = "max-h-[240px]" }: Props) {
  const [query, setQuery] = useState("");
  const needle = query.trim().toLowerCase();
  const visible = useMemo(
    () => (needle === "" ? analyzers : analyzers.filter((entry) => entry.name.toLowerCase().includes(needle) || entry.description.toLowerCase().includes(needle))),
    [analyzers, needle],
  );
  const enabledCount = analyzers.filter(isChecked).length;

  return (
    <div className="flex min-h-0 flex-col gap-1.5">
      <div className="flex items-center gap-2">
        <input
          type="search"
          autoComplete="off"
          spellCheck={false}
          aria-label={`Filter ${label.toLowerCase()}`}
          placeholder="Filter analyzers…"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          className="h-[26px] min-w-0 flex-1 rounded-md border border-border bg-well px-2.5 text-[calc(12px*var(--uv-ui-scale))] text-t1 placeholder:text-t2 focus:border-iris-bright focus:outline-none"
        />
        <span data-analyzer-count="" className="shrink-0 font-mono text-[calc(11px*var(--uv-ui-scale))] text-t2">
          {needle === "" ? `${enabledCount} of ${analyzers.length} on` : `${visible.length} of ${analyzers.length}`}
        </span>
      </div>
      <ul
        aria-label={label}
        className={`m-0 flex list-none flex-col gap-px overflow-y-auto overscroll-contain rounded-md border border-border bg-well p-1 ${maxHeightClass}`}
      >
        {visible.length === 0 ? (
          <li className="px-2 py-1.5 text-[calc(12px*var(--uv-ui-scale))] text-t2">No analyzer matches this filter</li>
        ) : (
          visible.map((entry) => (
            <li key={entry.name} data-analyzer={entry.name}>
              <label className="flex cursor-pointer items-start gap-2 rounded-sm px-2 py-1 hover:bg-island-head">
                <input
                  type="checkbox"
                  aria-label={entry.name}
                  checked={isChecked(entry)}
                  disabled={disabled}
                  onChange={(event) => onToggle(entry, event.target.checked)}
                  className={`mt-[3px] ${CHECKBOX_CLASS}`}
                />
                <span className="flex min-w-0 flex-col">
                  <span className="text-[calc(12px*var(--uv-ui-scale))] font-medium text-t1">{entry.name}</span>
                  {entry.description ? (
                    <span className="text-[calc(11px*var(--uv-ui-scale))] leading-[1.4] text-t2">{entry.description}</span>
                  ) : null}
                </span>
              </label>
            </li>
          ))
        )}
      </ul>
    </div>
  );
}
