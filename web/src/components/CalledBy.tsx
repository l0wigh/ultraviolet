import { useState } from "react";
import type { IndexSource } from "../api/indexSource";
import { useIndex } from "../lib/useIndex";

interface Props {
  index: IndexSource;
  epochToken: string | number;
  /** Cible : location d'une fonction, d'un import ou d'une chaîne. */
  target: string | null;
  label?: string;
  /**
   * Titre de la section. « Called by » pour une fonction ou un import,
   * « Used by » pour une chaîne : même composant, même comportement.
   */
  title?: string;
  /** Ouvre une fonction, éventuellement à une ligne précise. */
  onOpen: (id: string, line?: number) => void;
}

/**
 * « Called by » / « Used by » : les appelantes (ou utilisatrices) de la cible
 * affichée, avec leur nombre de références. Section repliable sous le code.
 *
 * Quand le service renseigne `lines`, l'entrée ouvre la fonction à la ligne
 * concernée et la surligne ; plusieurs lignes donnent un curseur « 1/3 » avec
 * précédent / suivant. Sans `lines`, on ouvre simplement la fonction.
 */
export function CalledBy({ index, epochToken, target, label, title = "Called by", onOpen }: Props) {
  const [open, setOpen] = useState(true);
  /** Position courante dans les lignes de chaque entrée (clé : location). */
  const [cursor, setCursor] = useState<Record<string, number>>({});
  const callers = useIndex((signal) => index.xrefs(target ?? "", signal), [target, epochToken], {
    enabled: Boolean(target),
  });

  const list = callers.value ?? [];
  const empty = title === "Used by" ? "No known use." : "No caller found.";

  const openAt = (id: string, lines: number[] | undefined, position: number) => {
    if (!lines || lines.length === 0) {
      onOpen(id);
      return;
    }
    setCursor((current) => ({ ...current, [id]: position }));
    onOpen(id, lines[position]);
  };

  return (
    <section className="shrink-0 border-t border-glass-white-10">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
        className="flex w-full items-center gap-2 px-3 py-[5px] text-left text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px] text-ash-lilac hover:text-soft-quartz"
      >
        <span aria-hidden="true">{open ? "▾" : "▸"}</span>
        {title}
        {label ? (
          <span className="max-w-[40%] truncate normal-case tracking-normal text-dim-fog">— {label}</span>
        ) : null}
        {callers.value ? <span className="ml-auto text-dim-fog">{list.length}</span> : null}
      </button>

      {open ? (
        <div className="max-h-[140px] overflow-y-auto pb-1">
          {callers.status && !callers.value ? (
            <p className="px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog" role="status">
              Indexing… {callers.status.done} / {callers.status.total} functions
            </p>
          ) : callers.error ? (
            <p role="alert" className="px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-danger">
              {callers.error}
            </p>
          ) : list.length === 0 ? (
            <p className="px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">{empty}</p>
          ) : (
            <ul>
              {list.map((entry) => {
                const lines = entry.lines ?? [];
                const position = Math.min(cursor[entry.function] ?? 0, Math.max(0, lines.length - 1));
                return (
                  <li key={entry.function} className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => openAt(entry.function, entry.lines, position)}
                      className="flex min-w-0 flex-1 items-center gap-2 px-3 py-[3px] text-left font-mono text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac hover:bg-glass-white-04 hover:text-soft-quartz"
                    >
                      <span className="truncate">{entry.name}</span>
                      <span className="ml-auto shrink-0 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">{entry.count}×</span>
                    </button>

                    {lines.length > 1 ? (
                      <span className="flex shrink-0 items-center gap-1 pr-2 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
                        <button
                          type="button"
                          aria-label={`Previous line in ${entry.name}`}
                          disabled={position === 0}
                          onClick={() => openAt(entry.function, entry.lines, position - 1)}
                          className="px-1 disabled:opacity-40"
                        >
                          ‹
                        </button>
                        <span aria-label={`Line ${position + 1} of ${lines.length} in ${entry.name}`}>
                          {position + 1}/{lines.length}
                        </span>
                        <button
                          type="button"
                          aria-label={`Next line in ${entry.name}`}
                          disabled={position === lines.length - 1}
                          onClick={() => openAt(entry.function, entry.lines, position + 1)}
                          className="px-1 disabled:opacity-40"
                        >
                          ›
                        </button>
                      </span>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      ) : null}
    </section>
  );
}
