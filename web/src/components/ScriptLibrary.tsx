/**
 * Colonne gauche du tiroir Scripts (G12) : filtre texte, puis les scripts groupés par catégorie
 * (`//@category`). Lignes de hauteur constante (26 px). L'origine s'écrit `User` / `Built-in`.
 */
import type { ReactNode } from "react";
import type { ScriptInfo } from "../api/types";

export const ORIGIN_LABEL: Record<ScriptInfo["origin"], string> = { user: "User", builtin: "Built-in" };

interface Props {
  /** Déjà filtrés par origine ; le filtre texte est appliqué ici. */
  scripts: ScriptInfo[];
  selected: string | null;
  onSelect: (script: ScriptInfo) => void;
  query: string;
  onQuery: (query: string) => void;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  /** Saisie inline du nom d'un nouveau script, au-dessus de la liste. */
  top?: ReactNode;
}

export function matchesQuery(script: ScriptInfo, query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return [script.name, script.category, script.description].some((text) => text.toLowerCase().includes(needle));
}

/** Regroupe en gardant l'ordre du service (catégorie, puis nom). */
export function groupByCategory(scripts: ScriptInfo[]): { category: string; scripts: ScriptInfo[] }[] {
  const groups = new Map<string, ScriptInfo[]>();
  for (const script of scripts) {
    const list = groups.get(script.category);
    if (list) list.push(script);
    else groups.set(script.category, [script]);
  }
  return [...groups].map(([category, list]) => ({ category, scripts: list }));
}

export function ScriptLibrary({ scripts, selected, onSelect, query, onQuery, loading = false, error = null, onRetry, top }: Props) {
  const shown = scripts.filter((script) => matchesQuery(script, query));
  const groups = groupByCategory(shown);

  return (
    <div data-script-library="" className="flex min-h-0 min-w-0 flex-col border-r border-border">
      <div className="shrink-0 p-2">
        <input
          type="text"
          aria-label="Filter scripts"
          placeholder="Filter scripts..."
          value={query}
          onChange={(event) => onQuery(event.target.value)}
          spellCheck={false}
          autoComplete="off"
          className="h-[26px] w-full min-w-0 rounded-md border border-glass-white-10 bg-glass-white-04 px-2 text-[calc(11.5px*var(--uv-ui-scale))] text-soft-quartz placeholder:text-t3 focus:border-horizon-glow focus:outline-none"
        />
      </div>
      {top}
      <div className="min-h-0 flex-1 overflow-y-auto pb-2">
        {error ? (
          <div role="alert" className="mx-2 flex flex-col gap-1.5 rounded-md border border-danger-line bg-danger-tint/15 px-2 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] leading-[1.35] text-danger">
            <span>{error}</span>
            {onRetry ? (
              <button type="button" onClick={onRetry} className="self-start underline hover:text-t1">
                Retry
              </button>
            ) : null}
          </div>
        ) : loading ? (
          <p className="px-3 py-2 text-[calc(11.5px*var(--uv-ui-scale))] text-t3">Loading scripts...</p>
        ) : groups.length === 0 ? (
          <p className="px-3 py-2 text-[calc(11.5px*var(--uv-ui-scale))] text-t3">No scripts match.</p>
        ) : (
          groups.map((group) => (
            <section key={group.category} aria-label={group.category}>
              <h3 className="flex h-[26px] items-center justify-between gap-2 px-3 text-[calc(11px*var(--uv-ui-scale))] font-medium text-t2">
                <span className="min-w-0 break-words">{group.category}</span>
                <span className="shrink-0 text-t3">{group.scripts.length}</span>
              </h3>
              <ul>
                {group.scripts.map((script) => {
                  const active = script.path === selected;
                  return (
                    <li key={script.path}>
                      <button
                        type="button"
                        aria-pressed={active}
                        title={script.description ? `${script.path} — ${script.description}` : script.path}
                        onClick={() => onSelect(script)}
                        className={[
                          "flex h-[26px] w-full items-center justify-between gap-2 px-3 text-left font-mono text-[calc(11.5px*var(--uv-ui-scale))] transition",
                          active ? "bg-elevated text-t1" : "text-t2 hover:bg-glass-white-04 hover:text-t1",
                        ].join(" ")}
                      >
                        <span className="min-w-0 truncate">{script.name}</span>
                        <span className="shrink-0 text-[calc(10.5px*var(--uv-ui-scale))] text-t3">{ORIGIN_LABEL[script.origin]}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </section>
          ))
        )}
      </div>
    </div>
  );
}
