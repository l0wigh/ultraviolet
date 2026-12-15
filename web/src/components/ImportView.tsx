import { useEffect, useState } from "react";
import type { IndexSource } from "../api/indexSource";
import type { XrefEntry } from "../api/types";
import { WorkIsland } from "./WorkIsland";

interface Props {
  /** `/dynamic-function/<nom>` : un import n'a ni code ni adresse, seulement des appelants. */
  target: string;
  index: IndexSource;
  /** Change avec le projet et l'epoch : relance les lectures. */
  epochToken: string | number;
  onOpenFunction: (id: string) => void;
}

/**
 * Vue d'un **import** sélectionné (clic dans l'onglet Imports). L'import n'a pas de C ni d'asm : on
 * affiche ses appelants (`xrefs?target=`), chacun ouvre sa fonction. Avant, la zone restait sur
 * « Loading… » sans fin, faute de fonction à afficher.
 */
export function ImportView({ target, index, epochToken, onOpenFunction }: Props) {
  const name = target.slice("/dynamic-function/".length);
  const [library, setLibrary] = useState<string | null>(null);
  const [callers, setCallers] = useState<XrefEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setCallers(null);
    setError(null);
    setLibrary(null);
    index
      .xrefs(target, controller.signal)
      .then((payload) => {
        if (controller.signal.aborted) return;
        if (payload.ready) setCallers(payload.value);
        else setError("The index is still being built.");
      })
      .catch((reason: unknown) => {
        if (controller.signal.aborted) return;
        setError(reason instanceof Error ? reason.message : "Could not read the references.");
      });
    index
      .imports(controller.signal)
      .then((payload) => {
        if (controller.signal.aborted || !payload.ready) return;
        setLibrary(payload.value.find((entry) => entry.id === target)?.library ?? null);
      })
      .catch(() => undefined);
    return () => controller.abort();
  }, [target, index, epochToken]);

  return (
    <WorkIsland title="Import" meta={library ? `${name} — ${library}` : name} label="Import island">
      <div data-import-view={name} className="min-h-0 flex-1 overflow-auto p-3 text-[calc(12px*var(--uv-ui-scale))]">
        <p className="mb-2 text-dim-fog">
          Imported symbol: it has no code in this binary. Called from:
        </p>
        {error ? (
          <p role="alert" className="text-danger">
            {error}
          </p>
        ) : callers === null ? (
          <p className="text-dim-fog">Loading…</p>
        ) : callers.length === 0 ? (
          <p className="text-dim-fog">No call from a defined function.</p>
        ) : (
          <ul aria-label="Callers">
            {callers.map((entry) => (
              <li key={entry.function}>
                <button
                  type="button"
                  onClick={() => onOpenFunction(entry.function)}
                  title={entry.function}
                  className="flex w-full items-center gap-2 px-1 py-[2px] text-left font-mono text-ash-lilac hover:bg-glass-white-02 hover:text-soft-quartz"
                >
                  <span className="truncate">{entry.name}</span>
                  <span className="ml-auto text-dim-fog">
                    {entry.count} {entry.count === 1 ? "call" : "calls"}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </WorkIsland>
  );
}
