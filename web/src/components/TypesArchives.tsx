import { useEffect, useState } from "react";
import { ghidraTypes, notifyTypesChanged, type GhidraArchive } from "../api/ghidra-types";

const APPLY_CLASS =
  "h-[22px] shrink-0 rounded-md border border-border bg-elevated px-2 text-[calc(11px*var(--uv-ui-scale))] font-medium text-t2 hover:border-border-top hover:text-t1 disabled:opacity-50";

interface Props {
  /** Change quand l'arbre doit être relu (écriture, epoch) : la liste d'archives suit. */
  refreshToken: string | number;
}

/** Archives de types livrées avec Ghidra (`*.gdt`) : état appliqué et bouton d'application. */
export function TypesArchives({ refreshToken }: Props) {
  const [archives, setArchives] = useState<GhidraArchive[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [applying, setApplying] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    ghidraTypes
      .archives(controller.signal)
      .then((result) => {
        setArchives(result.archives);
        setError(null);
      })
      .catch((cause: unknown) => {
        if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => controller.abort();
  }, [refreshToken]);

  const apply = async (name: string) => {
    setApplying(name);
    setError(null);
    try {
      await ghidraTypes.applyArchive(name);
      notifyTypesChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setApplying(null);
    }
  };

  return (
    <div data-types-archives className="max-h-[180px] overflow-y-auto border-b border-glass-white-10 p-2">
      {archives === null && !error ? <p className="text-[calc(11.5px*var(--uv-ui-scale))] text-t3">Loading archives…</p> : null}
      {error ? (
        <p role="alert" className="mb-1 text-[calc(11.5px*var(--uv-ui-scale))] text-danger">
          {error}
        </p>
      ) : null}
      {archives && archives.length === 0 ? <p className="text-[calc(11.5px*var(--uv-ui-scale))] text-t3">No archives available</p> : null}
      {archives && archives.length > 0 ? (
        <ul aria-label="Type archives" className="flex flex-col gap-0.5">
          {archives.map((archive) => (
            <li key={archive.name} className="flex items-center gap-2 rounded-md px-1 py-0.5 hover:bg-glass-white-04">
              <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-t1" title={archive.name}>
                {archive.name}
              </span>
              <span className="shrink-0 font-mono text-[10.5px] text-t3">{archive.typeCount} types</span>
              {archive.applied ? (
                <span className="w-[58px] shrink-0 text-center text-[calc(11px*var(--uv-ui-scale))] text-mint">Applied</span>
              ) : (
                <button
                  type="button"
                  aria-label={`Apply ${archive.name}`}
                  disabled={applying !== null}
                  onClick={() => void apply(archive.name)}
                  className={`${APPLY_CLASS} w-[58px]`}
                >
                  {applying === archive.name ? "Applying…" : "Apply"}
                </button>
              )}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
