/**
 * Onglet `Log` du tiroir Analysis (G11, `docs/CONTRACT-analysis.md` § 5) : le journal d'analyse, filtres
 * All / Warnings / Errors, compteurs ; un clic sur une entrée qui porte une adresse y mène.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { ghidraAnalysis, type AnalysisLog, type AnalysisLogEntry, type AnalysisLogLevel } from "../api/ghidra-analysis";
import { SECONDARY_CLASS } from "./InlineRefPopover";
import { Segmented } from "./Segmented";

type LogFilter = "all" | "warning" | "error";

const FILTERS: { id: LogFilter; label: string }[] = [
  { id: "all", label: "All" },
  { id: "warning", label: "Warnings" },
  { id: "error", label: "Errors" },
];

const LEVEL_LABEL: Record<AnalysisLogLevel, string> = { info: "Info", warning: "Warning", error: "Error" };
/** Teintes existantes uniquement (même schéma que les badges de signets). */
const LEVEL_CLASS: Record<AnalysisLogLevel, string> = {
  info: "bg-glass-white-10 text-t2",
  warning: "bg-amber/15 text-amber",
  error: "bg-danger/18 text-danger",
};

const SMALL = "text-[calc(12px*var(--uv-ui-scale))]";
const TINY = "text-[calc(11px*var(--uv-ui-scale))]";

interface Props {
  /** L'onglet est affiché : le journal n'est demandé qu'à ce moment-là. */
  active: boolean;
  /** Change quand le journal a pu changer (run, FID, debug info terminés) : relit si l'onglet est affiché. */
  refreshKey: number;
  onGotoAddress?: (address: string) => void;
}

export function LogTab({ active, refreshKey, onGotoAddress }: Props) {
  const [log, setLog] = useState<AnalysisLog | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState<LogFilter>("all");
  const [reload, setReload] = useState(0);
  /** Jeton de la dernière lecture réussie : relue à l'affichage de l'onglet seulement si quelque chose a changé. */
  const loadedKey = useRef<string | null>(null);

  const wanted = `${refreshKey}:${reload}`;
  useEffect(() => {
    if (!active || loadedKey.current === wanted) return;
    let alive = true;
    setLoading(true);
    ghidraAnalysis
      .log({ limit: 2000 })
      .then((next) => {
        if (!alive) return;
        setLog(next);
        setError(null);
        loadedKey.current = wanted;
      })
      .catch((cause: unknown) => {
        if (!alive) return;
        setError(cause instanceof Error ? cause.message : String(cause));
        loadedKey.current = wanted;
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [active, wanted]);

  const entries = useMemo(
    () => (log?.entries ?? []).filter((entry) => filter === "all" || entry.level === filter),
    [log, filter],
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col" data-analysis-log="">
      <div className="flex flex-col gap-2 border-b border-border px-3 py-2.5">
        <div className="flex items-center justify-between gap-2">
          <Segmented
            label="Log filter"
            size="sm"
            segments={FILTERS.map((entry) => ({ id: entry.id, label: entry.label, pressed: filter === entry.id, onClick: () => setFilter(entry.id) }))}
          />
          <button type="button" className={SECONDARY_CLASS} disabled={loading} onClick={() => setReload((tick) => tick + 1)}>
            Refresh
          </button>
        </div>
        {log ? (
          <p data-log-counts="" className={`m-0 font-mono ${TINY} text-t2`}>
            {log.counts.total} {log.counts.total === 1 ? "entry" : "entries"} · {log.counts.warnings}{" "}
            {log.counts.warnings === 1 ? "warning" : "warnings"} · {log.counts.errors} {log.counts.errors === 1 ? "error" : "errors"}
          </p>
        ) : null}
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-2 py-2">
        {error ? (
          <p role="alert" className={`m-0 px-1 ${SMALL} text-danger`}>
            {error}
          </p>
        ) : !log ? (
          <p className={`m-0 px-1 ${SMALL} text-t2`}>Loading messages…</p>
        ) : entries.length === 0 ? (
          <p className={`m-0 px-1 ${SMALL} text-t2`}>No messages</p>
        ) : (
          <ul aria-label="Analysis messages" className="m-0 flex list-none flex-col gap-px p-0">
            {entries.map((entry, index) => (
              <LogRow key={`${index}:${entry.time ?? ""}:${entry.address ?? ""}`} entry={entry} onGotoAddress={onGotoAddress} />
            ))}
          </ul>
        )}
        {log?.truncated ? <p className={`m-0 px-1 pt-2 ${TINY} text-t2`}>Only the first messages are shown.</p> : null}
      </div>
    </div>
  );
}

function LogRow({ entry, onGotoAddress }: { entry: AnalysisLogEntry; onGotoAddress?: (address: string) => void }) {
  const body = (
    <>
      <span className={`mt-px shrink-0 rounded-sm px-1.5 py-px ${TINY} font-medium ${LEVEL_CLASS[entry.level]}`}>{LEVEL_LABEL[entry.level]}</span>
      <span className={`min-w-0 flex-1 break-words ${SMALL} text-t1`}>{entry.message}</span>
      {entry.address ? <span className={`shrink-0 font-mono ${TINY} text-iris-soft`}>{entry.address}</span> : null}
    </>
  );
  const row = "flex w-full items-start gap-2 rounded-sm px-2 py-1 text-left";
  return (
    <li data-log-level={entry.level}>
      {entry.address && onGotoAddress ? (
        <button type="button" title={`Go to ${entry.address}`} onClick={() => onGotoAddress(entry.address!)} className={`${row} hover:bg-island-head`}>
          {body}
        </button>
      ) : (
        <div className={row}>{body}</div>
      )}
    </li>
  );
}
