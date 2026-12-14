/**
 * Onglet `Analyzers` du tiroir Analysis (G11, `docs/CONTRACT-analysis.md` §§ 1–4 et 7) : liste du programme,
 * `Save options`, `Run analysis` (plage optionnelle, « Selected analyzers only »), progression pilotée par
 * `status()` (≈ 1 s tant que l'état est running / exporting), puis blocs `Function ID` et `Debug info`.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AnalysisApiError,
  ghidraAnalysis,
  type AnalysisRunRequest,
  type AnalysisStatus,
  type AnalyzerOption,
  type DebugInfoResult,
  type FidResult,
} from "../api/ghidra-analysis";
import type { CapabilityGate } from "../lib/capabilities";
import { formatDuration } from "../lib/format";
import { AnalyzerList } from "./AnalyzerList";
import { SAVE_CLASS } from "./InlineEditor";
import { SECONDARY_CLASS } from "./InlineRefPopover";

/** Intervalle d'interrogation de l'état d'une analyse en cours. */
export const STATUS_POLL_MS = 1000;
const ADDRESS_PATTERN = /^0x[0-9a-fA-F]+$/;
const FID_PREVIEW = 5;

const SMALL = "text-[calc(12px*var(--uv-ui-scale))]";
const TINY = "text-[calc(11px*var(--uv-ui-scale))]";
const FIELD =
  "h-[26px] w-full rounded-md border border-border bg-well px-2.5 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 placeholder:text-t2 focus:border-iris-bright focus:outline-none disabled:opacity-50";

/** Un run (clé `projet:départ:état`) déjà signalé au workspace : rouvrir le tiroir ne recharge pas une seconde fois. */
const reportedRuns = new Set<string>();

export const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

const messageOf = (cause: unknown): string => (cause instanceof Error ? cause.message : String(cause));

const isBusy = (status: AnalysisStatus | null) => status?.state === "running" || status?.state === "exporting";

interface Props {
  projectId: string;
  capabilities: CapabilityGate;
  onGotoAddress?: (address: string) => void;
  /** Le modèle a changé (run terminé, FID, debug info) : le workspace se relit comme après une édition. */
  onChanged: () => void;
  /** Un run vient de se terminer : le journal est relu. */
  onRunFinished: () => void;
}

export function AnalyzersTab({ projectId, capabilities, onGotoAddress, onChanged, onRunFinished }: Props) {
  const can = (action: string) => capabilities.can("analysis", action);

  const [list, setList] = useState<AnalyzerOption[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  /** Modifications non enregistrées (nom → coché) par rapport à la liste du programme. */
  const [edits, setEdits] = useState<Record<string, boolean>>({});
  const [saving, setSaving] = useState(false);
  const [saveNote, setSaveNote] = useState<{ ok: boolean; text: string } | null>(null);

  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [selectedOnly, setSelectedOnly] = useState(false);
  const [status, setStatus] = useState<AnalysisStatus | null>(null);
  const [starting, setStarting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);

  const [fidBusy, setFidBusy] = useState(false);
  const [fid, setFid] = useState<FidResult | null>(null);
  const [fidError, setFidError] = useState<string | null>(null);

  const [debugFile, setDebugFile] = useState<File | null>(null);
  const [debugBusy, setDebugBusy] = useState(false);
  const [debugResult, setDebugResult] = useState<DebugInfoResult | null>(null);
  const [debugError, setDebugError] = useState<string | null>(null);
  const debugInput = useRef<HTMLInputElement | null>(null);

  const loadList = useCallback(async () => {
    try {
      const next = await ghidraAnalysis.options();
      setList(next.analyzers);
      setLoadError(null);
      setEdits({});
    } catch (cause) {
      setLoadError(messageOf(cause));
    }
  }, []);

  useEffect(() => {
    if (can("options")) void loadList();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loadList, projectId]);

  // un run déjà en cours (ou terminé) à l'ouverture du tiroir
  useEffect(() => {
    let alive = true;
    ghidraAnalysis
      .status()
      .then((next) => {
        if (alive) setStatus(next);
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, [projectId]);

  // interrogation ≈ 1 s tant que le run tourne ; elle cesse à done / failed / cancelled
  const busy = isBusy(status);
  useEffect(() => {
    if (!busy) return;
    let alive = true;
    const timer = window.setTimeout(() => {
      ghidraAnalysis
        .status()
        .then((next) => {
          if (alive) setStatus(next);
        })
        // une interrogation ratée n'arrête pas le suivi : on repasse par le même état pour rejouer le délai
        .catch(() => {
          if (alive) setStatus((current) => (current ? { ...current } : current));
        });
    }, STATUS_POLL_MS);
    return () => {
      alive = false;
      window.clearTimeout(timer);
    };
  }, [busy, status]);

  // fin d'un run : le workspace se relit (done / cancelled gardent les changements), la liste et le journal aussi
  const state = status?.state;
  const startedAt = status?.startedAt ?? "";
  useEffect(() => {
    if (state !== "done" && state !== "cancelled" && state !== "failed") return;
    setCancelling(false);
    const key = `${projectId}:${startedAt}:${state}`;
    if (reportedRuns.has(key)) return;
    reportedRuns.add(key);
    if (state !== "failed") onChanged();
    onRunFinished();
    if (can("options")) void loadList();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state, startedAt, projectId]);

  const checked = useCallback((entry: AnalyzerOption) => edits[entry.name] ?? entry.enabled, [edits]);
  const toggle = (entry: AnalyzerOption, enabled: boolean) => {
    setSaveNote(null);
    setEdits((current) => {
      const next = { ...current };
      if (enabled === entry.enabled) delete next[entry.name];
      else next[entry.name] = enabled;
      return next;
    });
  };
  const dirty = Object.keys(edits).length > 0;
  const checkedNames = useMemo(() => (list ?? []).filter(checked).map((entry) => entry.name), [list, checked]);

  const save = async () => {
    setSaving(true);
    setSaveNote(null);
    try {
      const next = await ghidraAnalysis.setOptions(edits);
      setList(next.analyzers);
      setEdits({});
      setSaveNote({ ok: true, text: "Options saved" });
    } catch (cause) {
      setSaveNote({ ok: false, text: messageOf(cause) });
    } finally {
      setSaving(false);
    }
  };

  const rangeText = start.trim() !== "" || end.trim() !== "";
  const rangeError = !rangeText
    ? null
    : start.trim() === "" || end.trim() === ""
      ? "Enter both a start and an end address."
      : !ADDRESS_PATTERN.test(start.trim()) || !ADDRESS_PATTERN.test(end.trim())
        ? "Invalid hex address."
        : null;
  const selectionEmpty = selectedOnly && checkedNames.length === 0;
  const canRun = !busy && !starting && rangeError === null && !selectionEmpty;

  const run = async () => {
    if (!canRun) return;
    const request: AnalysisRunRequest = {};
    if (selectedOnly) request.analyzers = checkedNames;
    if (rangeText) request.range = { start: start.trim(), end: end.trim() };
    setStarting(true);
    setRunError(null);
    try {
      const started = await ghidraAnalysis.run(request);
      setStatus({ state: "running", message: "Starting the analysis…", elapsedMs: 0, startedAt: started.startedAt });
    } catch (cause) {
      setRunError(messageOf(cause));
    } finally {
      setStarting(false);
    }
  };

  const cancel = async () => {
    setCancelling(true);
    try {
      const result = await ghidraAnalysis.cancel();
      if (!result.cancelled) setCancelling(false);
    } catch (cause) {
      setCancelling(false);
      setRunError(messageOf(cause));
    }
  };

  const applyFid = async () => {
    setFidBusy(true);
    setFidError(null);
    setFid(null);
    try {
      const result = await ghidraAnalysis.fid();
      setFid(result);
      if (result.renamed > 0) {
        onChanged();
        onRunFinished();
      }
    } catch (cause) {
      setFidError(messageOf(cause));
    } finally {
      setFidBusy(false);
    }
  };

  const applyDebugInfo = async () => {
    if (!debugFile) return;
    setDebugBusy(true);
    setDebugError(null);
    setDebugResult(null);
    try {
      const result = await ghidraAnalysis.debugInfo(projectId, debugFile);
      setDebugResult(result);
      onChanged();
      onRunFinished();
    } catch (cause) {
      setDebugError(cause instanceof AnalysisApiError ? cause.message : messageOf(cause));
    } finally {
      setDebugBusy(false);
    }
  };

  const found = (result: NonNullable<AnalysisStatus["result"]>) =>
    `${plural(result.functionsAfter, "function")} found (${result.functionsBefore} before)`;

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto overscroll-contain p-3" data-analyzers-tab="">
      {can("options") ? (
        <section aria-label="Program analyzers" className="flex flex-col gap-2">
          {list ? (
            <AnalyzerList analyzers={list} isChecked={checked} onToggle={toggle} disabled={busy || saving} maxHeightClass="max-h-[280px]" />
          ) : loadError ? (
            <p role="alert" className={`m-0 ${SMALL} text-danger`}>
              {loadError}
            </p>
          ) : (
            <p className={`m-0 ${SMALL} text-t2`}>Loading analyzers…</p>
          )}
          {can("set-options") ? (
            <div className="flex items-center gap-2">
              <button type="button" className={SAVE_CLASS} disabled={!dirty || saving || busy} onClick={() => void save()}>
                {saving ? "Saving…" : "Save options"}
              </button>
              {saveNote ? (
                <span role={saveNote.ok ? "status" : "alert"} className={`${TINY} ${saveNote.ok ? "text-mint" : "text-danger"}`}>
                  {saveNote.text}
                </span>
              ) : dirty ? (
                <span className={`${TINY} text-t2`}>Unsaved changes are not used by the next run until you save them.</span>
              ) : null}
            </div>
          ) : null}
        </section>
      ) : null}

      {can("run") ? (
        <section aria-label="Run analysis" className="flex flex-col gap-2 border-t border-border pt-3">
          <div className="grid grid-cols-2 gap-2">
            <label className="flex flex-col gap-1">
              <span className={`${SMALL} text-t2`}>Start address (optional)</span>
              <input
                type="text"
                aria-label="Start address"
                aria-invalid={rangeError !== null}
                autoComplete="off"
                spellCheck={false}
                placeholder="0x401000"
                value={start}
                disabled={busy}
                onChange={(event) => setStart(event.target.value)}
                className={FIELD}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className={`${SMALL} text-t2`}>End address (optional)</span>
              <input
                type="text"
                aria-label="End address"
                aria-invalid={rangeError !== null}
                autoComplete="off"
                spellCheck={false}
                placeholder="0x401fff"
                value={end}
                disabled={busy}
                onChange={(event) => setEnd(event.target.value)}
                className={FIELD}
              />
            </label>
          </div>
          {rangeError ? (
            <p role="alert" className={`m-0 ${SMALL} text-danger`}>
              {rangeError}
            </p>
          ) : null}
          <label className={`flex cursor-pointer items-center gap-2 ${SMALL} text-t2`}>
            <input
              type="checkbox"
              aria-label="Selected analyzers only"
              checked={selectedOnly}
              disabled={busy}
              onChange={(event) => setSelectedOnly(event.target.checked)}
              className="h-3 w-3 accent-[var(--color-uv-solid)]"
            />
            Selected analyzers only
          </label>
          {selectionEmpty ? <p className={`m-0 ${TINY} text-t2`}>Select at least one analyzer.</p> : null}
          <div className="flex items-center gap-2">
            <button type="button" className={SAVE_CLASS} disabled={!canRun} onClick={() => void run()}>
              {starting ? "Starting…" : "Run analysis"}
            </button>
            {busy && can("cancel") ? (
              <button type="button" className={SECONDARY_CLASS} disabled={cancelling} onClick={() => void cancel()}>
                Cancel
              </button>
            ) : null}
          </div>
          {runError ? (
            <p role="alert" className={`m-0 ${SMALL} text-danger`}>
              {runError}
            </p>
          ) : null}

          {status && status.state !== "idle" ? (
            <div data-analysis-state={status.state} className="flex flex-col gap-1.5 rounded-md border border-border bg-well px-3 py-2">
              {busy ? (
                <>
                  <div
                    role="progressbar"
                    aria-label="Analysis progress"
                    aria-valuetext={status.message}
                    className="h-1.5 w-full overflow-hidden rounded-full border border-border bg-island"
                  >
                    <div className="h-full w-full rounded-full bg-uv-solid motion-safe:animate-pulse" />
                  </div>
                  <p role="status" className={`m-0 ${SMALL} text-t1`}>
                    {cancelling ? "Cancelling…" : status.message}
                  </p>
                  {status.task ? (
                    <p className={`m-0 ${TINY} text-t2`}>
                      Current task: <span className="font-mono text-t1">{status.task}</span>
                    </p>
                  ) : null}
                  <p className={`m-0 font-mono ${TINY} text-t2`}>{formatDuration(status.elapsedMs)}</p>
                </>
              ) : status.state === "failed" ? (
                <p role="alert" className={`m-0 ${SMALL} text-danger`}>
                  {status.error ?? "The analysis failed."}
                </p>
              ) : (
                <>
                  <p role="status" className={`m-0 ${SMALL} text-t1`}>
                    {status.state === "cancelled" ? "Analysis cancelled." : "Analysis finished."}
                  </p>
                  {status.result ? <p className={`m-0 ${SMALL} text-t2`}>{found(status.result)}</p> : null}
                </>
              )}
            </div>
          ) : null}
        </section>
      ) : null}

      {can("fid") ? (
        <section aria-label="Function ID" className="flex flex-col gap-2 border-t border-border pt-3">
          <h3 className={`m-0 ${SMALL} font-semibold text-t1`}>Function ID</h3>
          <p className={`m-0 ${TINY} leading-[1.4] text-t2`}>Names library functions by matching them against the function ID databases.</p>
          <div>
            <button type="button" className={SECONDARY_CLASS} disabled={busy || fidBusy} onClick={() => void applyFid()}>
              {fidBusy ? "Applying…" : "Apply function ID"}
            </button>
          </div>
          {fidError ? (
            <p role="alert" className={`m-0 ${SMALL} text-danger`}>
              {fidError}
            </p>
          ) : null}
          {fid ? (
            <div data-fid-result="" className="flex flex-col gap-1">
              <p role="status" className={`m-0 ${SMALL} text-t1`}>
                {fid.renamed > 0 ? `${plural(fid.renamed, "function")} renamed` : (fid.message ?? "No function was renamed")}
              </p>
              {fid.renamed > 0 && fid.functions.length > 0 ? (
                <ul className="m-0 flex list-none flex-col p-0">
                  {fid.functions.slice(0, FID_PREVIEW).map((entry) => (
                    <li key={`${entry.address}:${entry.after}`}>
                      <button
                        type="button"
                        onClick={() => onGotoAddress?.(entry.address)}
                        title={`Go to ${entry.address}`}
                        className={`w-full truncate rounded-sm px-1 py-0.5 text-left font-mono ${TINY} text-t2 hover:bg-island-head hover:text-t1`}
                      >
                        {entry.before} → {entry.after}
                      </button>
                    </li>
                  ))}
                </ul>
              ) : null}
              {fid.renamed > FID_PREVIEW ? <p className={`m-0 ${TINY} text-t2`}>and {fid.renamed - FID_PREVIEW} more</p> : null}
            </div>
          ) : null}
        </section>
      ) : null}

      {can("debug-info") ? (
        <section aria-label="Debug info" className="flex flex-col gap-2 border-t border-border pt-3">
          <h3 className={`m-0 ${SMALL} font-semibold text-t1`}>Debug info</h3>
          <p className={`m-0 ${TINY} leading-[1.4] text-t2`}>
            Load a separate DWARF symbols file (.debug) to get real function names, parameters and types. PDB is not supported yet.
          </p>
          <div className="flex items-center gap-2">
            <input
              ref={debugInput}
              type="file"
              aria-label="Debug file"
              disabled={busy || debugBusy}
              onChange={(event) => {
                setDebugFile(event.target.files?.[0] ?? null);
                setDebugResult(null);
                setDebugError(null);
              }}
              className={`min-w-0 flex-1 ${TINY} text-t2 file:mr-2 file:h-[26px] file:rounded-md file:border file:border-border file:bg-elevated file:px-2.5 file:text-t2`}
            />
            <button type="button" className={SECONDARY_CLASS} disabled={!debugFile || busy || debugBusy} onClick={() => void applyDebugInfo()}>
              {debugBusy ? "Applying…" : "Apply debug info"}
            </button>
          </div>
          {debugError ? (
            <p role="alert" className={`m-0 ${SMALL} text-danger`}>
              {debugError}
            </p>
          ) : null}
          {debugResult ? (
            <p role="status" className={`m-0 ${SMALL} text-t1`}>
              Applied {plural(debugResult.applied.functions, "function")} and {plural(debugResult.applied.types, "type")}
            </p>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}
