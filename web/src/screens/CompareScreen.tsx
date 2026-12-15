/**
 * Écran Compare (Ghidra, G14, `design/ultraviolet/version-diff/SPEC.md` et `docs/CONTRACT-diff.md`) :
 * conteneur plein-écran de trois îlots — contrôles (projets, filtre, transfert), tableau des correspondances,
 * C côte à côte. La comparaison est asynchrone : `POST /diff` puis un sondage de `GET /diff/<id>` toutes les
 * secondes, arrêté au démontage, à l'annulation et à la fin. Rendu dans `document.body` (portail) : l'écran
 * couvre l'accueil ou le workspace, qui sont rendus inertes pendant son ouverture.
 */
import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { createPortal } from "react-dom";
import { DiffApiError, ghidraDiff, type DiffResult, type DiffWhat, type GhidraDiffApi } from "../api/ghidra-diff";
import { service } from "../api/service";
import type { Project } from "../api/types";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";
import { undoLabel } from "../lib/edit-state";
import { appliedNameChanges, buildRows, countRows, isTransferable, withDestinationNames, rowMatchesQuery, type CompareFilter, type CompareRow } from "../lib/compare-rows";
import { COMPARE_CHECKBOX_CLASS, CompareMatchesTable } from "../components/CompareMatchesTable";
import { CompareSideBySide } from "../components/CompareSideBySide";
import { CANCEL_CLASS, SAVE_CLASS } from "../components/InlineEditor";
import { SECONDARY_CLASS } from "../components/InlineRefPopover";
import { Segmented } from "../components/Segmented";
import { WorkIsland } from "../components/WorkIsland";

/** Intervalle de suivi d'une comparaison en cours. */
export const DIFF_POLL_INTERVAL_MS = 1000;
/** Erreurs réseau consécutives tolérées pendant le suivi avant d'abandonner. */
const MAX_POLL_FAILURES = 3;

export const RUNNING_TEXT =
  "Running Version Tracking (Exact Function Bytes, Instructions, Symbol Name, Function Reference, BSim)… This may take a few minutes.";

const WHAT_ORDER: { id: DiffWhat; label: string }[] = [
  { id: "names", label: "Names" },
  { id: "signatures", label: "Signatures" },
  { id: "comments", label: "Comments" },
  { id: "types", label: "Types" },
];

const SMALL = "text-[calc(12px*var(--uv-ui-scale))]";
const FIELD = `h-[26px] min-w-[140px] max-w-[260px] rounded-md border border-border bg-well px-2 font-mono ${SMALL} text-t1 focus:border-horizon-glow focus:outline-none disabled:opacity-50`;

/** « names », « names and comments », « names, comments and types ». */
export function whatLabel(what: readonly DiffWhat[]): string {
  if (what.length <= 1) return what.join("");
  return `${what.slice(0, -1).join(", ")} and ${what[what.length - 1]}`;
}

const message = (cause: unknown, fallback: string): string => (cause instanceof Error && cause.message ? cause.message : fallback);

/** Dernier transfert annulable depuis l'écran : noms destination avant / après (adresse destination → nom). */
interface TransferHistory {
  ran: Ran;
  before: ReadonlyMap<string, string>;
  after: ReadonlyMap<string, string>;
  state: "applied" | "undone";
}

interface Ran {
  source: { id: string; name: string };
  destination: { id: string; name: string };
}

interface Props {
  onClose: () => void;
  /** Projet proposé en source (celui du workspace ouvert). */
  initialSource?: string;
  /** Capacités du moteur : `diff.apply` accorde le transfert. */
  capabilities?: CapabilityGate;
  /** Appelé après un transfert réussi, avec l'identifiant du projet destination. */
  onApplied?: (destinationId: string) => void;
  api?: GhidraDiffApi;
  /** Intervalle du suivi (tests : plus court). */
  pollIntervalMs?: number;
}

type Phase = "idle" | "running" | "done";

export function CompareScreen({ onClose, initialSource, capabilities = PERMISSIVE_GATE, onApplied, api = ghidraDiff, pollIntervalMs = DIFF_POLL_INTERVAL_MS }: Props) {
  const canApply = capabilities.can("diff", "apply");

  const [projects, setProjects] = useState<Project[] | null>(null);
  const [sourceId, setSourceId] = useState("");
  const [destinationId, setDestinationId] = useState("");
  const [phase, setPhase] = useState<Phase>("idle");
  const [diffId, setDiffId] = useState<string | null>(null);
  const [progress, setProgress] = useState<{ step?: string; stepIndex?: number; steps?: number } | null>(null);
  const [ran, setRan] = useState<Ran | null>(null);
  const [result, setResult] = useState<DiffResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [filter, setFilter] = useState<CompareFilter>("all");
  const [query, setQuery] = useState("");
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set());
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [what, setWhat] = useState<Record<DiffWhat, boolean>>({ names: true, signatures: false, comments: false, types: false });
  const [applying, setApplying] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [transfer, setTransfer] = useState<TransferHistory | null>(null);

  const shell = useRef<HTMLDivElement | null>(null);
  const filterInput = useRef<HTMLInputElement | null>(null);
  const alive = useRef(true);
  /** Jeton de la demande en cours : une annulation avant la réponse du `POST` le rend caduc. */
  const startToken = useRef(0);
  const diffIdRef = useRef<string | null>(null);
  diffIdRef.current = diffId;
  const queryRef = useRef(query);
  queryRef.current = query;
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  // projets prêts ; fermer l'écran pendant une analyse l'annule (un seul run à la fois côté service)
  useEffect(() => {
    alive.current = true;
    const controller = new AbortController();
    service
      .listProjects(controller.signal)
      .then((list) => {
        if (controller.signal.aborted) return;
        const ready = list.filter((project) => project.status === "ready");
        setProjects(ready);
        const first = ready.find((project) => project.id === initialSource) ?? ready[0];
        setSourceId(first?.id ?? "");
        setDestinationId(ready.find((project) => project.id !== first?.id)?.id ?? "");
      })
      .catch((cause: unknown) => {
        if (!controller.signal.aborted) setError(message(cause, "Could not load the projects."));
      });
    return () => {
      alive.current = false;
      controller.abort();
      startToken.current += 1;
      if (diffIdRef.current) void api.cancel(diffIdRef.current).catch(() => undefined);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    (shell.current?.querySelector<HTMLElement>("select") ?? shell.current)?.focus();
  }, []);

  // Échap : annule d'abord le filtre actif, sinon ferme (capture : le workspace ne voit pas cette touche)
  useEffect(() => {
    const onKey = (event: globalThis.KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopImmediatePropagation();
      if (queryRef.current !== "" && document.activeElement === filterInput.current) setQuery("");
      else onCloseRef.current();
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, []);

  // suivi de la comparaison : toutes les secondes, jusqu'à la fin, l'annulation ou le démontage
  useEffect(() => {
    if (!diffId) return;
    let stopped = false;
    let failures = 0;
    let timer = 0;
    const controller = new AbortController();

    const finish = (run: Awaited<ReturnType<GhidraDiffApi["get"]>>) => {
      setDiffId(null);
      if (run.status === "done") {
        const next = run.result ?? { matches: [], unmatched: [] };
        const rows = buildRows(next);
        setResult(next);
        setChecked(new Set(rows.filter((row) => row.status === "changed").map((row) => row.key)));
        setSelectedKey((rows.find((row) => row.status === "changed") ?? rows[0])?.key ?? null);
        setRefreshKey((key) => key + 1);
        setPhase("done");
      } else {
        if (run.status === "failed") setError(run.error?.message ?? "Comparison failed.");
        setPhase("idle");
      }
    };

    const tick = async () => {
      try {
        const run = await api.get(diffId, controller.signal);
        if (stopped) return;
        if (run.status !== "running") {
          finish(run);
          return;
        }
        failures = 0;
        setProgress({ step: run.step, stepIndex: run.stepIndex, steps: run.steps });
      } catch (cause) {
        if (stopped) return;
        failures += 1;
        if (cause instanceof DiffApiError || failures >= MAX_POLL_FAILURES) {
          setDiffId(null);
          setPhase("idle");
          setError(message(cause, "Comparison failed."));
          return;
        }
      }
      timer = window.setTimeout(() => void tick(), pollIntervalMs);
    };
    timer = window.setTimeout(() => void tick(), pollIntervalMs);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [diffId, api, pollIntervalMs]);

  const projectName = useCallback((id: string) => projects?.find((project) => project.id === id)?.name ?? id, [projects]);

  const start = useCallback(async () => {
    if (phase === "running" || !sourceId || !destinationId) return;
    const token = ++startToken.current;
    setError(null);
    setNotice(null);
    setResult(null);
    setProgress(null);
    setChecked(new Set());
    setSelectedKey(null);
    setRan({ source: { id: sourceId, name: projectName(sourceId) }, destination: { id: destinationId, name: projectName(destinationId) } });
    setPhase("running");
    try {
      const started = await api.start(sourceId, destinationId);
      if (!alive.current) return;
      if (token !== startToken.current) {
        // annulée avant la réponse : on arrête le run qui vient de partir
        void api.cancel(started.diffId).catch(() => undefined);
        return;
      }
      setDiffId(started.diffId);
    } catch (cause) {
      if (!alive.current || token !== startToken.current) return;
      setPhase("idle");
      setError(message(cause, "Comparison failed."));
    }
  }, [api, destinationId, phase, projectName, sourceId]);

  const cancel = useCallback(async () => {
    const id = diffIdRef.current;
    if (!id) {
      // le POST n'a pas encore répondu : sa réponse sera ignorée (et le run arrêté)
      startToken.current += 1;
      setPhase("idle");
      return;
    }
    try {
      const { cancelled } = await api.cancel(id);
      // `false` : déjà fini, le suivi en cours rapporte le résultat
      if (!alive.current || !cancelled) return;
      setDiffId(null);
      setPhase("idle");
    } catch (cause) {
      if (alive.current) setError(message(cause, "Could not cancel the comparison."));
    }
  }, [api]);

  const rows = useMemo(() => buildRows(result), [result]);
  const counts = useMemo(() => countRows(rows), [rows]);
  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return rows.filter((row) => (filter === "all" || row.status === filter) && rowMatchesQuery(row, needle));
  }, [rows, filter, query]);
  const current = visible.find((row) => row.key === selectedKey) ?? visible[0] ?? null;

  const transferable = useMemo(() => rows.filter((row) => isTransferable(row) && checked.has(row.key)), [rows, checked]);
  const selectedWhat = WHAT_ORDER.filter((entry) => what[entry.id]).map((entry) => entry.id);
  const namesOnly = selectedWhat.length === 1 && selectedWhat[0] === "names";

  const toggle = useCallback((key: string) => {
    setChecked((previous) => {
      const next = new Set(previous);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  }, []);

  /**
   * Annuler / rétablir le transfert depuis l'écran : le journal du service est celui du projet **actif** ; le bouton
   * n'est donc proposé que si la tête de l'historique est bien « Applied … from <source> » (`GET /api/uv/edits`).
   */
  const armHistory = async (target: Ran, wrote: boolean, changes: ReadonlyMap<string, string> | null, sent: readonly CompareRow[]) => {
    setTransfer(null);
    if (!wrote) return;
    try {
      const head = undoLabel(await service.getEdits());
      if (!alive.current || !head || !head.startsWith("Applied ") || !head.endsWith(` from ${target.source.name}`)) return;
      const before = new Map<string, string>();
      for (const row of sent) {
        const next = row.destinationAddress ? changes?.get(row.destinationAddress) : undefined;
        if (next !== undefined && row.destinationAddress && row.destinationName) before.set(row.destinationAddress, row.destinationName);
      }
      setTransfer({ ran: target, after: changes ?? new Map(), before, state: "applied" });
    } catch {
      // historique illisible : pas de bouton, le transfert reste annulable depuis le workspace
    }
  };

  /** Undo / Redo du transfert ; le tableau reprend l'ancien (ou le nouveau) nom sans relancer la comparaison. */
  const stepTransfer = async (direction: "undo" | "redo") => {
    if (!transfer || transfer.ran !== ran || applying) return;
    setApplying(true);
    setError(null);
    try {
      if (direction === "undo") await service.undoEdit();
      else await service.redoEdit();
      if (!alive.current) return;
      const names = direction === "undo" ? transfer.before : transfer.after;
      setResult((previous) => (previous ? withDestinationNames(previous, names) : previous));
      setTransfer({ ...transfer, state: direction === "undo" ? "undone" : "applied" });
      setNotice(direction === "undo" ? `Undid the transfer to ${transfer.ran.destination.name}.` : `Redid the transfer to ${transfer.ran.destination.name}.`);
      setRefreshKey((key) => key + 1);
      onApplied?.(transfer.ran.destination.id);
    } catch (cause) {
      if (alive.current) setError(message(cause, direction === "undo" ? "Could not undo the transfer." : "Could not redo the transfer."));
    } finally {
      if (alive.current) setApplying(false);
    }
  };

  const apply = async () => {
    if (!ran || applying || transferable.length === 0 || selectedWhat.length === 0) return;
    setApplying(true);
    setError(null);
    setNotice(null);
    try {
      const response = await api.apply({
        source: ran.source.id,
        destination: ran.destination.id,
        matches: transferable.map((row) => ({ sourceAddress: row.sourceAddress as string, destinationAddress: row.destinationAddress as string })),
        what: selectedWhat,
      });
      if (!alive.current) return;
      let changes: Map<string, string> | null = null;
      let text = `Applied ${whatLabel(selectedWhat)} for ${response.applied} match(es) to ${ran.destination.name}.`;
      if (selectedWhat.includes("names")) {
        // le tableau montre les noms destination appliqués, sans relancer la comparaison
        changes = appliedNameChanges(transferable, response);
        const applied = changes;
        if (applied) setResult((previous) => (previous ? withDestinationNames(previous, applied) : previous));
        else text += " The table may still show the previous names; compare again to refresh it.";
      }
      setNotice(text);
      setRefreshKey((key) => key + 1);
      onApplied?.(ran.destination.id);
      void armHistory(ran, response.applied > 0, changes, transferable);
    } catch (cause) {
      if (alive.current) setError(message(cause, "Could not apply the changes."));
    } finally {
      if (alive.current) setApplying(false);
    }
  };

  const running = phase === "running";
  const onSelectKey = (event: KeyboardEvent<HTMLSelectElement>) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    void start();
  };

  const emptyText =
    phase !== "done" || !ran
      ? null
      : rows.length === 0
        ? `No matches found between ${ran.source.name} and ${ran.destination.name}.`
        : visible.length === 0
          ? "No functions match the current filter."
          : null;

  const pairLabel = current ? `${current.sourceName ?? "—"} <-> ${current.destinationName ?? "—"}` : undefined;
  const projectOptions = (projects ?? []).map((project) => (
    <option key={project.id} value={project.id}>
      {project.name}
    </option>
  ));
  const progressText =
    progress?.step === undefined
      ? null
      : progress.stepIndex !== undefined && progress.steps !== undefined
        ? `Step ${progress.stepIndex} of ${progress.steps}: ${progress.step}`
        : progress.step;

  const fallbackSource = { id: sourceId, name: ran?.source.name ?? projectName(sourceId) };
  const fallbackDestination = { id: destinationId, name: ran?.destination.name ?? projectName(destinationId) };

  // le fond (accueil ou workspace) ne reçoit plus ni focus ni clavier tant que l'écran est ouvert
  useEffect(() => {
    const root = document.getElementById("root");
    root?.setAttribute("inert", "");
    return () => root?.removeAttribute("inert");
  }, []);

  return createPortal(
    <div
      ref={shell}
      role="dialog"
      aria-label="Compare"
      data-compare-shell=""
      tabIndex={-1}
      // les touches de l'écran ne remontent ni au workspace ni à l'accueil (Ctrl+P, lettres de l'ASM…)
      onKeyDown={(event) => event.stopPropagation()}
      className="fixed inset-0 z-50 bg-night-violet text-t1 outline-none"
    >
      <div className="flex h-full min-h-0 flex-col gap-(--uv-gutter) p-3">
        {/* 1. Îlot de contrôle */}
        <section aria-label="Compare controls" className="uv-island shrink-0">
          <div className="uv-island-head">
            <h2 className="m-0 text-[calc(12px*var(--uv-ui-scale))] font-semibold text-t1">Compare</h2>
            <button type="button" onClick={onClose} className={CANCEL_CLASS}>
              Close
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-2.5 border-b border-border px-3.5 py-2.5">
            <div className={`flex items-center gap-2 ${SMALL} text-t2`}>
              <span aria-hidden="true">Source</span>
              <select aria-label="Source" value={sourceId} disabled={running} onChange={(event) => setSourceId(event.target.value)} onKeyDown={onSelectKey} className={FIELD}>
                {projectOptions}
              </select>
            </div>
            <button
              type="button"
              disabled={running}
              onClick={() => {
                setSourceId(destinationId);
                setDestinationId(sourceId);
              }}
              className={SECONDARY_CLASS}
            >
              Swap
            </button>
            <div className={`flex items-center gap-2 ${SMALL} text-t2`}>
              <span aria-hidden="true">Destination</span>
              <select aria-label="Destination" value={destinationId} disabled={running} onChange={(event) => setDestinationId(event.target.value)} onKeyDown={onSelectKey} className={FIELD}>
                {projectOptions}
              </select>
            </div>
            <button type="button" disabled={running || !sourceId || !destinationId} onClick={() => void start()} className={SAVE_CLASS}>
              Compare
            </button>
            {running ? (
              <button type="button" onClick={() => void cancel()} className={CANCEL_CLASS}>
                Cancel
              </button>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 bg-island-head px-3.5 py-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <Segmented
                size="sm"
                label="Status filter"
                disabled={running}
                segments={[
                  { id: "all", label: `All (${counts.all})`, pressed: filter === "all", onClick: () => setFilter("all") },
                  { id: "changed", label: `Changed (${counts.changed})`, pressed: filter === "changed", onClick: () => setFilter("changed") },
                  { id: "identical", label: `Identical (${counts.identical})`, pressed: filter === "identical", onClick: () => setFilter("identical") },
                  { id: "unmatched", label: `Unmatched (${counts.unmatched})`, pressed: filter === "unmatched", onClick: () => setFilter("unmatched") },
                ]}
              />
              <input
                ref={filterInput}
                type="search"
                autoComplete="off"
                aria-label="Filter functions"
                placeholder="Filter functions…"
                disabled={running}
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                className={`h-[26px] w-[180px] rounded-md border border-border bg-well px-2 ${SMALL} text-t1 placeholder:text-t3 focus:border-horizon-glow focus:outline-none disabled:opacity-50`}
              />
            </div>
            {canApply ? (
              <div className="flex flex-wrap items-center gap-3">
                <div role="group" aria-label="What to transfer" className="flex items-center gap-3">
                  {WHAT_ORDER.map((entry) => (
                    <label key={entry.id} className={`flex items-center gap-1.5 ${SMALL} text-t2`}>
                      <input
                        type="checkbox"
                        checked={what[entry.id]}
                        disabled={running || applying}
                        onChange={() => setWhat((previous) => ({ ...previous, [entry.id]: !previous[entry.id] }))}
                        className={COMPARE_CHECKBOX_CLASS}
                      />
                      {entry.label}
                    </label>
                  ))}
                </div>
                <button
                  type="button"
                  disabled={running || applying || phase !== "done" || transferable.length === 0 || selectedWhat.length === 0}
                  onClick={() => void apply()}
                  className={SAVE_CLASS}
                >
                  {namesOnly ? "Apply names" : "Apply selected"}
                </button>
              </div>
            ) : null}
          </div>
          {running ? (
            <div role="status" className={`border-t border-border px-3.5 py-2 ${SMALL} text-amber`}>
              <p className="m-0">{RUNNING_TEXT}</p>
              {progressText ? <p className="m-0 mt-0.5">{progressText}</p> : null}
            </div>
          ) : null}
          {error ? (
            <p role="alert" className={`m-2 rounded-md border border-danger-line bg-danger-tint/16 px-3 py-2 ${SMALL} text-danger`}>
              {error}
            </p>
          ) : null}
          {notice ? (
            <div className="flex items-center gap-3 border-t border-border px-3.5 py-2">
              <p role="status" className={`m-0 ${SMALL} text-mint`}>
                {notice}
              </p>
              {transfer && transfer.ran === ran ? (
                <button type="button" disabled={applying} onClick={() => void stepTransfer(transfer.state === "applied" ? "undo" : "redo")} className={CANCEL_CLASS}>
                  {transfer.state === "applied" ? "Undo transfer" : "Redo transfer"}
                </button>
              ) : null}
            </div>
          ) : null}
        </section>

        {/* 2. Tableau des correspondances */}
        <WorkIsland
          title="Matches"
          meta={`${visible.length} of ${rows.length} entries${canApply ? ` · ${transferable.length} selected for transfer` : ""}`}
          className="min-h-[140px]"
        >
          <CompareMatchesTable
            rows={visible}
            selectedKey={current?.key ?? null}
            checked={checked}
            canTransfer={canApply}
            pending={running}
            empty={emptyText}
            onSelect={setSelectedKey}
            onToggle={toggle}
          />
        </WorkIsland>

        {/* 3. C côte à côte */}
        <WorkIsland title="Decompiled C" meta={pairLabel} className="min-h-[160px]">
          <CompareSideBySide
            row={current}
            source={ran?.source ?? fallbackSource}
            destination={ran?.destination ?? fallbackDestination}
            pending={running}
            refreshKey={refreshKey}
            api={api}
          />
        </WorkIsland>
      </div>
    </div>,
    document.body,
  );
}
