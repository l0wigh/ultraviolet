/**
 * Barre de commandes du mode Debug, visible seulement pendant une session.
 * Chaque bouton rappelle la touche du contrat (info-bulle) et porte un
 * `aria-label` stable pour la vérification Playwright.
 */
import { useState } from "react";
import type { EmuState } from "../lib/emu-api";

interface Props {
  state: EmuState | null;
  canStepBack?: boolean;
  coverageOn?: boolean;
  snapshots?: string[];
  /** Un PE n'a pas de Qiling derrière : pas d'instantané. */
  snapshotsDisabled?: boolean;
  onToggleCoverage: () => void;
  onSnapshot: (name: string) => void;
  onRestore: (name: string) => void;
  /** Dernière erreur du service : jamais silencieuse. */
  error?: string | null;
  errorCode?: string | null;
  onDismissError?: () => void;
  onContinue: () => void;
  onPause: () => void;
  onStep: () => void;
  onStepOver: () => void;
  onStepOut: () => void;
  onStepBack: () => void;
  onStop: () => void;
  onOpenDrawer: () => void;
  drawerOpen: boolean;
}

const BUTTON =
  "shrink-0 whitespace-nowrap rounded-full border border-glass-white-10 px-2 py-[2px] text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac transition hover:text-soft-quartz disabled:opacity-40";

export function DebugBar({
  state,
  canStepBack = false,
  coverageOn = false,
  snapshots = [],
  snapshotsDisabled = false,
  onToggleCoverage,
  onSnapshot,
  onRestore,
  error = null,
  errorCode = null,
  onDismissError,
  onContinue,
  onPause,
  onStep,
  onStepOver,
  onStepOut,
  onStepBack,
  onStop,
  onOpenDrawer,
  drawerOpen,
}: Props) {
  const status = state?.status ?? "idle";
  /** Session terminée : on relance par la boîte de démarrage, pas par `cont`. */
  const finished = status === "exited" || status === "faulted";
  const [name, setName] = useState("");
  const reason = state?.reason ? ` — ${state.reason}` : "";
  const where = state?.pc ? ` @ ${state.pc}` : "";
  return (
    <div
      data-debug-bar
      role="toolbar"
      aria-label="Debug controls"
      className="flex shrink-0 flex-wrap items-center gap-2 border-b border-glass-white-10 bg-glass-white-02 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))]"
    >
      <span data-debug-status className="uv-code shrink-0 text-emu-pc">
        {status}
        {reason}
        {where}
      </span>
      <button type="button" aria-label="Debug continue" title="Continue (F9)" className={BUTTON} onClick={onContinue} disabled={status === "running" || finished}>
        ▶
      </button>
      <button type="button" aria-label="Debug pause" title="Pause" className={BUTTON} onClick={onPause} disabled={status !== "running"}>
        ⏸
      </button>
      <button type="button" aria-label="Debug step into" title="Step into (F7)" className={BUTTON} onClick={onStep}
        disabled={finished}>
        ⤵
      </button>
      <button type="button" aria-label="Debug step over" title="Step over (F8)" className={BUTTON} onClick={onStepOver}
        disabled={finished}>
        ⤼
      </button>
      <button type="button" aria-label="Debug step out" title="Step out (Shift+F8)" className={BUTTON} onClick={onStepOut}
        disabled={finished}>
        ⤴
      </button>
      <button
        type="button"
        aria-label="Debug step back"
        title="Step back (Shift+F7) — after a Continue, the journal holds one entry per basic block"
        className={BUTTON}
        onClick={onStepBack}
        disabled={!canStepBack || finished}
        data-step-back-disabled={!canStepBack}
      >
        ↩
      </button>
      <span data-history-depth title="Undo depth — one entry per basic block after a Continue" className="uv-code shrink-0 text-dim-fog">
        ↩ {state?.historyDepth ?? 0}
      </span>
      <button type="button" aria-label="Debug stop" title="Stop (Shift+F5)" className={BUTTON} onClick={onStop}>
        ⏹
      </button>
      <button
        type="button"
        aria-label={drawerOpen ? "Close debug drawer" : "Open debug drawer"}
        aria-pressed={drawerOpen}
        className={BUTTON}
        onClick={onOpenDrawer}
      >
        {drawerOpen ? "Hide panels" : "Show panels"}
      </button>
      <button
        type="button"
        aria-label="Toggle coverage"
        aria-pressed={coverageOn}
        title="Execution coverage (one address per basic block)"
        className={`${BUTTON} ${coverageOn ? "border-emu-cov/60 text-emu-cov" : ""}`}
        onClick={onToggleCoverage}
      >
        Coverage
      </button>

      <span className="flex shrink-0 items-center gap-1">
        <input
          aria-label="Snapshot name"
          placeholder="snapshot…"
          className="w-24 rounded border border-glass-white-10 bg-glass-white-04 px-2 py-[1px] text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz"
          value={name}
          disabled={snapshotsDisabled}
          onChange={(event) => setName(event.target.value)}
        />
        <button
          type="button"
          aria-label="Snapshot"
          title={snapshotsDisabled ? "Snapshots are not available for a PE image" : "Save a snapshot"}
          className={BUTTON}
          disabled={snapshotsDisabled || name.trim().length === 0}
          onClick={() => {
            onSnapshot(name.trim());
            setName("");
          }}
        >
          Snapshot
        </button>
        <select
          aria-label="Restore snapshot"
          title={snapshotsDisabled ? "Snapshots are not available for a PE image" : "Restore a snapshot"}
          className="shrink-0 rounded border border-glass-white-10 bg-glass-white-04 px-1 py-[1px] text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz disabled:opacity-40"
          value=""
          disabled={snapshotsDisabled || snapshots.length === 0}
          onChange={(event) => {
            if (event.target.value) onRestore(event.target.value);
          }}
        >
          <option value="">restore…</option>
          {snapshots.map((snapshot) => (
            <option key={snapshot} value={snapshot}>
              {snapshot}
            </option>
          ))}
        </select>
      </span>

      {error ? (
        <span
          data-emu-bar-error={errorCode ?? "error"}
          title={error}
          role="status"
          className="flex min-w-0 shrink items-center gap-1 rounded-full border border-danger-line bg-danger-tint px-2 py-[1px] text-danger"
        >
          <span className="shrink-0 font-semibold">{errorCode ?? "error"}</span>
          <span className="truncate">{error}</span>
          {onDismissError ? (
            <button type="button" aria-label="Dismiss debug error" className="shrink-0 px-1" onClick={onDismissError}>
              ×
            </button>
          ) : null}
        </span>
      ) : null}

      {state?.returnValue ? (
        <span data-return-value className="uv-code shrink-0 rounded-full border border-emu-pc/60 px-2 py-[1px] text-emu-pc">
          return {state.returnValue}
        </span>
      ) : null}

      <span className="ml-auto shrink-0 text-dim-fog">{state ? `${state.steps} steps` : ""}</span>
    </div>
  );
}
