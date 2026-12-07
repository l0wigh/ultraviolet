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
  onRestart: () => void;
  onRunTo: () => void;
  /** Commandes encore en file (appuis rapides, touche maintenue). */
  queued?: number;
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

/**
 * Hauteur de clic : ≥ 28 px à 13 px, et suit `--uv-ui-scale` (donc 34 px à 16).
 * Le libellé accompagne l'icône ; sous 1 200 px de large il passe **sous**
 * l'icône au lieu de déborder.
 */
const BUTTON =
  "flex shrink-0 flex-col items-center justify-center gap-[1px] rounded border border-glass-white-10 px-2 text-[calc(10px*var(--uv-ui-scale))] leading-[12px] text-ash-lilac transition hover:text-soft-quartz disabled:opacity-40 disabled:hover:text-ash-lilac";
const BUTTON_STYLE = { minHeight: "calc(28px * var(--uv-ui-scale) / 1.0)", minWidth: "calc(44px * var(--uv-ui-scale) / 1.0)" };
const GROUP = "flex shrink-0 items-stretch gap-1 rounded-md border border-glass-white-10/60 px-1 py-[2px]";

export function DebugBar({
  state,
  canStepBack = false,
  coverageOn = false,
  snapshots = [],
  snapshotsDisabled = false,
  onToggleCoverage,
  onSnapshot,
  onRestore,
  onRestart,
  onRunTo,
  queued = 0,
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
  return (
    <div
      data-debug-bar
      role="toolbar"
      aria-label="Debug controls"
      className="flex min-w-0 shrink-0 flex-nowrap items-center gap-2 overflow-x-hidden border-b border-glass-white-10 bg-glass-white-02 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))]"
    >
      <span className={GROUP} role="group" aria-label="Execution">
        <button type="button" aria-label="Debug continue" title="Continue (F9)" className={BUTTON} style={BUTTON_STYLE} onClick={onContinue} disabled={status === "running" || finished}>
          <span aria-hidden="true">▶</span>
          <span className="hidden min-[1400px]:inline">Continue</span>
        </button>
        <button type="button" aria-label="Debug pause" title="Pause" className={BUTTON} style={BUTTON_STYLE} onClick={onPause} disabled={status !== "running"}>
          <span aria-hidden="true">⏸</span>
          <span className="hidden min-[1400px]:inline">Pause</span>
        </button>
      </span>

      <span className={GROUP} role="group" aria-label="Stepping">
        <button type="button" aria-label="Debug step into" title="Step into (F7)" className={BUTTON} style={BUTTON_STYLE} onClick={onStep} disabled={finished}>
          <span aria-hidden="true">⤵</span>
          <span className="hidden min-[1400px]:inline">Step into</span>
        </button>
        <button type="button" aria-label="Debug step over" title="Step over (F8)" className={BUTTON} style={BUTTON_STYLE} onClick={onStepOver} disabled={finished}>
          <span aria-hidden="true">⤼</span>
          <span className="hidden min-[1400px]:inline">Step over</span>
        </button>
        <button type="button" aria-label="Debug step out" title="Step out (⇧F8)" className={BUTTON} style={BUTTON_STYLE} onClick={onStepOut} disabled={finished}>
          <span aria-hidden="true">⤴</span>
          <span className="hidden min-[1400px]:inline">Step out</span>
        </button>
        <button type="button" aria-label="Debug run to cursor" title="Run to cursor (F4)" className={BUTTON} style={BUTTON_STYLE} onClick={onRunTo}>
          <span aria-hidden="true">⇥</span>
          <span className="hidden min-[1400px]:inline">Run to cursor</span>
        </button>
      <button
        type="button"
        aria-label="Debug step back"
        title="Step back (Shift+F7) — after a Continue, the journal holds one entry per basic block"
        className={BUTTON}
        style={BUTTON_STYLE}
        onClick={onStepBack}
        disabled={!canStepBack || finished}
        data-step-back-disabled={!canStepBack || finished}
      >
        <span aria-hidden="true">↩</span>
        <span className="hidden min-[1400px]:inline">Step back</span>
      </button>
      </span>

      <span className={GROUP} role="group" aria-label="Session">
        <button type="button" aria-label="Debug restart" title="Restart (Ctrl+Shift+F5)" className={BUTTON} style={BUTTON_STYLE} onClick={onRestart}>
          <span aria-hidden="true">⟲</span>
          <span className="hidden min-[1400px]:inline">Restart</span>
        </button>
        <button type="button" aria-label="Debug stop" title="Stop (⇧F5)" className={BUTTON} style={BUTTON_STYLE} onClick={onStop}>
          <span aria-hidden="true">⏹</span>
          <span className="hidden min-[1400px]:inline">Stop</span>
        </button>
        <button
        type="button"
        aria-label={drawerOpen ? "Close debug drawer" : "Open debug drawer"}
        aria-pressed={drawerOpen}
        className={BUTTON}
        style={BUTTON_STYLE}
        onClick={onOpenDrawer}
      >
        <span aria-hidden="true">▤</span>
        <span>Panels</span>
      </button>
      </span>
      <button
        type="button"
        aria-label="Toggle coverage"
        aria-pressed={coverageOn}
        title="Execution coverage (one address per basic block)"
        className={`${BUTTON} ${coverageOn ? "border-emu-cov/60 text-emu-cov" : ""}`}
        onClick={onToggleCoverage}
      >
        <span aria-hidden="true">◍</span>
        {/* libellé compacté sous 1500 px : le statut garde sa place */}
        <span className="hidden min-[1500px]:inline">Coverage</span>
      </button>

      <span className="flex shrink-0 items-center gap-1">
        <input
          autoComplete="off"
          aria-label="Snapshot name"
          placeholder="snapshot…"
          className="w-16 rounded border border-glass-white-10 bg-glass-white-04 px-2 py-[1px] text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz"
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
          <span aria-hidden="true">◉</span>
          <span className="hidden min-[1500px]:inline">Snapshot</span>
        </button>
        <select
          aria-label="Restore snapshot"
          title={snapshotsDisabled ? "Snapshots are not available for a PE image" : "Restore a snapshot"}
          className="w-[10ch] shrink-0 rounded border border-glass-white-10 bg-glass-white-04 px-1 py-[1px] text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz disabled:opacity-40"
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



      {/*
        Zone d'état, **après** tous les boutons : chaque valeur variable a une
        largeur réservée (`ch`) et des chiffres tabulaires, sinon « ↩ 9 » → « ↩ 10 »
        ou « 91976 steps » → « 92000 steps » décalaient les boutons suivants.
      */}
      <span className="ml-auto flex min-w-0 shrink items-center gap-2" data-debug-variable-zone>
        {/* compteurs d'abord : ils gardent leur largeur et ne sont jamais coupés */}
        <span
          data-history-depth
          title="Undo depth — one entry per basic block after a Continue"
          className="uv-code w-[9ch] shrink-0 text-right tabular-nums text-dim-fog"
        >
          ↩ {state?.historyDepth ?? 0}
        </span>
        <span data-return-value className="uv-code hidden w-[18ch] shrink-0 truncate text-emu-pc min-[1280px]:inline-block">
          {state?.returnValue ? `return ${state.returnValue}` : ""}
        </span>
        <span className="uv-code w-[13ch] shrink-0 text-right tabular-nums text-dim-fog">
          {state ? `${state.steps} steps` : ""}
        </span>
        {/* le statut vient en dernier : il a une largeur minimale lisible puis se
            tronque, donc il ne peut jamais pousser ni couper les compteurs */}
        <span
          data-debug-status
          title={state ? `${state.status}${state.reason ? ` — ${state.reason}` : ""}${state.pc ? ` @ ${state.pc}` : ""}` : "idle"}
          className="uv-code w-[34ch] min-w-[16ch] shrink basis-[34ch] truncate tabular-nums text-emu-pc"
        >
          {state
            ? `${state.status}${state.reason ? ` — ${state.reason}` : ""}${state.pc ? ` @ ${state.pc}` : ""}${queued > 0 ? ` · ${queued} queued` : ""}`
            : "idle"}
        </span>
      </span>
    </div>
  );
}
