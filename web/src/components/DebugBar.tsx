/**
 * Barre de commandes du mode Debug, visible seulement pendant une session.
 * Chaque bouton rappelle la touche du contrat (info-bulle) et porte un
 * `aria-label` stable pour la vérification Playwright.
 */
import { useState, type ReactNode } from "react";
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
  "flex shrink-0 flex-col items-center justify-center gap-[1px] rounded-sm px-2 text-[calc(10px*var(--uv-ui-scale))] leading-[12px] text-ash-lilac transition hover:bg-glass-white-10 hover:text-soft-quartz aria-pressed:bg-glass-white-10 disabled:opacity-40 disabled:hover:bg-transparent disabled:hover:text-ash-lilac disabled:aria-pressed:bg-transparent";
const BUTTON_STYLE = { minHeight: "calc(28px * var(--uv-ui-scale) / 1.0)", minWidth: "calc(44px * var(--uv-ui-scale) / 1.0)" };
const GROUP = "flex shrink-0 items-stretch gap-1 rounded-lg border border-glass-white-10/60 px-1 py-[2px]";

/**
 * Icône de commande : SVG 16 px, même facture que la barre du haut. La marge
 * verticale négative garde la hauteur des boutons telle quelle (12 px de ligne
 * utile dans une barre de 28 px).
 */
function Icon({ children, className = "-my-[2px]" }: { children: ReactNode; className?: string }) {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
    >
      {children}
    </svg>
  );
}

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
      className="flex min-w-0 shrink-0 flex-nowrap items-center gap-2 overflow-x-hidden rounded-xl border border-border bg-island px-3 py-1 text-[calc(11px*var(--uv-ui-scale))]"
    >
      <span className={GROUP} role="group" aria-label="Execution">
        <button type="button" aria-label="Debug continue" title="Continue (F9)" className={BUTTON} style={BUTTON_STYLE} onClick={onContinue} disabled={status === "running" || finished}>
          <Icon>
            <path d="M5.5 3.8v8.4L12.5 8z" fill="currentColor" stroke="none" />
          </Icon>
          <span className="hidden min-[1400px]:inline">Continue</span>
        </button>
        <button type="button" aria-label="Debug pause" title="Pause" className={BUTTON} style={BUTTON_STYLE} onClick={onPause} disabled={status !== "running"}>
          <Icon>
            <rect x="4.8" y="3.5" width="2.2" height="9" rx="1" fill="currentColor" stroke="none" />
            <rect x="9" y="3.5" width="2.2" height="9" rx="1" fill="currentColor" stroke="none" />
          </Icon>
          <span className="hidden min-[1400px]:inline">Pause</span>
        </button>
      </span>

      <span className={GROUP} role="group" aria-label="Stepping">
        <button type="button" aria-label="Debug step into" title="Step into (F7)" className={BUTTON} style={BUTTON_STYLE} onClick={onStep} disabled={finished}>
          <Icon>
            <path d="M8 2.5v6.5M5.5 6.5 8 9l2.5-2.5" />
            <circle cx="8" cy="12.5" r="1.6" fill="currentColor" stroke="none" />
          </Icon>
          <span className="hidden min-[1400px]:inline">Step into</span>
        </button>
        <button type="button" aria-label="Debug step over" title="Step over (F8)" className={BUTTON} style={BUTTON_STYLE} onClick={onStepOver} disabled={finished}>
          <Icon>
            <path d="M2.5 10c0-4.1 2.5-6.7 5.5-6.7s5.5 2.6 5.5 6.7" />
            <circle cx="8" cy="11.5" r="1.6" fill="currentColor" stroke="none" />
          </Icon>
          <span className="hidden min-[1400px]:inline">Step over</span>
        </button>
        <button type="button" aria-label="Debug step out" title="Step out (⇧F8)" className={BUTTON} style={BUTTON_STYLE} onClick={onStepOut} disabled={finished}>
          <Icon>
            <path d="M8 13.5V7M5.5 9.5 8 7l2.5 2.5" />
            <circle cx="8" cy="3.5" r="1.6" fill="currentColor" stroke="none" />
          </Icon>
          <span className="hidden min-[1400px]:inline">Step out</span>
        </button>
        <button type="button" aria-label="Debug run to cursor" title="Run to cursor (F4)" className={BUTTON} style={BUTTON_STYLE} onClick={onRunTo}>
          <Icon>
            <path d="M2.5 8H10M7 5l3 3-3 3" />
            <path d="M13.5 3v10" />
          </Icon>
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
        <Icon>
          <path d="M4 6.5h6a3 3 0 1 1 0 6H7.5M4 6.5 6.5 4M4 6.5 6.5 9" />
        </Icon>
        <span className="hidden min-[1400px]:inline">Step back</span>
      </button>
      </span>

      <span className={GROUP} role="group" aria-label="Session">
        <button type="button" aria-label="Debug restart" title="Restart (Ctrl+Shift+F5)" className={BUTTON} style={BUTTON_STYLE} onClick={onRestart}>
          <Icon>
            <path d="M13.2 8a5.2 5.2 0 1 1-1.6-3.8" />
            <path d="M13.2 2.5v3.2h-3.2" />
          </Icon>
          <span className="hidden min-[1400px]:inline">Restart</span>
        </button>
        <button type="button" aria-label="Debug stop" title="Stop (⇧F5)" className={BUTTON} style={BUTTON_STYLE} onClick={onStop}>
          <Icon>
            <rect x="4.5" y="4.5" width="7" height="7" rx="1" fill="currentColor" stroke="none" />
          </Icon>
          <span className="hidden min-[1400px]:inline">Stop</span>
        </button>
        <button
        type="button"
        aria-label={drawerOpen ? "Close debug drawer" : "Open debug drawer"}
        aria-pressed={drawerOpen}
        title="Toggle panels"
        className={BUTTON}
        style={BUTTON_STYLE}
        onClick={onOpenDrawer}
      >
        <Icon>
          <rect x="2.5" y="3.5" width="11" height="9" rx="1.5" />
          <path d="M2.5 9.5h11" />
        </Icon>
      </button>
      </span>
      <button
        type="button"
        aria-label="Toggle coverage"
        aria-pressed={coverageOn}
        title="Execution coverage (one address per basic block)"
        className={`${BUTTON} ${coverageOn ? "text-emu-cov" : ""}`}
        style={BUTTON_STYLE}
        onClick={onToggleCoverage}
      >
        <span className="flex h-3 min-h-0 w-4 shrink-0 items-center justify-center">
          <Icon className="shrink-0">
            <circle cx="8" cy="8" r="5.5" />
            <path d="M8 2.5a5.5 5.5 0 0 1 0 11z" fill="currentColor" stroke="none" />
          </Icon>
        </span>
        {/* libellé compacté sous 1500 px : le statut garde sa place */}
        <span className="hidden min-[1500px]:inline">Coverage</span>
      </button>

      <span className="flex shrink-0 items-center gap-1">
        <input
          autoComplete="off"
          aria-label="Snapshot name"
          placeholder="snapshot…"
          className="w-16 rounded-md border border-glass-white-10 bg-glass-white-04 px-2 py-[1px] text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz"
          value={name}
          disabled={snapshotsDisabled}
          onChange={(event) => setName(event.target.value)}
        />
        <button
          type="button"
          aria-label="Snapshot"
          title={snapshotsDisabled ? "Snapshots are not available for a PE image" : "Save a snapshot"}
          className={`${BUTTON} max-[1499px]:w-[calc(18px+4.84px*var(--uv-ui-scale))]`}
          disabled={snapshotsDisabled || name.trim().length === 0}
          onClick={() => {
            onSnapshot(name.trim());
            setName("");
          }}
        >
          <span className="flex h-3 min-h-0 w-4 shrink-0 items-center justify-center">
            <Icon className="shrink-0">
              <path d="M2.5 5.5h2.2l1-1.5h4.6l1 1.5h2.2v8h-11z" />
              <circle cx="8" cy="9.2" r="2.4" />
            </Icon>
          </span>
          <span className="hidden min-[1500px]:inline">Snapshot</span>
        </button>
        <select
          aria-label="Restore snapshot"
          title={snapshotsDisabled ? "Snapshots are not available for a PE image" : "Restore a snapshot"}
          className="w-[10ch] shrink-0 rounded-md border border-glass-white-10 bg-glass-white-04 px-1 py-[1px] text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz disabled:opacity-40"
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
          <svg width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="inline-block align-[-1px]">
            <path d="M4 6.5h6a3 3 0 1 1 0 6H7.5M4 6.5 6.5 4M4 6.5 6.5 9" />
          </svg>{" "}
          {state?.historyDepth ?? 0}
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
