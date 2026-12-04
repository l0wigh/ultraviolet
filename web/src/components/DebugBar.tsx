/**
 * Barre de commandes du mode Debug, visible seulement pendant une session.
 * Chaque bouton rappelle la touche du contrat (info-bulle) et porte un
 * `aria-label` stable pour la vérification Playwright.
 */
import type { EmuState } from "../lib/emu-api";

interface Props {
  state: EmuState | null;
  canStepBack?: boolean;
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
        title="Step back (Shift+F7)"
        className={BUTTON}
        onClick={onStepBack}
        disabled={!canStepBack || finished}
        data-step-back-disabled={!canStepBack}
      >
        ↩
      </button>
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
      <span className="ml-auto shrink-0 text-dim-fog">
        {state ? `${state.steps} steps` : ""}
      </span>
    </div>
  );
}
