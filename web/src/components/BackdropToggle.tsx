import { useBackdropPaused } from "../lib/backdrop-pref";

/**
 * Bouton « fond animé » : met le fond génératif en pause ou le relance. Même
 * préférence (`uv.backdrop`) que celui de l'accueil, donc un seul état partout.
 */
export function BackdropToggle() {
  const [paused, toggle] = useBackdropPaused();
  return (
    <button
      type="button"
      onClick={toggle}
      aria-pressed={!paused}
      aria-label="Animated background"
      title={paused ? "Resume the animated background" : "Pause the animated background"}
      className={[
        "inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md hover:text-t1",
        paused ? "text-t2 hover:bg-elevated" : "bg-elevated text-iris-soft",
      ].join(" ")}
    >
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
        <path d="M1.5 9c2.2-4 4.3-4 6.5 0s4.3 4 6.5 0" strokeLinecap="round" />
        <path d="M1.5 5.5c2.2-3 4.3-3 6.5 0s4.3 3 6.5 0" strokeLinecap="round" opacity="0.6" />
      </svg>
    </button>
  );
}
