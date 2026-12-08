import { useEffect, useRef, useState } from "react";
import { createBackdropEngine, type BackdropTheme } from "../lib/backdrop-engine";
import { prefersReducedMotion, useBackdropPaused } from "../lib/backdrop-pref";

function currentTheme(): BackdropTheme {
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

/**
 * Fond génératif plein écran, derrière l'application.
 *
 * Animé seulement si : la préférence n'est pas « en pause », le système ne
 * demande pas de mouvement réduit, l'onglet est visible. Sinon une image
 * fixe reste affichée. La boucle est annulée au démontage.
 */
export function GenerativeBackdrop() {
  const canvas = useRef<HTMLCanvasElement | null>(null);
  const [paused] = useBackdropPaused();
  const [running, setRunning] = useState(false);

  useEffect(() => {
    const element = canvas.current;
    if (!element) return;
    const engine = createBackdropEngine(element, currentTheme());
    if (!engine) return;

    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)");
    const sync = () => {
      const animate = !paused && !prefersReducedMotion() && !document.hidden;
      setRunning(animate);
      if (animate) engine.start();
      else {
        engine.stop();
        engine.drawStill();
      }
    };
    sync();

    const onResize = () => engine.resize();
    const observer = new MutationObserver(() => engine.setTheme(currentTheme()));
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    window.addEventListener("resize", onResize);
    document.addEventListener("visibilitychange", sync);
    reduced?.addEventListener?.("change", sync);
    return () => {
      engine.destroy();
      observer.disconnect();
      window.removeEventListener("resize", onResize);
      document.removeEventListener("visibilitychange", sync);
      reduced?.removeEventListener?.("change", sync);
    };
  }, [paused]);

  return (
    <canvas
      ref={canvas}
      data-generative-backdrop=""
      data-running={running ? "true" : "false"}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 block h-full w-full"
    />
  );
}
