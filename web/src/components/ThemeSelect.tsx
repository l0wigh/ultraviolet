import { useEffect, useState } from "react";
import {
  applyTheme,
  readThemeChoice,
  resolveTheme,
  setThemeChoice,
  watchSystemTheme,
  type ThemeChoice,
} from "../lib/theme";

/**
 * Sélecteur de thème : System / Light / Dark.
 *
 * Le choix est mémorisé (`uv.theme`) et appliqué tout de suite sur `<html>`.
 * Tant qu'il vaut `system`, on suit `prefers-color-scheme` en direct.
 */
export function ThemeSelect({ className = "" }: { className?: string }) {
  const [choice, setChoice] = useState<ThemeChoice>(() => readThemeChoice());

  // suit le système tant que le choix est « system »
  useEffect(() => {
    if (choice !== "system") return;
    return watchSystemTheme((theme) => applyTheme(theme));
  }, [choice]);

  return (
    <label className={["flex items-center gap-1", className].join(" ").trim()}>
      <span className="sr-only">Theme</span>
      <select
        aria-label="Theme"
        value={choice}
        onChange={(event) => {
          const next = event.target.value as ThemeChoice;
          setChoice(next);
          setThemeChoice(next);
        }}
        className="cursor-pointer rounded-md border border-border bg-well px-2 py-[2px] text-[calc(11px*var(--uv-ui-scale))] text-t2 transition hover:text-t1 focus-visible:text-t1"
      >
        <option value="system">System</option>
        <option value="light">Light</option>
        <option value="dark">Dark</option>
      </select>
    </label>
  );
}

/** Applique le thème mémorisé (appelé une fois au démarrage). */
export function useInitialTheme(): void {
  useEffect(() => {
    applyTheme(resolveTheme(readThemeChoice()));
  }, []);
}
