/**
 * Thème : System / Light / Dark.
 *
 * Le CSS ne connaît que des tokens (`--color-*`) ; basculer revient à poser
 * `data-theme` sur `<html>`. Ce module ne fait que ça, plus la mémorisation du
 * choix. Le script d'`index.html` applique la même règle **avant le premier
 * rendu** (aucun flash) : les deux doivent rester alignés.
 */

export type ThemeChoice = "system" | "light" | "dark";
export type Theme = "light" | "dark";

/** Clé de mémorisation du choix. */
export const THEME_KEY = "uv.theme";

export const THEME_CHOICES: ThemeChoice[] = ["system", "light", "dark"];

/** `prefers-color-scheme`, avec repli sombre (thème historique de l'appli). */
export function systemTheme(): Theme {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return "dark";
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

/** Choix mémorisé ; `system` par défaut, y compris pour une valeur inconnue. */
export function readThemeChoice(): ThemeChoice {
  try {
    const stored = window.localStorage.getItem(THEME_KEY);
    return stored === "light" || stored === "dark" || stored === "system" ? stored : "system";
  } catch {
    return "system";
  }
}

export function resolveTheme(choice: ThemeChoice): Theme {
  return choice === "system" ? systemTheme() : choice;
}

/** Pose `data-theme` (+ `color-scheme`, pour les contrôles natifs). */
export function applyTheme(theme: Theme, root: HTMLElement = document.documentElement): void {
  root.setAttribute("data-theme", theme);
  root.style.colorScheme = theme;
}

export function storeThemeChoice(choice: ThemeChoice): void {
  try {
    window.localStorage.setItem(THEME_KEY, choice);
  } catch {
    // stockage plein ou bloqué : le thème reste appliqué pour la session
  }
}

/** Mémorise puis applique. */
export function setThemeChoice(choice: ThemeChoice): Theme {
  const theme = resolveTheme(choice);
  storeThemeChoice(choice);
  applyTheme(theme);
  return theme;
}

/**
 * Suit `prefers-color-scheme` tant que le choix est `system`.
 * Retourne la fonction de désabonnement.
 */
export function watchSystemTheme(onChange: (theme: Theme) => void): () => void {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return () => undefined;
  const query = window.matchMedia("(prefers-color-scheme: dark)");
  const listener = (event: MediaQueryListEvent) => onChange(event.matches ? "dark" : "light");
  query.addEventListener("change", listener);
  return () => query.removeEventListener("change", listener);
}
