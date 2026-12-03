/**
 * Préférence « flèches de saut » des vues ASM, mémorisée dans `localStorage`.
 * Activée par défaut : c'est un repère de lecture, pas un mode.
 */
export const ARROWS_KEY = "uv.asm.arrows";

export function readArrowsPreference(): boolean {
  try {
    return window.localStorage.getItem(ARROWS_KEY) !== "0";
  } catch {
    return true;
  }
}

export function writeArrowsPreference(enabled: boolean): void {
  try {
    window.localStorage.setItem(ARROWS_KEY, enabled ? "1" : "0");
  } catch {
    // stockage bloqué : la préférence vaut pour la session
  }
}
