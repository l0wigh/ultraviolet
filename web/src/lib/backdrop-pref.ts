import { useSyncExternalStore } from "react";

/**
 * Préférence « fond génératif » : animé ou en pause. Mémorisée dans
 * `localStorage` (`uv.backdrop` = `paused`) ; absente = animé. Un petit
 * magasin partagé : le bouton de la barre du haut et le canvas lisent la
 * même valeur, sans passer par les props.
 */
export const BACKDROP_KEY = "uv.backdrop";

const listeners = new Set<() => void>();

/** Repli quand `localStorage` refuse l'écriture (navigation privée stricte). */
let memory: boolean | null = null;

export function readBackdropPaused(): boolean {
  if (memory !== null) return memory;
  try {
    return localStorage.getItem(BACKDROP_KEY) === "paused";
  } catch {
    return false;
  }
}

export function setBackdropPaused(paused: boolean): void {
  try {
    if (paused) localStorage.setItem(BACKDROP_KEY, "paused");
    else localStorage.removeItem(BACKDROP_KEY);
    memory = null;
  } catch {
    /* stockage indisponible : la préférence vaut pour la session seulement */
    memory = paused;
  }
  for (const listener of listeners) listener();
}

function snapshot(): boolean {
  return readBackdropPaused();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  window.addEventListener("storage", listener);
  return () => {
    listeners.delete(listener);
    window.removeEventListener("storage", listener);
  };
}

/** `[en pause, bascule]`. */
export function useBackdropPaused(): [boolean, () => void] {
  const paused = useSyncExternalStore(subscribe, snapshot, () => false);
  return [paused, () => setBackdropPaused(!paused)];
}

/** Mouvement réduit demandé par le système : le fond reste figé. */
export function prefersReducedMotion(): boolean {
  return typeof window !== "undefined" && !!window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
}
