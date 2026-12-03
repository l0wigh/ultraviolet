/**
 * Préférence « explication des mnémoniques » (façon x64dbg).
 *
 * **Désactivée par défaut**, partagée par toutes les vues (les vues ASM et le
 * Listing écoutent le même magasin) et mémorisée dans `localStorage` sous
 * `uv.asm.explain`.
 */
import { useSyncExternalStore } from "react";

export const EXPLAIN_KEY = "uv.asm.explain";

const listeners = new Set<() => void>();

function read(): boolean {
  try {
    return window.localStorage.getItem(EXPLAIN_KEY) === "1";
  } catch {
    return false;
  }
}

let current = typeof window === "undefined" ? false : read();

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function emit(): void {
  for (const listener of listeners) listener();
}

/** Écrit la préférence et prévient toutes les vues montées. */
export function setExplainPreference(enabled: boolean): void {
  current = enabled;
  try {
    window.localStorage.setItem(EXPLAIN_KEY, enabled ? "1" : "0");
  } catch {
    // stockage bloqué : la préférence vaut pour la session
  }
  emit();
}

/** Bascule et renvoie le nouvel état (raccourci Shift+E). */
export function toggleExplainPreference(): boolean {
  setExplainPreference(!current);
  return current;
}

export function readExplainPreference(): boolean {
  return current;
}

/** Valeur courante, re-rendue dans chaque vue qui l'utilise. */
export function useExplainPreference(): boolean {
  return useSyncExternalStore(subscribe, readExplainPreference, () => false);
}
