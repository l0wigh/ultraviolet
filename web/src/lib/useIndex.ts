import { useCallback, useEffect, useRef, useState } from "react";
import type { IndexStatus, Indexed } from "../api/types";

/** Intervalle par défaut de ré-interrogation quand l'index se construit (`202`). */
export const INDEX_POLL_MS = 1000;

/** Les tests raccourcissent l'attente : le comportement reste le même. */
let pollMsOverride: number | null = null;
export function setIndexPollMsForTests(ms: number | null): void {
  pollMsOverride = ms;
}

interface Options {
  /** Interroger ou non (mode démo, panneau fermé…). */
  enabled?: boolean;
  pollMs?: number;
}

export interface IndexState<T> {
  value: T | null;
  status: IndexStatus | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(timer);
        resolve();
      },
      { once: true },
    );
  });
}

/**
 * Lit une ressource indexée et attend qu'elle soit prête.
 *
 * Tant que le service répond `202`, on réinterroge `status` puis on réessaie,
 * toutes les ~1 s : c'est ce qui donne « Indexing… N / M functions ». Tout est
 * annulé au démontage, au changement de projet (dépendances) ou d'epoch.
 */
export function useIndex<T>(
  loader: (signal: AbortSignal) => Promise<Indexed<T>>,
  deps: readonly unknown[],
  options: Options = {},
): IndexState<T> {
  const { enabled = true, pollMs = pollMsOverride ?? INDEX_POLL_MS } = options;
  const [value, setValue] = useState<T | null>(null);
  const [status, setStatus] = useState<IndexStatus | null>(null);
  const [loading, setLoading] = useState(enabled);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((value) => value + 1), []);
  const loaderRef = useRef(loader);
  loaderRef.current = loader;

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    let alive = true;
    setLoading(true);

    (async () => {
      try {
        for (;;) {
          if (controller.signal.aborted) return;
          const result = await loaderRef.current(controller.signal);
          if (!alive || controller.signal.aborted) return;
          if (result.ready) {
            setValue(result.value);
            setStatus(null);
            setError(null);
            setLoading(false);
            return;
          }
          setStatus(result.status);
          await sleep(pollMs, controller.signal);
        }
      } catch (cause) {
        if (!alive || controller.signal.aborted) return;
        setError(cause instanceof Error ? cause.message : String(cause));
        setLoading(false);
      }
    })();

    return () => {
      alive = false;
      controller.abort();
    };
    // `deps` porte le projet et l'epoch : tout changement relance la lecture.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, pollMs, tick, ...deps]);

  return { value, status, loading, error, reload };
}
