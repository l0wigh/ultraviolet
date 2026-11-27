import { useCallback, useEffect, useState } from "react";
import type { FunctionSummary, ProjectSource, SourceStatus } from "../api";

/**
 * Charge la liste des fonctions d'une source déjà résolue.
 *
 * `enabled` sert à l'écran projet : on n'interroge le moteur qu'une fois le
 * projet ouvert (`POST /open`), sinon le relais répond 409 `no-active-project`.
 *
 * `reload()` force une relecture : après une édition, l'epoch change et les noms
 * de fonctions ont pu changer.
 */
export function useFunctions(source: ProjectSource, enabled = true) {
  const [functions, setFunctions] = useState<FunctionSummary[]>([]);
  const [status, setStatus] = useState<SourceStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(enabled);
  const [tick, setTick] = useState(0);

  const reload = useCallback(() => setTick((value) => value + 1), []);

  useEffect(() => {
    if (!enabled) {
      setLoading(true);
      return;
    }
    const controller = new AbortController();
    setError(null);
    (async () => {
      try {
        const list = await source.listFunctions(controller.signal);
        if (controller.signal.aborted) return;
        setFunctions(list);
        setStatus(source.status);
      } catch (cause) {
        if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : String(cause));
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    })();
    return () => controller.abort();
  }, [source, enabled, tick]);

  return { functions, status, error, loading, reload };
}
