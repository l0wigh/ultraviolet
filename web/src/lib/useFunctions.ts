/**
 * Liste des fonctions du projet ouvert, lue sur l'index du service
 * (`GET /api/uv/index/functions`, servi pour rizin et Ghidra).
 *
 * `reload()` force une relecture : après une édition, l'epoch change et les noms
 * de fonctions ont pu changer. L'epoch sert aussi de jeton de cache aux vues.
 */
import { useCallback, useEffect, useState } from "react";
import { IndexBuildingError, readFunctions } from "../api/functions";
import type { FunctionSummary, SourceStatus } from "../api/types";

export function useFunctions(_source?: unknown, enabled = true, binary?: string) {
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
        const { epoch, functions: list } = await readFunctions(controller.signal);
        if (controller.signal.aborted) return;
        setFunctions(list);
        setStatus({ kind: "index", label: "Local engine", detail: `epoch ${epoch}`, ok: true, binary, epoch });
      } catch (cause) {
        if (controller.signal.aborted) return;
        // 202 « index en construction » : message court, `reload()` réessaiera
        setError(
          cause instanceof IndexBuildingError
            ? cause.message
            : cause instanceof Error
              ? cause.message
              : String(cause),
        );
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    })();
    return () => controller.abort();
  }, [binary, enabled, tick]);

  return { functions, status, error, loading, reload };
}
