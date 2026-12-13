import { useEffect, useState } from "react";
import { fetchIndexStatus } from "../api/reads";

/** Intervalle de ré-interrogation de `/api/uv/index/status` tant que la décompilation n'est pas finie. */
export const DECOMPILE_POLL_MS = 2000;

/** Les tests raccourcissent l'attente : le comportement reste le même. */
let pollMsOverride: number | null = null;
export function setDecompilePollMsForTests(ms: number | null): void {
  pollMsOverride = ms;
}

export interface DecompileProgress {
  done: number;
  total: number;
}

/**
 * Progression de la décompilation à la demande (`decompiled` dans `index/status`).
 *
 * Rend `null` hors moteur ghidra, quand le service n'envoie pas `decompiled`
 * (rizin, anciens modèles) et une fois `done === total`. L'interrogation
 * s'arrête dès que c'est fini, au démontage et au changement de projet.
 */
export function useDecompileProgress(projectId: string, engine: string): DecompileProgress | null {
  const [progress, setProgress] = useState<DecompileProgress | null>(null);

  useEffect(() => {
    setProgress(null);
    if (engine !== "ghidra") return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | null = null;

    const poll = async () => {
      timer = null;
      try {
        const status = await fetchIndexStatus(controller.signal);
        if (controller.signal.aborted) return;
        const decompiled = status.decompiled;
        if (decompiled && decompiled.done < decompiled.total) {
          setProgress({ done: decompiled.done, total: decompiled.total });
          timer = setTimeout(poll, pollMsOverride ?? DECOMPILE_POLL_MS);
          return;
        }
        // fini, ou champ absent : plus rien à suivre.
        setProgress(null);
        // l'index peut encore se construire : `decompiled` n'est peut-être pas encore annoncé.
        if (!decompiled && (status.state === "building" || status.state === "idle")) {
          timer = setTimeout(poll, pollMsOverride ?? DECOMPILE_POLL_MS);
        }
      } catch {
        // service indisponible ou aucun projet actif : on cesse d'interroger.
        if (!controller.signal.aborted) setProgress(null);
      }
    };
    void poll();

    return () => {
      controller.abort();
      if (timer !== null) clearTimeout(timer);
    };
  }, [projectId, engine]);

  return progress;
}
