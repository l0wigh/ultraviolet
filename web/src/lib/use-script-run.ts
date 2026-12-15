/**
 * Suivi d'un run de script (G12), partagé entre le tiroir `Scripts` et la barre de commandes.
 *
 * Vit au niveau du Workspace : fermer puis rouvrir le tiroir (ou lancer par `script <nom>`) ne perd ni
 * le flux ni l'état. Le sondage de `GET /scripts/run/<id>/output` tourne tant que `done` est faux ;
 * `done:true` n'arrive qu'après sauvegarde, ré-export et bump d'époque (contrat § 2) : on peut alors
 * recharger les vues, ce que fait `notifyFunctionChanged()` (même événement que le tiroir Analysis).
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { notifyFunctionChanged } from "../api/ghidra-function";
import { service, ServiceError } from "../api/service";
import { ChunkDecoder, type OutputLine } from "./script-output";

export type ScriptPhase = "running" | "done" | "failed" | "stopped";

export interface ScriptRunView {
  runId: string;
  /** Nom de fichier (`RenameMain.java`). */
  name: string;
  phase: ScriptPhase;
  lines: OutputLine[];
  exitCode?: number;
  durationMs?: number;
  programModified: boolean;
  /** `false` : une autre étape d'annulation est passée devant, le bouton Undo n'a pas de sens. */
  undoable: boolean;
  /** Le bandeau Undo a déjà servi. */
  undone: boolean;
  error?: string;
}

export interface ScriptRunApi {
  run: ScriptRunView | null;
  /** Entre le clic et la réponse `202` : le bouton Run reste inactif. */
  starting: boolean;
  /** Lance un script ; rejette avec l'erreur du service (`409 script-running`…). */
  start: (path: string, args?: string) => Promise<void>;
  /** Suit un run lancé ailleurs (`script <nom>` dans la barre : réponse `{runId}`). */
  attach: (runId: string, name: string) => void;
  stop: () => Promise<void>;
  /** Vide la sortie ; un run terminé repasse à `Idle`. */
  clear: () => void;
  markUndone: () => void;
}

export const SCRIPT_POLL_MS = 500;
/** Échecs réseau consécutifs tolérés avant de déclarer le run perdu. */
const MAX_POLL_FAILURES = 5;

export const scriptNameOf = (path: string): string => path.slice(path.lastIndexOf("/") + 1);

export function useScriptRun(pollMs: number = SCRIPT_POLL_MS): ScriptRunApi {
  const [run, setRun] = useState<ScriptRunView | null>(null);
  const [starting, setStarting] = useState(false);
  /** Une génération par run suivi : un sondage d'un ancien run ne touche pas l'état du nouveau. */
  const generation = useRef(0);
  const timer = useRef<number | null>(null);
  const runId = useRef<string | null>(null);

  const cancelPolling = useCallback(() => {
    generation.current += 1;
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = null;
  }, []);

  useEffect(() => cancelPolling, [cancelPolling]);

  const attach = useCallback(
    (id: string, name: string) => {
      cancelPolling();
      const mine = generation.current;
      runId.current = id;
      const decoder = new ChunkDecoder();
      let after: number | undefined;
      let failures = 0;
      setRun({ runId: id, name, phase: "running", lines: [], programModified: false, undoable: false, undone: false });

      const fail = (message: string) => {
        setRun((prev) => (prev && prev.runId === id ? { ...prev, phase: "failed", exitCode: prev.exitCode ?? 1, error: message } : prev));
      };

      const tick = async () => {
        timer.current = null;
        try {
          const output = await service.scripts.output(id, after);
          if (mine !== generation.current) return;
          failures = 0;
          const fresh = output.chunks.filter((chunk) => after === undefined || chunk.seq > after);
          if (fresh.length > 0) after = fresh[fresh.length - 1].seq;
          const lines = fresh.map((chunk) => decoder.decode(chunk));
          setRun((prev) =>
            prev && prev.runId === id
              ? {
                  ...prev,
                  lines: lines.length > 0 ? [...prev.lines, ...lines] : prev.lines,
                  phase: output.state,
                  exitCode: output.exitCode,
                  durationMs: output.durationMs,
                  programModified: output.done ? output.programModified === true : false,
                  undoable: output.done ? output.programModified === true && output.undoable !== false : false,
                  error: output.error,
                }
              : prev,
          );
          if (output.done) {
            if (output.programModified) notifyFunctionChanged();
            return;
          }
        } catch (cause) {
          if (mine !== generation.current) return;
          if (cause instanceof ServiceError && cause.code === "run-not-found") {
            fail("This run is no longer available.");
            return;
          }
          failures += 1;
          if (failures >= MAX_POLL_FAILURES) {
            fail(cause instanceof Error ? cause.message : "The output could not be read.");
            return;
          }
        }
        timer.current = window.setTimeout(() => void tick(), pollMs);
      };
      void tick();
    },
    [cancelPolling, pollMs],
  );

  const start = useCallback(
    async (path: string, args?: string) => {
      setStarting(true);
      try {
        const started = await service.scripts.run(path, args);
        attach(started.runId, scriptNameOf(path));
      } finally {
        setStarting(false);
      }
    },
    [attach],
  );

  const stop = useCallback(async () => {
    const id = runId.current;
    if (!id) return;
    // le sondage continue : l'état final (`stopped`, exit 130) arrive par `output`
    await service.scripts.stop(id);
  }, []);

  const clear = useCallback(() => {
    setRun((prev) => {
      if (!prev) return prev;
      if (prev.phase === "running") return { ...prev, lines: [] };
      runId.current = null;
      return null;
    });
  }, []);

  const markUndone = useCallback(() => {
    setRun((prev) => (prev ? { ...prev, undone: true } : prev));
  }, []);

  return useMemo(
    () => ({ run, starting, start, attach, stop, clear, markUndone }),
    [run, starting, start, attach, stop, clear, markUndone],
  );
}

/** Texte d'état de la colonne Sortie. */
export function scriptStatusText(run: ScriptRunView | null): string {
  if (!run) return "Idle";
  switch (run.phase) {
    case "running":
      return "Running...";
    case "done":
      return `Done (${run.durationMs ?? 0} ms)`;
    case "failed":
      return `Failed (exit ${run.exitCode ?? 1})`;
    case "stopped":
      return "Stopped";
  }
}
