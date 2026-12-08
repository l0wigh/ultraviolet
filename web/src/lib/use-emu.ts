/**
 * Session d'émulation côté interface : démarrage/arrêt, commandes, points
 * d'arrêt mémorisés par projet, et état long-pollé.
 *
 * Les points d'arrêt sont stockés dans `localStorage` sous
 * `uv.emu.bp.<projectId>` et **reposés** à chaque démarrage : le démon repart de
 * zéro à chaque `load`, il ne connaît donc aucun point d'arrêt.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  emuApi,
  useEmuState,
  type EmuArg,
  type EmuBreakpoint,
  type EmuState,
  type EmuWatchpoint,
} from "./emu-api";

export const breakpointsKey = (projectId: string): string => `uv.emu.bp.${projectId}`;

export function readBreakpoints(projectId: string): EmuBreakpoint[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(breakpointsKey(projectId));
    const parsed = raw ? (JSON.parse(raw) as EmuBreakpoint[]) : [];
    return Array.isArray(parsed)
      ? parsed
          .filter((bp) => typeof bp?.address === "string")
          .map((bp) => ({ ...bp, address: bp.address.toLowerCase() }))
      : [];
  } catch {
    return [];
  }
}

export function writeBreakpoints(projectId: string, breakpoints: EmuBreakpoint[]): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(breakpointsKey(projectId), JSON.stringify(breakpoints));
  } catch {
    /* quota plein : la session reste utilisable */
  }
}

export const stdinModeKey = (projectId: string): string => `uv.emu.stdinMode.${projectId}`;

export type StdinMode = "tty" | "pipe";

export function readStdinMode(projectId: string): StdinMode {
  if (typeof window === "undefined") return "tty";
  return window.localStorage.getItem(stdinModeKey(projectId)) === "pipe" ? "pipe" : "tty";
}

export interface StartInput {
  argv: string[];
  stdin: string;
  /** `tty` : un `read` rend une ligne à la fois ; `pipe` : tout d'un coup. */
  stdinMode?: StdinMode;
  mode: "process" | "function";
  entry?: string;
  args?: EmuArg[];
  convention?: "sysv" | "ms";
}

/** Tout ce que l'interface d'émulation doit savoir pour un projet. */
export function useEmu(projectId: string) {
  const [active, setActive] = useState(false);
  const [startOpen, setStartOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [breakpoints, setBreakpoints] = useState<EmuBreakpoint[]>(() => readBreakpoints(projectId));
  const [error, setError] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [watchpoints, setWatchpoints] = useState<EmuWatchpoint[]>([]);
  const [snapshots, setSnapshots] = useState<string[]>([]);
  const [coverageOn, setCoverageOn] = useState(false);
  const [coverage, setCoverage] = useState<string[]>([]);
  const [bpMenu, setBpMenu] = useState<string | null>(null);
  /** Dernier démarrage : la boîte se réouvre préremplie (F9 après `exited`). */
  const [lastStart, setLastStart] = useState<StartInput | null>(null);
  /**
   * **Une seule** source d'état : le long-poll *et* chaque réponse de commande
   * l'alimentent, par `seq` croissant. Sans cela, la réponse du `POST /step` (qui
   * porte déjà l'état) était jetée et l'UI attendait le long-poll suivant : elle
   * sautait un pas sur deux.
   */
  const [state, setState] = useState<EmuState | null>(null);
  /**
   * Une nouvelle session (start, Restart) fait **repartir** le `seq` du service
   * à 1 : sans réinitialiser le `seq` retenu, `applyState` rejetait tout le
   * nouvel état et l'UI restait figée sur `exited`.
   */
  const [generation, setGeneration] = useState(0);
  const seen = useRef<{ generation: number; seq: number }>({ generation: 0, seq: -1 });
  /**
   * Numéro d'**arrêt** : change quand l'exécution s'est réellement arrêtée de
   * nouveau (pas, point d'arrêt, fin de « run to », retour arrière), jamais sur
   * un simple rafraîchissement de l'état (mêmes `pc` et `steps`). Les vues
   * s'y accrochent pour recentrer sur le `pc` **une fois par arrêt**, même
   * quand le `pc` est identique au précédent (pas sur une boucle d'une instruction).
   */
  const [stopId, setStopId] = useState(0);
  const lastStop = useRef<{ status: EmuState["status"]; steps: number; historyDepth: number } | null>(null);
  const applyState = useCallback(
    (next: EmuState | null | undefined) => {
      if (!next) return;
      const current = seen.current;
      if (current.generation === generation && next.seq < current.seq) return;
      seen.current = { generation, seq: next.seq };
      const before = lastStop.current;
      lastStop.current = { status: next.status, steps: next.steps, historyDepth: next.historyDepth };
      if (
        next.status === "paused" &&
        (!before || before.status !== "paused" || before.steps !== next.steps || before.historyDepth !== next.historyDepth)
      ) {
        setStopId((value) => value + 1);
      }
      setState(next);
    },
    [generation],
  );
  const newGeneration = useCallback(() => {
    seen.current = { generation: generation + 1, seq: -1 };
    lastStop.current = null;
    setGeneration((value) => value + 1);
    setState(null);
  }, [generation]);
  useEmuState(active, applyState, generation);

  // changement de projet : on relit les points d'arrêt de ce projet
  useEffect(() => {
    setBreakpoints(readBreakpoints(projectId));
    setActive(false);
    setState_clear();
  }, [projectId]);

  function setState_clear() {
    setError(null);
  }

  // une émulation terminée ferme la session (l'UI redevient normale)
  useEffect(() => {
    if (state && (state.status === "exited" || state.status === "faulted")) {
      // on garde la session visible pour lire la trace, seul `stop` la ferme
    }
  }, [state]);

  const run = useCallback(
    async (action: () => Promise<EmuState | void>) => {
    try {
      setError(null);
      setErrorCode(null);
      // la réponse de la commande porte l'état : on l'applique tout de suite
      const next = await action();
      applyState(next as EmuState | void as EmuState | null | undefined);
    } catch (cause) {
      const code =
        cause && typeof cause === "object" && "code" in cause ? String((cause as { code: unknown }).code) : null;
      setErrorCode(code);
      setError(cause instanceof Error ? cause.message : String(cause));
    }
  }, [applyState]);

  /** Couverture : relue à chaque `paused` / `exited` quand elle est active. */
  useEffect(() => {
    if (!coverageOn || !active) return;
    if (state?.status !== "paused" && state?.status !== "exited") return;
    let cancelled = false;
    void emuApi
      .coverage()
      .then((result) => {
        if (!cancelled) setCoverage(result.addresses ?? []);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [active, coverageOn, state?.status, state?.seq]);

  const addWatchpoint = useCallback(
    async (address: string, size: number, access: "r" | "w" | "rw") => {
      await run(async () => {
        const list = await emuApi.setWatchpoint({ address, size, access });
        setWatchpoints(list);
      });
    },
    [run],
  );

  const removeWatchpoint = useCallback(
    async (address: string) => {
      setWatchpoints((current) => current.filter((watch) => watch.address !== address));
      if (!active) return;
      await run(async () => {
        await emuApi.deleteWatchpoint(address);
      });
    },
    [active, run],
  );

  const takeSnapshot = useCallback(
    async (name: string) => {
      await run(async () => {
        await emuApi.snapshot(name);
        setSnapshots((current) => [...current.filter((item) => item !== name), name]);
      });
    },
    [run],
  );

  const restoreSnapshot = useCallback(
    async (name: string) => {
      await run(async () => {
        await emuApi.restore(name);
      });
    },
    [run],
  );

  const start = useCallback(
    async (input: StartInput) => {
      setLastStart(input);
      // le choix du mode stdin est retenu par projet
      if (typeof window !== "undefined" && input.stdinMode) {
        window.localStorage.setItem(stdinModeKey(projectId), input.stdinMode);
      }
      await run(async () => {
        newGeneration();
        await emuApi.start({
          argv: input.argv,
          stdin: input.stdin,
          stdinMode: input.stdinMode,
          mode: input.mode,
          entry: input.entry,
          args: input.args,
          convention: input.convention,
        });
        // les points d'arrêt du projet sont reposés à chaque démarrage
        for (const bp of breakpoints) {
          await emuApi.setBreakpoint(bp).catch(() => undefined);
        }
        setActive(true);
        setDrawerOpen(true);
        setStartOpen(false);
        // la liste des watchpoints est rechargée au démarrage d'une session
        setWatchpoints(await emuApi.listWatchpoints().catch(() => []));
      });
    },
    [breakpoints, run],
  );

  /** Relance la session avec les derniers paramètres (points d'arrêt reposés). */
  const restart = useCallback(async () => {
    if (!lastStart) {
      setStartOpen(true);
      return;
    }
    await run(async () => {
      await emuApi.stop().catch(() => undefined);
    });
    setState(null);
    await start(lastStart);
  }, [lastStart, run, start]);

  /** Relit l'état tout de suite (ex. après un patch : `patchesStale`). */
  const refreshState = useCallback(async () => {
    try {
      applyState(await emuApi.state(0));
    } catch {
      /* session absente : rien à rafraîchir */
    }
  }, [applyState]);

  const stop = useCallback(async () => {
    await run(async () => {
      await emuApi.stop().catch(() => undefined);
      setActive(false);
      setDrawerOpen(false);
    });
  }, [run]);

  const toggleBreakpoint = useCallback(
    async (address: string) => {
      const wanted = address.toLowerCase();
      const existing = breakpoints.find((bp) => bp.address === wanted);
      const next = existing
        ? breakpoints.filter((bp) => bp.address !== wanted)
        : [...breakpoints, { address: wanted }].sort((a, b) => Number(BigInt(a.address) - BigInt(b.address)));
      setBreakpoints(next);
      writeBreakpoints(projectId, next);
      if (!active) return;
      await run(async () => {
        if (existing) await emuApi.deleteBreakpoint(wanted);
        else await emuApi.setBreakpoint({ address: wanted });
      });
    },
    [active, breakpoints, projectId, run],
  );

  const updateBreakpoint = useCallback(
    async (address: string, patch: Partial<EmuBreakpoint>) => {
      const wanted = address.toLowerCase();
      const next = breakpoints.map((bp) => (bp.address === wanted ? { ...bp, ...patch } : bp));
      setBreakpoints(next);
      writeBreakpoints(projectId, next);
      if (!active) return;
      const bp = next.find((item) => item.address === wanted);
      if (bp) await run(async () => void (await emuApi.setBreakpoint(bp)));
    },
    [active, breakpoints, projectId, run],
  );

  const removeBreakpoint = useCallback(
    async (address: string) => {
      const wanted = address.toLowerCase();
      const next = breakpoints.filter((bp) => bp.address !== wanted);
      setBreakpoints(next);
      writeBreakpoints(projectId, next);
      if (active)
        await run(async () => {
          await emuApi.deleteBreakpoint(wanted).catch(() => undefined);
        });
    },
    [active, breakpoints, projectId, run],
  );

  /**
   * File des commandes de pas. Une touche maintenue (F7, F8) émet des répétitions
   * rapprochées : sans file, les `POST` concurrents se perdaient et un
   * enfoncement de 1,5 s ne produisait qu'un seul pas. Ici chaque appui est
   * mémorisé et **une** commande est en vol à la fois ; l'état affiché suit
   * chaque réponse (donc chaque `pc` intermédiaire).
   */
  const queue = useRef<Promise<void>>(Promise.resolve());
  const pending = useRef(0);
  const [queued, setQueued] = useState(0);

  const enqueue = useCallback(
    (action: () => Promise<EmuState>) => {
      pending.current += 1;
      setQueued(pending.current);
      queue.current = queue.current
        .then(async () => {
          const next = await action();
          applyState(next);
        })
        .catch((cause: unknown) => {
          const code =
            cause && typeof cause === "object" && "code" in cause ? String((cause as { code: unknown }).code) : null;
          setErrorCode(code);
          setError(cause instanceof Error ? cause.message : String(cause));
        })
        .finally(() => {
          pending.current -= 1;
          setQueued(pending.current);
        });
      return queue.current;
    },
    [applyState],
  );

  const addresses = useMemo(() => breakpoints.map((bp) => bp.address), [breakpoints]);

  return {
    active,
    state,
    stopId,
    error,
    errorCode,
    watchpoints,
    addWatchpoint,
    removeWatchpoint,
    snapshots,
    takeSnapshot,
    restoreSnapshot,
    coverageOn,
    coverage,
    toggleCoverage: () => setCoverageOn((value) => !value),
    clearError: () => {
      setError(null);
      setErrorCode(null);
    },
    breakpoints,
    breakpointAddresses: addresses,
    startOpen,
    lastStart,
    stdinMode: readStdinMode(projectId),
    openStart: () => setStartOpen(true),
    closeStart: () => setStartOpen(false),
    start,
    restart,
    refreshState,
    stop,
    drawerOpen,
    setDrawerOpen,
    toggleBreakpoint,
    updateBreakpoint,
    removeBreakpoint,
    bpMenu,
    setBpMenu,
    // les pas passent par la file : appuis rapides et répétitions de touche
    // produisent chacun une commande, sérialisées
    step: () => enqueue(() => emuApi.step()),
    stepOver: () => enqueue(() => emuApi.stepOver()),
    stepOut: () => enqueue(() => emuApi.stepOut()),
    stepBack: () => enqueue(() => emuApi.stepBack()),
    cont: () => enqueue(() => emuApi.cont()),
    pause: () => run(() => emuApi.pause()),
    /** Nombre de commandes encore en file (affiché dans la barre). */
    queued,
    runTo: (address: string) => run(() => emuApi.runTo(address)),
    setRegister: (name: string, value: string) => run(() => emuApi.setRegister(name, value)),
  };
}

export type EmuSession = ReturnType<typeof useEmu>;
