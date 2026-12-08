/**
 * Client des routes d'émulation (`/api/uv/emu/*`) et long-poll de l'état.
 *
 * Contrat : `docs/CONTRACT-emu.md` (figé en E1). Le démon est écrit en
 * parallèle par dev-backend (E2) : tout ici est codé **contre le contrat**,
 * jamais contre l'implémentation, et les tests passent par le faux service.
 */
import { useEffect, useRef, useState } from "react";

export const EMU_BASE = "/api/uv/emu";

/** État complet renvoyé par le démon à chaque `seq`. */
export interface EmuState {
  seq: number;
  status: "idle" | "paused" | "running" | "exited" | "faulted";
  reason: "breakpoint" | "step" | "watch" | "fault" | "exit" | "user" | "limit" | null;
  pc: string;
  regs: Record<string, string>;
  flags: Record<string, number>;
  changed: string[];
  exitCode: number | null;
  fault: { kind: string; address: string; pc: string } | null;
  steps: number;
  historyDepth: number;
  /** Mode `function` : valeur de retour (`rax`) à la sentinelle. */
  returnValue?: string | null;
  /** Mode `function` : adresse de chaque tampon d'argument alloué. */
  args?: { address: string; type?: string }[];
  /** Les patchs ont changé depuis le démarrage : la session exécute l'ancien binaire. */
  patchesStale?: boolean;
}

/** Point d'arrêt, tel que `bpSet` l'accepte et `bpList` le rend. */
export interface EmuBreakpoint {
  address: string;
  condition?: string | null;
  action?: { set: Record<string, number> } | null;
  autoContinue?: boolean;
}

export interface EmuStack {
  sp: string;
  entries: { address: string; value: string }[];
}

export interface EmuEvent {
  seq: number;
  kind: "syscall" | "import" | "bp" | "fault";
  pc: string;
  text: string;
}

export interface EmuOutputChunk {
  fd: 1 | 2;
  b64: string;
  seq: number;
}

/**
 * Le service a longtemps rendu des **chaînes** (`["0x1001846"]`) avant de passer
 * aux objets `{address, size, access}`. On accepte les deux : une entrée
 * incomplète ne doit jamais produire une ligne vide dans l'interface.
 */
export function normalizeWatchpoints(raw: unknown[]): EmuWatchpoint[] {
  const out: EmuWatchpoint[] = [];
  for (const entry of raw) {
    if (typeof entry === "string") {
      out.push({ address: entry.toLowerCase(), size: 0, access: "rw" });
      continue;
    }
    if (entry && typeof entry === "object") {
      const item = entry as { address?: unknown; size?: unknown; access?: unknown };
      if (typeof item.address !== "string") continue;
      out.push({
        address: item.address.toLowerCase(),
        size: typeof item.size === "number" ? item.size : 0,
        access: item.access === "r" || item.access === "w" || item.access === "rw" ? item.access : "rw",
      });
    }
  }
  return out;
}

export interface EmuWatchpoint {
  address: string;
  size: number;
  access: "r" | "w" | "rw";
}

/** Argument d'un appel en mode `function` (forme du contrat). */
export interface EmuArg {
  type: "int" | "string" | "ptr" | "bytes";
  value: number | string;
}

export interface EmuSnapshot {
  name: string;
}

export interface EmuMemory {
  address: string;
  hex: string;
}

/** Erreur d'émulation, code du contrat remonté tel quel. */
export class EmuError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "EmuError";
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const method = (init?.method ?? "GET").toUpperCase();
  const response = await fetch(`${EMU_BASE}${path}`, {
    ...init,
    // le service refuse un POST sans objet JSON (`invalid-request`) : tout POST
    // part donc avec un corps, `{}` à défaut — ici, pas route par route
    body: method === "POST" ? (init?.body ?? "{}") : init?.body,
    headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!response.ok) {
    let code = `http-${response.status}`;
    let message = `HTTP ${response.status}`;
    try {
      const body = (await response.json()) as { error?: { code?: string; message?: string } };
      code = body.error?.code ?? code;
      message = body.error?.message ?? message;
    } catch {
      /* réponse non JSON : on garde le code HTTP */
    }
    throw new EmuError(code, message);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

/**
 * Le service réel enveloppe les états dans `{state: EmuState}` (constaté en
 * recette sur `POST /start`), là où le contrat les annonçait nus. On accepte
 * les deux formes : c'est le service qui fait foi, le contrat sera corrigé.
 */
function unwrapState<T>(body: unknown): T {
  if (body && typeof body === "object" && "state" in (body as Record<string, unknown>)) {
    return (body as { state: T }).state;
  }
  return body as T;
}

/** Appel dont la réponse porte un `EmuState` (nu ou sous `state`). */
async function callState(path: string, init?: RequestInit): Promise<EmuState> {
  return unwrapState<EmuState>(await call<unknown>(path, init));
}

const post = <T,>(path: string, body?: unknown, signal?: AbortSignal): Promise<T> =>
  call<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body), signal });

export const emuApi = {
  start(input: {
    argv?: string[];
    env?: Record<string, string>;
    stdin?: string;
    stdinMode?: "tty" | "pipe";
    mode?: "process" | "function";
    entry?: string;
    args?: EmuArg[];
    convention?: "sysv" | "ms";
  }): Promise<EmuState> {
    return callState("/start", { method: "POST", body: JSON.stringify(input) });
  },
  stop(): Promise<void> {
    return post<void>("/stop");
  },
  step(): Promise<EmuState> {
    return callState("/step", { method: "POST" });
  },
  stepOver(): Promise<EmuState> {
    return callState("/step-over", { method: "POST" });
  },
  stepOut(): Promise<EmuState> {
    return callState("/step-out", { method: "POST" });
  },
  stepBack(): Promise<EmuState> {
    return callState("/step-back", { method: "POST" });
  },
  cont(): Promise<EmuState> {
    return callState("/continue", { method: "POST" });
  },
  pause(): Promise<EmuState> {
    return callState("/pause", { method: "POST" });
  },
  runTo(address: string): Promise<EmuState> {
    return callState("/run-to", { method: "POST", body: JSON.stringify({ address }) });
  },
  /** Long-poll : rend la main dès que `seq` dépasse `after` (blocage 25 s). */
  state(after: number, signal?: AbortSignal): Promise<EmuState> {
    return callState(`/state?after=${after}`, { signal });
  },
  listBreakpoints(signal?: AbortSignal): Promise<EmuBreakpoint[]> {
    return call<EmuBreakpoint[]>("/breakpoints", { signal });
  },
  setBreakpoint(bp: EmuBreakpoint): Promise<EmuBreakpoint> {
    return post<EmuBreakpoint>("/breakpoints", bp);
  },
  deleteBreakpoint(address: string): Promise<void> {
    return call<void>(`/breakpoints/${encodeURIComponent(address)}`, { method: "DELETE" });
  },
  setRegister(name: string, value: string): Promise<EmuState> {
    return callState("/registers", { method: "POST", body: JSON.stringify({ name, value }) });
  },
  memory(address: string, size: number, signal?: AbortSignal): Promise<EmuMemory> {
    return call<EmuMemory>(`/memory?address=${encodeURIComponent(address)}&size=${size}`, { signal });
  },
  stack(count = 32, signal?: AbortSignal): Promise<EmuStack> {
    return call<EmuStack>(`/stack?count=${count}`, { signal });
  },
  output(after: number, signal?: AbortSignal): Promise<{ chunks: EmuOutputChunk[] }> {
    return call<{ chunks: EmuOutputChunk[] }>(`/output?after=${after}`, { signal });
  },
  events(after: number, signal?: AbortSignal): Promise<{ events: EmuEvent[] }> {
    return call<{ events: EmuEvent[] }>(`/events?after=${after}`, { signal });
  },
  stdin(text: string): Promise<void> {
    return post<void>("/stdin", { text });
  },
  /** Watchpoints : sélection d'octets dans la vue Mémoire. */
  async setWatchpoint(watch: EmuWatchpoint): Promise<EmuWatchpoint[]> {
    const body = await call<{ watchpoints?: unknown[] } | unknown[]>("/watchpoints", {
      method: "POST",
      body: JSON.stringify(watch),
    });
    return normalizeWatchpoints(Array.isArray(body) ? body : (body.watchpoints ?? []));
  },
  async listWatchpoints(signal?: AbortSignal): Promise<EmuWatchpoint[]> {
    const body = await call<{ watchpoints?: unknown[] } | unknown[]>("/watchpoints", { signal });
    return normalizeWatchpoints(Array.isArray(body) ? body : (body.watchpoints ?? []));
  },
  async deleteWatchpoint(address: string): Promise<void> {
    await call<void>(`/watchpoints/${encodeURIComponent(address)}`, { method: "DELETE" });
  },
  /** Couverture : une adresse par bloc de base exécuté. */
  coverage(signal?: AbortSignal): Promise<{ addresses: string[]; limit: number; truncated?: boolean }> {
    return call<{ addresses: string[]; limit: number; truncated?: boolean }>("/coverage", { signal });
  },
  /** Trace : hook de code, activé ou purgé. */
  trace(on: boolean): Promise<{ on: boolean; lines: number; limit: number }> {
    return post<{ on: boolean; lines: number; limit: number }>("/trace", { on });
  },
  /** `text/csv` brut : adresse,instruction,changed. */
  async traceCsv(): Promise<string> {
    const response = await fetch(`${EMU_BASE}/trace.csv`);
    if (!response.ok) throw new EmuError(`http-${response.status}`, `HTTP ${response.status}`);
    return response.text();
  },
  /** Copie la mémoire émulée en patch (couche de patchs existante). */
  toPatch(address: string, size: number): Promise<{ patch: unknown; patches: unknown[] }> {
    return post<{ patch: unknown; patches: unknown[] }>("/to-patch", { address, size });
  },
  snapshot(name: string): Promise<{ snapshot: string }> {
    return post<{ snapshot: string }>("/snapshots", { name });
  },
  restore(name: string): Promise<EmuState> {
    return callState(`/snapshots/${encodeURIComponent(name)}/restore`, { method: "POST" });
  },
  /** Édition d'octets : `POST /memory {address, hex}`. */
  writeMemory(address: string, hex: string): Promise<EmuState> {
    return callState("/memory", { method: "POST", body: JSON.stringify({ address, hex }) });
  },
};

/** Pause entre deux tentatives de long-poll (service absent ou état inchangé). */
const POLL_IDLE_MS = 50;

/**
 * Long-poll de l'état : chaque réponse porte un `seq` supérieur au précédent.
 * La boucle s'arrête **au démontage** (drapeau + `AbortController`) et dès que
 * `active` passe à faux — c'est testé explicitement.
 */
export function useEmuState(
  active: boolean,
  onState?: (state: EmuState) => void,
  /** Change à chaque nouvelle session : `after` repart de -1. */
  generation = 0,
): EmuState | null {
  const [state, setState] = useState<EmuState | null>(null);
  const after = useRef(-1);

  useEffect(() => {
    if (!active) {
      after.current = -1;
      setState(null);
      return;
    }
    let stopped = false;
    const controller = new AbortController();
    let timer = 0;
    // nouvelle session : le `seq` du service repart à 1, on repart de -1
    after.current = -1;
    setState(null);

    /**
     * Une requête, puis on repart par un `setTimeout` : jamais de `while` avec
     * une promesse déjà résolue, qui affamerait la boucle d'événements (et
     * bloquerait `act()` dans les tests).
     */
    const poll = async () => {
      try {
        const next = await emuApi.state(after.current, controller.signal);
        if (stopped) return;
        if (next && next.seq > after.current) {
          after.current = next.seq;
          setState(next);
          onState?.(next);
        }
      } catch {
        /* service absent : on retentera */
      } finally {
        if (!stopped) timer = window.setTimeout(poll, POLL_IDLE_MS);
      }
    };
    void poll();

    return () => {
      stopped = true;
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [active, generation, onState]);

  return state;
}
