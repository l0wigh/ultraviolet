/**
 * « Fork & regen » (rev.ng) : crée le projet patché, attend qu'il soit prêt,
 * puis rend son identifiant. La navigation vers un projet encore en analyse
 * échouait (« Project is analyzing; only a ready project can be opened ») : on
 * suit donc son statut par l'API existante (`GET /projects/<id>`).
 */
import type { PatchForkResult, Project } from "../api/types";

export const FORK_POLL_MS = 2000;

export type ForkPhase = "idle" | "forking" | "analyzing";

export interface ForkApi {
  forkPatched(): Promise<PatchForkResult>;
  getProject(id: string, signal?: AbortSignal): Promise<Project>;
}

function wait(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener(
      "abort",
      () => {
        clearTimeout(timer);
        reject(new DOMException("aborted", "AbortError"));
      },
      { once: true },
    );
  });
}

/** Résout avec l'id du fork prêt ; rejette si le fork ou son analyse échoue. */
export async function forkAndWait(
  api: ForkApi,
  onPhase: (phase: ForkPhase) => void,
  signal?: AbortSignal,
  pollMs: number = FORK_POLL_MS,
): Promise<string> {
  onPhase("forking");
  const fork = await api.forkPatched();
  onPhase("analyzing");
  for (;;) {
    const project = await api.getProject(fork.id, signal);
    if (project.status === "ready") return fork.id;
    if (project.status === "failed" || project.status === "cancelled") {
      throw new Error(project.error ? `Fork analysis ${project.status}: ${project.error}` : `Fork analysis ${project.status}.`);
    }
    await wait(pollMs, signal);
  }
}
