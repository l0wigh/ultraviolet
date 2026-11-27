/**
 * File d'attente à une place pour les artefacts du moteur.
 *
 * Le daemon rev.ng ne supporte pas les requêtes simultanées : deux
 * `/api/artifact` en vol peuvent le faire tomber (l'interface affichait ensuite
 * des 502). Côté client, on garantit donc qu'un seul artefact est demandé à la
 * fois ; les demandes suivantes attendent leur tour.
 *
 * La file ne remplace pas l'annulation : un appelant qui n'a plus besoin de son
 * résultat avorte son `AbortController`, et la tâche en attente est sautée
 * (rejet `AbortError`) sans être envoyée au moteur.
 */
export class ArtifactQueue {
  private tail: Promise<void> = Promise.resolve();
  private waiting = 0;

  /** Nombre de tâches qui attendent leur tour (hors tâche en cours). */
  get pending(): number {
    return this.waiting;
  }

  /**
   * Exécute `task` quand la place est libre. Le résultat (ou l'erreur) de la
   * tâche est rendu à l'appelant ; une tâche avortée avant son tour rejette
   * avec un `AbortError`.
   */
  run<T>(task: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    this.waiting += 1;
    const started = this.tail.then(async () => {
      this.waiting -= 1;
      if (signal?.aborted) throw new DOMException("The request was cancelled.", "AbortError");
      return task();
    });
    // La queue avance quoi qu'il arrive : une erreur ne bloque pas les suivantes.
    this.tail = started.then(
      () => undefined,
      () => undefined,
    );
    return started;
  }
}
