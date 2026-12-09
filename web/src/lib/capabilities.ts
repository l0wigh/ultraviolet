/**
 * Capacités connues du service, par famille de cible.
 *
 * l'ancien moteur n'accepte pas toutes les actions sur toutes les cibles : le service
 * répond `422 unsupported-target` quand une cible n'est pas prouvée. On retient
 * ce refus pour la durée de la session du projet, afin de ne plus proposer une
 * action dont on sait qu'elle échoue. Le premier refus fait foi.
 *
 * Si le service publie un jour une route de capacités, `loadCapabilities` est le
 * seul point à brancher : l'interface n'invente aucune route aujourd'hui.
 */

/** Famille d'une location PTML : `/local-variable/…` → "local-variable". */
export function targetFamily(location: string): string {
  const match = /^\/([a-z0-9-]+)\//i.exec(location);
  return match ? match[1].toLowerCase() : "other";
}

export interface Unsupported {
  /** Message du service, affiché en info-bulle. */
  message: string;
  /** Location exacte qui a déclenché le refus (diagnostic). */
  target: string;
}

export class CapabilityStore {
  private readonly unsupported = new Map<string, Unsupported>();

  /** Enregistre un refus prouvé (`422 unsupported-target`). */
  markUnsupported(location: string, message: string): void {
    const family = targetFamily(location);
    if (this.unsupported.has(family)) return;
    this.unsupported.set(family, { message, target: location });
  }

  /** Cette cible appartient-elle à une famille déjà refusée ? */
  rejection(location: string): Unsupported | null {
    return this.unsupported.get(targetFamily(location)) ?? null;
  }

  /** Vide le refus d'une famille (nouvelle epoch, par exemple). */
  clear(): void {
    this.unsupported.clear();
  }

  /** Vue lisible par les tests et la barre d'état. */
  entries(): [string, Unsupported][] {
    return [...this.unsupported.entries()];
  }
}

/**
 * Capacités annoncées par le service — **aucune route n'existe encore**.
 *
 * On garde la couture : le jour où le service publie `GET /api/uv/capabilities`,
 * il suffira de renvoyer la table ici (`{ "local-variable": "rename" }`), sans
 * toucher au reste du composant. En attendant, on renvoie `null` : rien n'est
 * supposé.
 */
export async function loadCapabilities(_signal?: AbortSignal): Promise<Record<string, string[]> | null> {
  return null;
}
