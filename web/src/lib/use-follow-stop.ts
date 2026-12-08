/**
 * Suivi du `pc` **par arrêt**, pas par rendu.
 *
 * Les vues recentraient sur `pc` dans des effets dépendant de `emuPc` **et** de
 * données recalculées à chaque rendu (`instructions`, `lines`, `rows`…) : toute
 * sélection, tout rafraîchissement d'état ramenait la vue sur `pc` et
 * l'utilisateur ne pouvait plus défiler en déboguant. Ici, `follow` n'est
 * exécuté qu'**une fois par arrêt** (`stop` change à chaque arrêt réel, même si
 * `pc` est identique) ; il rend `true` quand il a pu agir (ligne trouvée), sinon
 * il est retenté au rendu suivant (lignes pas encore chargées) jusqu'à y parvenir.
 * `stop === null` (pas de pause) réarme le suivi.
 */
import { useEffect, useRef } from "react";

export function useFollowStop(stop: string | number | null, follow: () => boolean): void {
  const handled = useRef<string | number | null>(null);
  const latest = useRef(follow);
  latest.current = follow;
  // sans liste de dépendances : relancé à chaque rendu, mais inerte une fois l'arrêt traité
  useEffect(() => {
    if (stop === null) {
      handled.current = null;
      return;
    }
    if (handled.current === stop) return;
    if (latest.current()) handled.current = stop;
  });
}
