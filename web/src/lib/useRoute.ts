import { useEffect, useState } from "react";

/**
 * Routeur minimal sur le hash. L'URL porte le projet ouvert et la fonction
 * affichée : recharger la page rouvre les deux, et les boutons
 * précédent/suivant du navigateur fonctionnent sans code supplémentaire
 * (chaque `navigate` crée une entrée d'historique).
 *
 *   #/                          → accueil (liste des projets)
 *   #/project/<id>              → espace de travail du projet
 *   #/project/<id>/fn/<id-fn>   → fonction affichée
 *   #/project/<id>/fn/<fn>/at/<adresse>  → instruction sélectionnée
 *   #/demo[/fn/<id-fn>[/at/<adresse>]]   → espace de travail en mode démo
 *
 * Le segment `/at/` porte l'instruction visée : c'est lui qui donne un
 * historique au suivi de saut (Entrée) et le retour (Échap, Alt+←), comme IDA.
 */
export type Route =
  | { name: "home" }
  | {
      name: "workspace";
      projectId: string;
      functionId: string | null;
      /** Adresse d'instruction sélectionnée (`0x…`), ou `null`. */
      at: string | null;
    };

/** Identifiant de projet réservé au mode démo. */
export const DEMO_PROJECT_ID = "demo";

export function parseRoute(hash: string): Route {
  const clean = hash.replace(/^#\/?/, "");
  const project = /^project\/([^/]+)(?:\/fn\/([^/]+))?(?:\/at\/(0x[0-9a-f]+))?$/i.exec(clean);
  if (project) {
    return {
      name: "workspace",
      projectId: decodeURIComponent(project[1]),
      functionId: project[2] ? decodeURIComponent(project[2]) : null,
      at: project[3]?.toLowerCase() ?? null,
    };
  }
  const demo = /^demo(?:\/fn\/([^/]+))?(?:\/at\/(0x[0-9a-f]+))?$/i.exec(clean);
  if (demo) {
    return {
      name: "workspace",
      projectId: DEMO_PROJECT_ID,
      functionId: demo[1] ? decodeURIComponent(demo[1]) : null,
      at: demo[2]?.toLowerCase() ?? null,
    };
  }
  return { name: "home" };
}

export function routeToHash(route: Route): string {
  if (route.name === "home") return "#/";
  const base =
    route.projectId === DEMO_PROJECT_ID ? "#/demo" : `#/project/${encodeURIComponent(route.projectId)}`;
  const withFunction = route.functionId ? `${base}/fn/${encodeURIComponent(route.functionId)}` : base;
  const at = route.at?.toLowerCase();
  return route.functionId && at && /^0x[0-9a-f]+$/.test(at) ? `${withFunction}/at/${at}` : withFunction;
}

export interface NavigateOptions {
  /**
   * `replace` remplace l'entrée courante au lieu d'en créer une : sert à
   * inscrire la fonction par défaut dans l'URL sans polluer l'historique.
   */
  replace?: boolean;
}

export function useRoute() {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));

  useEffect(() => {
    const onHashChange = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const navigate = (next: Route, options: NavigateOptions = {}) => {
    const hash = routeToHash(next);
    if (window.location.hash === hash) {
      setRoute(next);
      return;
    }
    if (options.replace) {
      window.history.replaceState(null, "", hash);
      setRoute(next);
      return;
    }
    window.location.hash = hash;
    setRoute(next);
  };

  return { route, navigate };
}
