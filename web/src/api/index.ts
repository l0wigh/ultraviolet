/**
 * Point d'entrée unique de la couche données.
 *
 * Deux sources, et deux seulement :
 *   1. le **moteur** du projet ouvert — toujours via le service local, même
 *      origine (`/api/uv/engine`), qui relaie vers le daemon du projet ;
 *   2. les **échantillons embarqués**, uniquement en démo explicite (`?demo=1`)
 *      ou dans les tests.
 *
 * Plus de bascule silencieuse : si le service ou le moteur ne répond pas,
 * l'interface affiche l'erreur au lieu de montrer des données de démonstration.
 */
import { createDaemonSource } from "./daemon";
import { createSamplesSource } from "./samples";
import { ENGINE_BASE } from "./service";
import type { ProjectSource } from "./types";

export { API_BASE, ENGINE_BASE, ServiceError, service } from "./service";
export type { Health, OpenResult } from "./service";
export type {
  CurrentValue,
  Edit,
  EditAction,
  EditState,
  FunctionSummary,
  Project,
  ProjectSource,
  ProjectStatus,
  PtmlKind,
  PtmlPage,
  SourceKind,
  SourceStatus,
  TypeEntry,
  TypesPayload,
} from "./types";

/** Démo explicite : `?demo=1`, ou `VITE_UV_DEMO=1` en développement. */
export function isDemoMode(): boolean {
  const param = new URLSearchParams(window.location.search).get("demo");
  if (param === "1" || param === "true") return true;
  return import.meta.env.VITE_UV_DEMO === "1";
}

/** Source « moteur » : le relais du service, jamais une URL directe. */
export function engineSource(): ProjectSource {
  return createDaemonSource({ baseUrl: ENGINE_BASE });
}

/** Source de démonstration (échantillons embarqués). */
export function demoSampleSource(): ProjectSource {
  return createSamplesSource({ note: "Demo mode — bundled samples" });
}

/** Sélection explicite, utilisée par les tests. */
export function sourceFor(demo: boolean): ProjectSource {
  return demo ? demoSampleSource() : engineSource();
}
