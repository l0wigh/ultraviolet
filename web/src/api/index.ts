/**
 * Point d'entrée de la couche données : le **service local**, même origine.
 *
 * Plus de source « daemon » ni d'échantillons de démonstration : le moteur du
 * projet est toujours lu à travers les routes `/api/uv/*` du service.
 */
export { API_BASE, ServiceError, service } from "./service";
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

/**
 * Démo explicite : `?demo=1`.
 * Conservé tant que `<Home demo={isDemoMode()}>` existe dans `App.tsx`
 * (retrait par dev-frontend).
 */
export function isDemoMode(): boolean {
  const param = new URLSearchParams(window.location.search).get("demo");
  return param === "1" || param === "true";
}
