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
