/**
 * Capacités du moteur du projet actif (G3, `docs/CONTRACT-capabilities.md`).
 *
 * Le service publie ce que chaque moteur sait faire (`GET /api/uv/capabilities`) ; les menus
 * **masquent** les actions que la table n'accorde pas. Une action qui n'existe pas pour ce
 * moteur n'est pas proposée : elle ne renvoie plus `422 unsupported-for-engine`.
 *
 * Derrière la table, `CapabilityStore` reste un filet de sécurité : si le service refuse
 * malgré tout une action (`422 unsupported-for-engine`), le refus est retenu pour la
 * durée de la session du projet et l'action n'est plus reproposée.
 */
import { API_BASE } from "../api/service";

/**
 * Familles de capacités publiées par le service (`service/src/capabilities.ts`) ; `symbols` : arbre, signets,
 * références (G9) ; `search` : modes de recherche du panneau Search (G10, Ghidra : bytes, instruction, scalar, text, strings) ; `analysis` : analyseurs, relance, FunctionID, infos de debug, journal (G11) ; `scripts` : bibliothèque, éditeur, exécution et arrêt des scripts Java Ghidra (G12) ; `interop` : import `.gzf`, export archive / annotations / source C, import d'annotations (G13).
 */
export type CapabilityFamily =
  | "function"
  | "local-variable"
  | "global"
  | "segment"
  | "address"
  | "type"
  | "decompiler"
  | "command"
  | "symbols"
  | "search"
  | "analysis"
  | "scripts"
  | "interop"
  | "diff";

/** Corps de `GET /api/uv/capabilities` : `{ engine, actions: { <famille>: [<action>…] } }`. */
export interface Capabilities {
  engine: string;
  actions: Record<string, string[]>;
}

/**
 * La table accorde-t-elle cette action ? `null` / `undefined` (table pas encore chargée, service
 * ancien) : rien n'est masqué, on retombe sur le comportement d'avant.
 */
export function canDo(table: Capabilities | null | undefined, family: string, action: string): boolean {
  if (!table) return true;
  return table.actions[family]?.includes(action) ?? false;
}

/**
 * Variante de `canDo` pour une famille que la table **peut ne pas déclarer** : absente (table
 * d'un service qui ne la publie pas encore), rien n'est masqué ; déclarée, seules les actions
 * listées sont accordées. Sert à `emulator` (un projet non-x86 n'a ni émulateur ni Debug, G5).
 */
export function canDoIfDeclared(table: Capabilities | null | undefined, family: string, action: string): boolean {
  if (!table) return true;
  const actions = table.actions[family];
  return actions === undefined ? true : actions.includes(action);
}

/** Famille d'une location PTML : `/local-variable/…` → "local-variable". */
export function targetFamily(location: string): string {
  const match = /^\/([a-z0-9-]+)\//i.exec(location);
  return match ? match[1].toLowerCase() : "other";
}

/**
 * Famille de capacité d'une édition (`POST /api/uv/edits`). Les actions qui n'ont qu'une famille la
 * donnent ; `rename`, `comment` et `retype` dépendent de la cible.
 */
export function actionFamily(action: string, target: string): string {
  switch (action) {
    case "set-cc":
    case "noreturn":
    case "clear-noreturn":
    case "create-function":
    case "delete-function":
    case "signature":
      return "function";
    case "create-global":
    case "convert-global":
    case "rename-global":
    case "retype-global":
    case "delete-global":
    case "rename-flag":
      return "global";
    case "create-type":
    case "edit-type":
    case "delete-type":
      return "type";
    case "bookmark-add":
    case "bookmark-delete":
    case "reference-add":
    case "reference-delete":
      return "symbols";
    case "disassemble":
    case "undefine":
    case "define-data":
    case "define-string":
    case "convert":
    case "equate":
    case "call-override":
      return "address";
    case "split-var":
    case "merge-vars":
      return "local-variable";
    default:
      break;
  }
  if (/^\/rz-var\//.test(target) || /\/(local|param|return)(\/|$)/.test(target)) return "local-variable";
  if (/^\/global\//.test(target)) return "global";
  if (/^\/segment\//.test(target)) return "segment";
  if (/^\/address\//.test(target)) return "address";
  if (/^\/type\//.test(target)) return "type";
  return "function";
}

/**
 * Charge la table à l'ouverture du projet. Toute erreur (route absente, 409, réseau, corps
 * inattendu, annulation) rend `null` : l'interface ne masque alors rien.
 */
export async function loadCapabilities(signal?: AbortSignal): Promise<Capabilities | null> {
  try {
    const response = await fetch(`${API_BASE}/capabilities`, { signal });
    if (!response.ok) return null;
    const body = (await response.json()) as Partial<Capabilities> | null;
    if (!body || typeof body.engine !== "string" || typeof body.actions !== "object" || body.actions === null) return null;
    return { engine: body.engine, actions: body.actions };
  } catch {
    return null;
  }
}

export interface Unsupported {
  /** Message du service, affiché en info-bulle. */
  message: string;
  /** Location exacte qui a déclenché le refus (diagnostic). */
  target: string;
}

export class CapabilityStore {
  private readonly unsupported = new Map<string, Unsupported>();

  private key(location: string, action?: string): string {
    const family = targetFamily(location);
    return action ? `${family}:${action}` : family;
  }

  /**
   * Enregistre un refus prouvé. Sans `action`, toute la famille de la location est retenue (le
   * premier refus fait foi) ; avec, seulement cette action de cette famille.
   */
  markUnsupported(location: string, message: string, action?: string): void {
    const key = this.key(location, action);
    if (this.unsupported.has(key)) return;
    this.unsupported.set(key, { message, target: location });
  }

  /** Cette cible (et cette action) appartient-elle à un refus déjà vu ? */
  rejection(location: string, action?: string): Unsupported | null {
    const exact = action ? this.unsupported.get(this.key(location, action)) : undefined;
    return exact ?? this.unsupported.get(targetFamily(location)) ?? null;
  }

  /** Vide les refus (nouvelle epoch, nouveau projet). */
  clear(): void {
    this.unsupported.clear();
  }

  /** Vue lisible par les tests et la barre d'état. */
  entries(): [string, Unsupported][] {
    return [...this.unsupported.entries()];
  }
}

/** Ce que les menus consultent : la table, puis les refus vus. */
export interface CapabilityGate {
  can(family: string, action: string): boolean;
}

export function createCapabilityGate(table: Capabilities | null | undefined, store: CapabilityStore): CapabilityGate {
  return {
    can: (family, action) => canDo(table, family, action) && store.rejection(`/${family}/`, action) === null,
  };
}

/** Composant rendu seul (tests, démo) : rien n'est masqué. */
export const PERMISSIVE_GATE: CapabilityGate = { can: () => true };
