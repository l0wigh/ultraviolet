/**
 * G7-D : actions de type qui s'ajoutent au C et au Listing ASM de Ghidra.
 *
 * - `useEditableTargetType` : « Edit type… » du menu du C. La cible (variable, paramètre, retour, global,
 *   champ) est résolue en type de base par `GET /types/target` à l'ouverture du menu, avec un cache par cible
 *   (vidé à chaque `uv:types-changed` / `uv:function-changed`) ; l'entrée n'existe que si `editable`.
 * - `useListingTypeActions` : touche `T` et glisser-déposer d'un type sur une ligne de **données** du Listing
 *   (cible `/address/0x…`, que `types.apply` accepte déjà). Une ligne d'instruction n'est jamais une cible.
 */
import { useCallback, useEffect, useRef, useState, type DragEvent as ReactDragEvent, type ReactNode } from "react";
import { FUNCTION_CHANGED_EVENT } from "../api/ghidra-function";
import { ghidraTypes, GhidraTypesError, TYPES_CHANGED_EVENT, TYPE_DRAG_MIME } from "../api/ghidra-types";
import type { LinearLine } from "../api/types";
import type { CapabilityGate } from "../lib/capabilities";
import { keyZone } from "../lib/focus";
import { isApplyTypeTarget } from "../lib/type-actions";
import { applyTypeTo, describeApplyError, QuickApplyTypePopover } from "./QuickApplyTypePopover";

/** Type de base d'une cible, tel que `ghidraTypes.targetType` le rend. */
export interface EditableTargetType {
  path: string;
  name: string;
  kind: string;
  text: string;
  editable: boolean;
}

/** Cibles dont le service sait donner le type : celles de `types.apply` et les champs de type. */
export function isTargetTypeTarget(target: string | null | undefined): target is string {
  if (!target) return false;
  return isApplyTypeTarget(target) || /^\/type\/[^/]+\/field\/\d+$/.test(target);
}

function usable(result: unknown): result is EditableTargetType {
  const candidate = result as Partial<EditableTargetType> | null;
  return Boolean(candidate && typeof candidate.path === "string" && candidate.path.length > 0 && candidate.editable === true);
}

/**
 * Type éditable de la cible du menu contextuel, ou `null` (pas encore résolu, non éditable, sans type,
 * capacité absente). La résolution part dès que `target` est renseignée ; sans `target-type` **et**
 * `edit-type` dans la table, aucun appel n'est fait.
 */
export function useEditableTargetType(target: string | null, gate: CapabilityGate): EditableTargetType | null {
  const [resolved, setResolved] = useState<Record<string, EditableTargetType | null>>({});
  const enabled = gate.can("type", "target-type") && gate.can("type", "edit-type");

  useEffect(() => {
    const clear = () => setResolved({});
    window.addEventListener(TYPES_CHANGED_EVENT, clear);
    window.addEventListener(FUNCTION_CHANGED_EVENT, clear);
    return () => {
      window.removeEventListener(TYPES_CHANGED_EVENT, clear);
      window.removeEventListener(FUNCTION_CHANGED_EVENT, clear);
    };
  }, []);

  const known = target !== null && Object.prototype.hasOwnProperty.call(resolved, target);
  useEffect(() => {
    if (!enabled || !isTargetTypeTarget(target) || known) return;
    const controller = new AbortController();
    ghidraTypes
      .targetType(target, controller.signal)
      .then((result) => setResolved((current) => ({ ...current, [target]: usable(result) ? result : null })))
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return;
        // refus du service (`type-not-found`, `unsupported-target`) : définitif pour cette cible ; panne : on retentera
        if (cause instanceof GhidraTypesError && cause.status >= 400 && cause.status < 500) {
          setResolved((current) => ({ ...current, [target]: null }));
        }
      });
    return () => controller.abort();
  }, [enabled, known, target]);

  if (!enabled || target === null) return null;
  return resolved[target] ?? null;
}

/** Remplace dans `current` les lignes couvertes par `page` (adresses de son premier au dernier) puis la fusionne. */
export function replaceLinesRange(current: LinearLine[], page: LinearLine[]): LinearLine[] {
  if (page.length === 0) return current;
  const values = page.map((line) => Number.parseInt(line.address, 16));
  const low = Math.min(...values);
  const high = Math.max(...values);
  const kept = current.filter((line) => {
    const value = Number.parseInt(line.address, 16);
    return !(value >= low && value <= high);
  });
  return [...kept, ...page].sort((left, right) => Number.parseInt(left.address, 16) - Number.parseInt(right.address, 16));
}

/** Seules les lignes de données portent un type ; c'est aussi la seule cible d'un dépôt. */
export const isDataLine = (line: LinearLine | undefined | null): line is LinearLine => line?.kind === "data";

export const LISTING_DROP_CLASS = "outline-[1px] outline-horizon-glow bg-horizon-glow/15";

export interface ListingTypeActionsOptions {
  capabilities: CapabilityGate;
  lines: LinearLine[];
  selected: string | null;
  /** Listing en volet : les touches ne répondent que quand le focus est dans le volet. */
  sidePane: boolean;
  /** Relit les lignes à partir de cette adresse après une application réussie. */
  refresh?: (address: string) => void;
}

export interface ListingTypeActions {
  /** Gestionnaires de glisser-déposer à étaler sur le conteneur d'une ligne (rien pour une instruction). */
  rowProps(line: LinearLine): Record<string, unknown>;
  /** Classe de surbrillance du dépôt pour cette ligne (`""` sinon). */
  rowClass(line: LinearLine): string;
  /** Popover d'application et message d'état, à poser dans le rendu du Listing. */
  overlay: ReactNode;
  /** Ouvre le popover « Apply type… » sur la ligne de **données** à cette adresse (menu clic droit). */
  openApply(address: string): void;
}

export function useListingTypeActions({ capabilities, lines, selected, sidePane, refresh }: ListingTypeActionsOptions): ListingTypeActions {
  const [quickApply, setQuickApply] = useState<{ target: string; name: string } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [dropOver, setDropOver] = useState<string | null>(null);
  const canApply = capabilities.can("type", "apply-type");
  const refreshRef = useRef(refresh);
  refreshRef.current = refresh;

  // touche `T` sur la ligne de données sélectionnée
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() !== "t" || event.ctrlKey || event.metaKey || event.altKey) return;
      if (keyZone() === "view" || (sidePane && keyZone() !== "listing")) return;
      if (!canApply) return;
      const element = event.target as HTMLElement | null;
      if (element && (element.tagName === "INPUT" || element.tagName === "TEXTAREA" || element.isContentEditable)) return;
      if (quickApply) return;
      const line = lines.find((entry) => entry.address === selected);
      if (!line) return;
      event.preventDefault();
      if (!isDataLine(line)) {
        setNotice("Select a data line first.");
        return;
      }
      setNotice(null);
      setQuickApply({ target: `/address/${line.address}`, name: line.address });
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [canApply, lines, quickApply, selected, sidePane]);

  const dropOn = useCallback(async (line: LinearLine, typePath: string) => {
    try {
      const result = await applyTypeTo(`/address/${line.address}`, typePath);
      setNotice(`Applied ${result.after}`);
      refreshRef.current?.(line.address);
    } catch (cause) {
      setNotice(describeApplyError(cause));
    }
  }, []);

  const rowProps = (line: LinearLine): Record<string, unknown> => {
    if (!canApply || !isDataLine(line)) return {};
    const accepts = (event: ReactDragEvent<HTMLElement>) => Boolean(event.dataTransfer?.types?.includes(TYPE_DRAG_MIME));
    return {
      onDragEnter: (event: ReactDragEvent<HTMLElement>) => {
        if (!accepts(event)) return;
        event.preventDefault();
        setDropOver(line.address);
      },
      onDragOver: (event: ReactDragEvent<HTMLElement>) => {
        if (!accepts(event)) return;
        event.preventDefault();
        event.dataTransfer.dropEffect = "copy";
        setDropOver(line.address);
      },
      onDragLeave: () => setDropOver((current) => (current === line.address ? null : current)),
      onDrop: (event: ReactDragEvent<HTMLElement>) => {
        const typePath = event.dataTransfer?.getData(TYPE_DRAG_MIME);
        setDropOver(null);
        if (!typePath) return;
        event.preventDefault();
        void dropOn(line, typePath);
      },
    };
  };

  const overlay = (
    <>
      {notice ? (
        <p role="status" className="shrink-0 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz">
          {notice}
        </p>
      ) : null}
      {quickApply ? (
        <QuickApplyTypePopover
          target={quickApply.target}
          targetName={quickApply.name}
          onClose={() => setQuickApply(null)}
          onApplied={(result) => {
            setNotice(`Applied ${result.after}`);
            refreshRef.current?.(quickApply.name);
          }}
        />
      ) : null}
    </>
  );

  return {
    rowProps,
    rowClass: (line) => (dropOver === line.address ? ` ${LISTING_DROP_CLASS}` : ""),
    overlay,
    openApply: (address) => {
      if (!canApply || !isDataLine(lines.find((entry) => entry.address === address))) return;
      setNotice(null);
      setQuickApply({ target: `/address/${address}`, name: address });
    },
  };
}
