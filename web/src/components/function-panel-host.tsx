/**
 * Raccord Ghidra du panneau Function (G7) : hébergement + touche `F`, et entrées du menu contextuel
 * (convention d'appel, noreturn, « Create function here… », « Function… »). Tout le code neuf vit ici ;
 * `RizinWorkspace` n'en garde que des appels.
 *
 * Sur Ghidra, la table de capacités n'accorde pas `function.info` (lecture `rizin/function`) : l'état de la
 * fonction du menu vient de `GET /functions/<id>/attributes`, lu à l'ouverture du menu.
 */
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { functionEntryOf, ghidraFunction, GhidraFunctionError, type GhidraFunctionInfo } from "../api/ghidra-function";
import type { CapabilityGate } from "../lib/capabilities";
import { focusIsEditable } from "../lib/focus";
import { FunctionPanel, functionTargetOf } from "./FunctionPanel";
import { MenuItem } from "./MenuItem";

/* ------------------------------------------------------------------ *
 * Panneau : état d'ouverture, touche F
 * ------------------------------------------------------------------ */

export interface FunctionPanelHostOptions {
  functionId: string;
  functionName?: string;
  capabilities: CapabilityGate;
  refreshKey?: string | number;
  /** « Edit signature… » du panneau : ouvre l'éditeur existant sur cette cible. */
  openSignatureEditor?: (target: string, name: string) => void;
}

export interface FunctionPanelHost {
  /** Ouvre le panneau (fonction courante, ou la cible donnée par le menu). */
  open(target?: string, name?: string): void;
  /** Touche `F` / `f` hors champ et sans modificateur ; `true` si la touche est consommée. */
  handleKey(event: KeyboardEvent): boolean;
  /** À poser dans le rendu (dialogue) ; `null` tant que le panneau est fermé. */
  element: ReactNode;
}

export function useFunctionPanel(options: FunctionPanelHostOptions): FunctionPanelHost {
  const { functionId, functionName, capabilities, refreshKey, openSignatureEditor } = options;
  const [shown, setShown] = useState<{ target: string; name?: string } | null>(null);
  const allowed = capabilities.can("function", "attributes");

  // un changement de fonction courante ferme le panneau de l'ancienne
  useEffect(() => {
    setShown(null);
  }, [functionId]);

  const open = useCallback(
    (target?: string, name?: string) => {
      if (!allowed) return;
      setShown({ target: target ?? functionTargetOf(functionId), name: name ?? (target ? undefined : functionName) });
    },
    [allowed, functionId, functionName],
  );

  const handleKey = useCallback(
    (event: KeyboardEvent): boolean => {
      if (event.key !== "f" && event.key !== "F") return false;
      if (event.ctrlKey || event.metaKey || event.altKey || focusIsEditable() || !allowed) return false;
      event.preventDefault();
      open();
      return true;
    },
    [allowed, open],
  );

  const element = shown ? (
    <FunctionPanel
      functionId={shown.target}
      functionName={shown.name}
      capabilities={capabilities}
      refreshKey={refreshKey}
      onClose={() => setShown(null)}
      onEditSignature={
        openSignatureEditor
          ? () => {
              const { target, name } = shown;
              setShown(null);
              openSignatureEditor(target, name ?? "");
            }
          : undefined
      }
    />
  ) : null;

  return useMemo(() => ({ open, handleKey, element }), [open, handleKey, element]);
}

/* ------------------------------------------------------------------ *
 * Menu contextuel
 * ------------------------------------------------------------------ */

export type GhidraMenuState =
  | { target: string; status: "loading" }
  | { target: string; status: "function"; info: GhidraFunctionInfo }
  | { target: string; status: "none" }
  | { target: string; status: "error" };

const sameAddress = (a: string, b: string): boolean => {
  try {
    return BigInt(a) === BigInt(b);
  } catch {
    return a.toLowerCase() === b.toLowerCase();
  }
};

/** Vrai quand ce moteur lit l'état de la fonction du menu par `attributes` (Ghidra) et non par `rizin/function`. */
export function readsAttributes(capabilities: CapabilityGate): boolean {
  return !capabilities.can("function", "info") && capabilities.can("function", "attributes");
}

/**
 * État de la fonction visée par le menu ouvert : `function` (attributs lus), `none` (adresse qui n'est pas
 * une entrée de fonction : `404 function-not-found` ou autre adresse), `error`, `loading`. `null` : rien à lire
 * (menu fermé, cible sans adresse, ou moteur Rizin / table sans `attributes`).
 */
export function useGhidraFunctionMenu(target: string | null, capabilities: CapabilityGate): GhidraMenuState | null {
  const entry = target ? functionEntryOf(target) : null;
  const enabled = entry !== null && readsAttributes(capabilities);
  const [state, setState] = useState<GhidraMenuState | null>(null);

  useEffect(() => {
    if (!enabled || !target || !entry) {
      setState(null);
      return;
    }
    const controller = new AbortController();
    setState({ target, status: "loading" });
    ghidraFunction
      .attributes(entry, controller.signal)
      .then((info) => {
        if (controller.signal.aborted) return;
        // `/address/` : seule l'entrée d'une fonction est une fonction ; au milieu, « Create function here »
        const isEntry = target.startsWith("/function/") || sameAddress(info.address, entry);
        setState(isEntry ? { target, status: "function", info } : { target, status: "none" });
      })
      .catch((cause) => {
        if (controller.signal.aborted) return;
        const missing = cause instanceof GhidraFunctionError && cause.code === "function-not-found";
        setState({ target, status: missing ? "none" : "error" });
      });
    return () => controller.abort();
  }, [enabled, target, entry]);

  return state && state.target === target ? state : null;
}

/** « Create function here… » : Ghidra, cible `/address/…`, et pas une entrée de fonction (ou état inconnu faute de `attributes`). */
export function offersCreateHere(target: string, state: GhidraMenuState | null, capabilities: CapabilityGate): boolean {
  if (!target.startsWith("/address/") || capabilities.can("function", "info")) return false;
  if (!capabilities.can("function", "create-function")) return false;
  if (!capabilities.can("function", "attributes")) return true;
  return state?.status === "none";
}

function CallingConventionItem({
  info,
  onPick,
}: {
  info: GhidraFunctionInfo;
  onPick: (name: string) => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="relative">
      <button
        type="button"
        role="menuitem"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
        className="flex w-full items-center justify-between rounded-md px-2 py-1 text-left text-soft-quartz hover:bg-glass-white-04"
      >
        <span>Calling convention</span>
        <span aria-hidden="true">▸</span>
      </button>
      {open ? (
        <div role="menu" aria-label="Calling convention" className="ml-2 border-l border-glass-white-10 pl-1">
          {info.callingConventions.map((name) => (
            <button
              key={name}
              type="button"
              role="menuitemradio"
              aria-checked={name === info.callingConvention}
              onClick={() => onPick(name)}
              className="block w-full rounded-md px-2 py-1 text-left text-soft-quartz hover:bg-glass-white-04"
            >
              {name === info.callingConvention ? "✓ " : ""}
              {name}
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}

export interface GhidraMenuItemsOptions {
  target: string;
  state: GhidraMenuState | null;
  capabilities: CapabilityGate;
  close: () => void;
  run: (action: "set-cc" | "noreturn" | "clear-noreturn", target: string, value: string) => void;
  openPanel: (target: string, name: string) => void;
  createHere: (target: string) => void;
}

/** Entrées « édition » d'une fonction Ghidra : convention d'appel, noreturn, panneau ; et « Create function here… ». */
export function ghidraFunctionMenuItems(options: GhidraMenuItemsOptions): ReactNode[] {
  const { target, state, capabilities, close, run, openPanel, createHere } = options;
  const items: ReactNode[] = [];
  if (state?.status === "function") {
    const { info } = state;
    if (capabilities.can("function", "set-cc") && info.callingConventions.length > 0) {
      items.push(
        <CallingConventionItem
          key="cc"
          info={info}
          onPick={(name) => {
            close();
            run("set-cc", target, name);
          }}
        />,
      );
    }
    const noreturnAction = info.noReturn ? "clear-noreturn" : "noreturn";
    if (capabilities.can("function", noreturnAction)) {
      items.push(
        <MenuItem
          key="noreturn"
          onClick={() => {
            close();
            run(noreturnAction, target, "");
          }}
        >
          {info.noReturn ? "Clear noreturn" : "Mark as noreturn"}
        </MenuItem>,
      );
    }
    items.push(
      <MenuItem
        key="function-panel"
        shortcut="F"
        onClick={() => {
          close();
          openPanel(target, info.name);
        }}
      >
        Function attributes…
      </MenuItem>,
    );
  } else if (offersCreateHere(target, state, capabilities)) {
    items.push(
      <MenuItem key="create-fn" onClick={() => { close(); createHere(target); }}>
        Create function here…
      </MenuItem>,
    );
  }
  return items;
}
