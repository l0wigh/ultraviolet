/**
 * Raccord G8 de la vue C Ghidra : menus variable / appel, slice (`Shift+S`) avec barre et surlignage.
 * Tout le code neuf vit ici ; `CodeWorkspace` n'en garde que des appels (même découpage que
 * `function-panel-host.tsx`).
 *
 * - variable (`/function/<id>/local/<nom>`) : Split out as new variable, Merge variables…, Slice forward / backward ;
 * - appel (jeton fonction dont la ligne porte l'adresse de l'instruction) : Override call signature… ;
 * - `Shift+S` : slice forward sur la variable survolée, sinon sur le jeton sélectionné ; de nouveau : efface ;
 * - `Échap` : efface le slice.
 *
 * Les jetons sont identifiés par `spans[].id` (`t<index>`, contrat G8 § 0) : le DOM porte `data-token-id`.
 */
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type MouseEvent as ReactMouseEvent, type ReactNode } from "react";
import { ghidraDecompiler, type SliceDirection } from "../api/ghidra-decompiler";
import { notifyFunctionChanged } from "../api/ghidra-function";
import type { CodeDecompile, CodeSpan } from "../api/types";
import type { CapabilityGate } from "../lib/capabilities";
import { clearSliceHighlight, rangesForTokens, setSliceHighlight } from "../lib/slice-highlight";
import { CallOverridePopover } from "./CallOverridePopover";
import { MenuItem } from "./MenuItem";
import { MergeVariablePicker } from "./MergeVariablePicker";
import { SliceBar } from "./SliceBar";

/** Un équate nommé (`c.constant`) porte aussi une cible `/local/` : seuls les jetons variable / paramètre sont des variables. */
const isVariableToken = (span: CodeSpan): boolean => span.token === "c.variable" || span.token === "c.function_parameter";

/** `/function/<id>/local/<nom>` ou `/function/<id>/param/<n>` : la variable que vise un jeton. */
export function variableOf(target: string | undefined): { kind: "local" | "param"; name: string } | null {
  const match = /^\/function\/[^/]+\/(local|param)\/([^/]+)$/.exec(target ?? "");
  return match ? { kind: match[1] as "local" | "param", name: decodeURIComponent(match[2]!) } : null;
}

/** Texte affiché d'un span (positions du service sur la ligne de C). */
export function spanText(code: string, span: CodeSpan): string {
  return code.split("\n")[span.line]?.slice(span.start, span.end) ?? "";
}

/** Noms des variables locales de la fonction, sans doublon, dans l'ordre d'apparition. */
export function localVariableNames(spans: readonly CodeSpan[]): string[] {
  const names: string[] = [];
  for (const span of spans) {
    if (span.token !== "c.variable") continue; // une constante nommée par un equate porte aussi une cible /local/
    const variable = variableOf(span.target);
    if (variable?.kind === "local" && !names.includes(variable.name)) names.push(variable.name);
  }
  return names;
}

/** Un appel : jeton fonction vers une autre fonction, sur une ligne qui porte l'adresse de l'instruction. */
export function callSiteAddress(decompiled: CodeDecompile, span: CodeSpan): string | null {
  const isFunction = span.token === "c.function" || span.kind === "function";
  if (!isFunction || !span.target?.startsWith("/function/") || span.line === 0) return null;
  return decompiled.lines[span.line]?.addresses[0] ?? null;
}

export interface DecompilerAdvancedOptions {
  functionId: string;
  decompiled: CodeDecompile | null;
  capabilities: CapabilityGate;
  /** Seul le moteur Ghidra expose ces actions. */
  ghidra: boolean;
  /** Cible du jeton sélectionné (variable du C), repli de `Shift+S` quand rien n'est survolé. */
  selectedSpan: string | null;
  /** Conteneur du C affiché (vue scindée ou plein écran). */
  pane: () => HTMLElement | null;
  notify: (message: string) => void;
}

export interface DecompilerAdvanced {
  /** Barre de slice, à poser sous l'en-tête du C (`null` sans slice). */
  bar: ReactNode;
  /** Popovers (override d'appel, fusion de variables). */
  popovers: ReactNode;
  /** Entrées G8 du menu contextuel de la cible `m.target`. */
  menuItems: (m: { target: string; text: string; x: number; y: number }, close: () => void) => ReactNode[];
  /** `onMouseOver` du C : retient le jeton survolé. */
  onPointerOver: (event: ReactMouseEvent<HTMLElement>) => void;
  /** `onContextMenuCapture` du C : retient le jeton sur lequel le menu s'ouvre. */
  onContextMenuCapture: (event: ReactMouseEvent<HTMLElement>) => void;
  /** Clavier du C : `Shift+S`, `Échap` (slice affiché). `true` quand la touche est consommée. */
  handleKey: (event: KeyboardEvent) => boolean;
}

interface SliceState {
  tokenId: string;
  name: string;
  direction: SliceDirection;
  ids: string[];
  loading: boolean;
}

function tokenIdAt(event: ReactMouseEvent<HTMLElement>): string | null {
  const element = (event.target as HTMLElement).closest?.("[data-token-id]");
  return element?.getAttribute("data-token-id") ?? null;
}

export function useDecompilerAdvanced(options: DecompilerAdvancedOptions): DecompilerAdvanced {
  const { functionId, decompiled, capabilities, ghidra, selectedSpan, pane, notify } = options;
  const [slice, setSlice] = useState<SliceState | null>(null);
  const [override, setOverride] = useState<{ callAddress: string; callee: string; x: number; y: number } | null>(null);
  const [merge, setMerge] = useState<{ tokenId: string; target: string; name: string; x: number; y: number } | null>(null);
  const hovered = useRef<string | null>(null);
  const menuToken = useRef<string | null>(null);
  const request = useRef(0);

  const spans = decompiled?.spans;
  const byId = useMemo(() => {
    const map = new Map<string, CodeSpan>();
    for (const span of spans ?? []) if (span.id) map.set(span.id, span);
    return map;
  }, [spans]);

  const canSlice = ghidra && capabilities.can("decompiler", "slice");

  const clear = useCallback(() => {
    request.current += 1;
    setSlice(null);
  }, []);

  // Un autre C (fonction, rechargement après édition) : les identifiants de jetons ne valent plus.
  useEffect(() => {
    clear();
    setOverride(null);
    setMerge(null);
  }, [functionId, decompiled, clear]);

  // Surlignage : posé après chaque rendu du C tant qu'un slice est affiché (les `Range` suivent les nœuds).
  useLayoutEffect(() => {
    if (!slice || slice.loading) return;
    const container = pane();
    setSliceHighlight(container ? rangesForTokens(container, slice.ids) : []);
  });
  useEffect(() => {
    if (!slice) clearSliceHighlight();
  }, [slice]);
  useEffect(() => clearSliceHighlight, []);

  const runSlice = useCallback(
    async (span: CodeSpan, direction: SliceDirection) => {
      if (!span.id || !decompiled) return;
      const tokenId = span.id;
      const name = spanText(decompiled.code, span);
      const mine = ++request.current;
      setSlice((current) => ({ tokenId, name, direction, ids: current?.tokenId === tokenId ? current.ids : [], loading: true }));
      try {
        const result = await ghidraDecompiler.slice(functionId, tokenId, direction);
        if (request.current !== mine) return;
        setSlice({ tokenId, name, direction, ids: result.tokens, loading: false });
      } catch (cause) {
        if (request.current !== mine) return;
        setSlice(null);
        notify(cause instanceof Error ? cause.message : String(cause));
      }
    },
    [decompiled, functionId, notify],
  );

  const runEdit = useCallback(
    async (body: { action: "split-var" | "merge-vars"; target: string; value: string; token: string }) => {
      await ghidraDecompiler.edit(body);
      notifyFunctionChanged();
    },
    [],
  );

  /** Variable ciblée par `Shift+S` : survolée, sinon sélectionnée. */
  const slicedSpan = useCallback((): CodeSpan | null => {
    const hover = hovered.current ? byId.get(hovered.current) : undefined;
    if (hover && isVariableToken(hover) && variableOf(hover.target)) return hover;
    if (selectedSpan && variableOf(selectedSpan)) return (spans ?? []).find((span) => span.target === selectedSpan && span.id) ?? null;
    return null;
  }, [byId, selectedSpan, spans]);

  const handleKey = useCallback(
    (event: KeyboardEvent): boolean => {
      if (event.key === "Escape" && slice) {
        event.preventDefault();
        clear();
        return true;
      }
      if (event.key === "S" && event.shiftKey && !event.ctrlKey && !event.metaKey && !event.altKey && canSlice) {
        const span = slicedSpan();
        if (!span) return false;
        event.preventDefault();
        if (slice && slice.tokenId === span.id) clear();
        else void runSlice(span, "forward");
        return true;
      }
      return false;
    },
    [canSlice, clear, runSlice, slice, slicedSpan],
  );

  const menuItems = useCallback<DecompilerAdvanced["menuItems"]>(
    (m, close) => {
      if (!ghidra || !decompiled) return [];
      const span = menuToken.current ? byId.get(menuToken.current) : undefined;
      if (!span || span.target !== m.target) return [];
      const tokenId = span.id as string;
      const items: ReactNode[] = [];
      const variable = isVariableToken(span) ? variableOf(span.target) : null;
      if (variable) {
        if (variable.kind === "local" && capabilities.can("local-variable", "split-var")) {
          items.push(
            <MenuItem
              key="g8-split"
              onClick={() => {
                close();
                void runEdit({ action: "split-var", target: m.target, value: "", token: tokenId }).catch((cause) =>
                  notify(cause instanceof Error ? cause.message : String(cause)),
                );
              }}
            >
              Split out as new variable
            </MenuItem>,
          );
        }
        if (variable.kind === "local" && capabilities.can("local-variable", "merge-vars")) {
          items.push(
            <MenuItem
              key="g8-merge"
              onClick={() => {
                close();
                setMerge({ tokenId, target: m.target, name: variable.name, x: m.x, y: m.y });
              }}
            >
              Merge variables…
            </MenuItem>,
          );
        }
        if (canSlice) {
          items.push(
            <MenuItem key="g8-slice-forward" shortcut="Shift+S" onClick={() => { close(); void runSlice(span, "forward"); }}>
              Slice forward
            </MenuItem>,
            <MenuItem key="g8-slice-backward" onClick={() => { close(); void runSlice(span, "backward"); }}>
              Slice backward
            </MenuItem>,
          );
        }
      }
      const callAddress = callSiteAddress(decompiled, span);
      if (callAddress && capabilities.can("address", "call-override")) {
        items.push(
          <MenuItem
            key="g8-override"
            onClick={() => {
              close();
              setOverride({ callAddress, callee: spanText(decompiled.code, span), x: m.x, y: m.y });
            }}
          >
            Override call signature…
          </MenuItem>,
        );
      }
      return items;
    },
    [byId, canSlice, capabilities, decompiled, ghidra, notify, runEdit, runSlice],
  );

  const bar =
    slice && decompiled ? (
      <SliceBar
        direction={slice.direction}
        token={slice.name}
        count={slice.ids.length}
        loading={slice.loading}
        onDirection={(direction) => {
          const span = byId.get(slice.tokenId);
          if (span && direction !== slice.direction) void runSlice(span, direction);
        }}
        onClear={clear}
      />
    ) : null;

  const popovers = (
    <>
      {override ? (
        <CallOverridePopover
          callAddress={override.callAddress}
          calleeName={override.callee}
          anchor={{ x: override.x, y: override.y }}
          onClose={() => setOverride(null)}
          onApplied={() => {
            setOverride(null);
            notifyFunctionChanged();
          }}
        />
      ) : null}
      {merge ? (
        <MergeVariablePicker
          name={merge.name}
          candidates={localVariableNames(spans ?? []).filter((name) => name !== merge.name)}
          anchor={{ x: merge.x, y: merge.y }}
          onClose={() => setMerge(null)}
          onPick={async (other) => {
            await runEdit({ action: "merge-vars", target: merge.target, value: other, token: merge.tokenId });
            setMerge(null);
          }}
        />
      ) : null}
    </>
  );

  return {
    bar,
    popovers,
    menuItems,
    onPointerOver: (event) => {
      hovered.current = tokenIdAt(event);
    },
    onContextMenuCapture: (event) => {
      menuToken.current = tokenIdAt(event);
    },
    handleKey,
  };
}
