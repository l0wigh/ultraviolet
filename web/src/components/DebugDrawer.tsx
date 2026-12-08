/**
 * Tiroir Debug, en bas. Hauteur par défaut : barre d'onglets + ligne eflags +
 * cinq lignes de registres, le reste défile. Une poignée fine permet de
 * l'agrandir jusqu'à la moitié de la fenêtre ; la hauteur est mémorisée dans
 * les préférences de mise en page (`uv.layout.debugDrawer`).
 *
 * Onglets : Registres, Pile, Mémoire, Console, Points d'arrêt, Trace.
 * Les textes suivent `--uv-ui-scale` ; les valeurs hexadécimales portent
 * `.uv-code` (donc `--uv-code-size`).
 */
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { EmuBreakpoint, EmuState, EmuWatchpoint } from "../lib/emu-api";
import { setLayoutPrefs, useLayoutPrefs } from "../lib/layout-prefs";
import { BreakpointsPanel } from "./BreakpointsPanel";
import { EmuConsole } from "./EmuConsole";
import { MemoryPanel } from "./MemoryPanel";
import { RegistersPanel } from "./RegistersPanel";
import { StackPanel } from "./StackPanel";
import { TracePanel } from "./TracePanel";
import { useRovingTabindex } from "../lib/use-roving-tabindex";

export type DebugTab = "registers" | "stack" | "memory" | "console" | "breakpoints" | "trace";

const TABS: { id: DebugTab; label: string }[] = [
  { id: "registers", label: "Registers" },
  { id: "stack", label: "Stack" },
  { id: "memory", label: "Memory" },
  { id: "console", label: "Console" },
  { id: "breakpoints", label: "Breakpoints" },
  { id: "trace", label: "Trace" },
];

/** Nombre de lignes de registres visibles par défaut. */
export const DEBUG_DEFAULT_ROWS = 5;
/** Pas des flèches haut/bas sur la poignée (px). */
export const DEBUG_DRAWER_STEP = 16;

/** Châssis de la barre d'onglets : py liste 4+4, py bouton 2+2, filet bas 1. */
const TAB_CHROME = 13;
/** Boutons eflags : py 1+1 et bordure 1+1. */
const EFLAGS_CHROME = 4;
/** Panneau registres : p-2 haut/bas (16) et marge mb-2 sous eflags (8). */
const REGISTER_CHROME = 24;

/**
 * Hauteur par défaut du tiroir, à partir des hauteurs de ligne **réelles**
 * mesurées dans le DOM (onglets, eflags, une ligne de registre). La formule
 * reste disponible pour le rendu initial et les tests sans mise en page.
 */
export function defaultDebugDrawerHeight(tabLine: number, eflagsLine: number, registerRow: number): number {
  return tabLine + TAB_CHROME + eflagsLine + EFLAGS_CHROME + DEBUG_DEFAULT_ROWS * registerRow + REGISTER_CHROME;
}

/** Estimation initiale depuis les variables CSS, corrigée par la mesure. */
function cssFallbackHeight(): number {
  if (typeof window === "undefined") return defaultDebugDrawerHeight(18, 24, 24);
  const style = getComputedStyle(document.documentElement);
  const row = parseFloat(style.getPropertyValue("--uv-code-row")) || 24;
  const scale = parseFloat(style.getPropertyValue("--uv-ui-scale")) || 1;
  return defaultDebugDrawerHeight(Math.max(18, Math.round(18 * scale)), row, row);
}

const clampHeight = (value: number, min: number, max: number) => Math.min(max, Math.max(min, value));

interface Props {
  state: EmuState | null;
  active: boolean;
  breakpoints: EmuBreakpoint[];
  watchpoints?: EmuWatchpoint[];
  tab: DebugTab;
  onTab: (tab: DebugTab) => void;
  memoryAddress: string;
  onSetRegister: (name: string, value: string) => void;
  onFollow: (address: string) => void;
  onOpenData: (address: string) => void;
  onEditBreakpoint: (address: string) => void;
  onRemoveBreakpoint: (address: string) => void;
  onGoTo: (address: string) => void;
  onStdin: (text: string) => void;
  onWatch?: (address: string, size: number, access: "r" | "w" | "rw") => void;
  onMakePatch?: (address: string, size: number) => void;
  onEditByte?: (address: string, hex: string) => void;
  onRemoveWatch?: (address: string) => void;
  notice?: string | null;
  onNotice?: (message: string | null) => void;
  symbols?: (address: string) => string | null;
}

export function DebugDrawer({
  state,
  active,
  breakpoints,
  watchpoints = [],
  tab,
  onTab,
  memoryAddress,
  onSetRegister,
  onFollow,
  onOpenData,
  onEditBreakpoint,
  onRemoveBreakpoint,
  onGoTo,
  onStdin,
  onWatch,
  onMakePatch,
  onEditByte,
  onRemoveWatch,
  notice = null,
  onNotice,
  symbols,
}: Props) {
  const roving = useRovingTabindex(
    TABS.findIndex((entry) => entry.id === tab),
    TABS.length,
  );
  const prefs = useLayoutPrefs();
  const section = useRef<HTMLElement | null>(null);
  const [measuredDefault, setMeasuredDefault] = useState<number | null>(null);
  const [liveHeight, setLiveHeight] = useState<number | null>(null);
  const [dragging, setDragging] = useState(false);
  const drag = useRef<{ pointer: number; height: number; next: number } | null>(null);
  const [viewportHeight, setViewportHeight] = useState(() =>
    typeof window === "undefined" ? 900 : window.innerHeight,
  );
  const fallback = cssFallbackHeight();
  const defaultHeight = measuredDefault ?? fallback;

  // Mesure réelle : onglets + eflags + une ligne de registre + châssis du panneau.
  // Tant que les registres ne sont pas rendus (autre onglet), l'estimation CSS tient.
  useLayoutEffect(() => {
    const root = section.current;
    if (!root) return;
    const tablist = root.querySelector<HTMLElement>('[role="tablist"]');
    const panel = root.querySelector<HTMLElement>("[data-registers]");
    const eflags = panel?.querySelector<HTMLElement>("[data-eflags]");
    const row = panel?.querySelector<HTMLElement>("tr[data-register]");
    if (!tablist || !panel || !eflags || !row) return;
    const tabLine = tablist.getBoundingClientRect().height;
    const eflagsLine = eflags.getBoundingClientRect().height;
    const registerRow = row.getBoundingClientRect().height;
    if (tabLine <= 0 || eflagsLine <= 0 || registerRow <= 0) return;
    const style = getComputedStyle(panel);
    const padding = (parseFloat(style.paddingTop) || 0) + (parseFloat(style.paddingBottom) || 0);
    const gap = parseFloat(getComputedStyle(eflags).marginBottom) || 0;
    const next = Math.round(tabLine + padding + eflagsLine + gap + DEBUG_DEFAULT_ROWS * registerRow);
    setMeasuredDefault((previous) => (previous === next ? previous : next));
  }, [tab, prefs.uiSize, prefs.codeSize, Boolean(state)]);

  useEffect(() => {
    const onResize = () => setViewportHeight(window.innerHeight);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  const maxHeight = Math.max(defaultHeight, Math.round(viewportHeight * 0.5));
  const stored = prefs.debugDrawerHeight > 0 ? prefs.debugDrawerHeight : null;
  const height = clampHeight(liveHeight ?? stored ?? defaultHeight, defaultHeight, maxHeight);

  const endDrag = () => {
    if (!drag.current) return;
    const next = drag.current.next;
    drag.current = null;
    setDragging(false);
    document.body.style.userSelect = "";
    document.body.style.cursor = "";
    setLayoutPrefs({ debugDrawerHeight: Math.round(next) });
    setLiveHeight(null);
  };

  useEffect(
    () => () => {
      document.body.style.userSelect = "";
      document.body.style.cursor = "";
    },
    [],
  );

  return (
    <section
      ref={section}
      data-debug-drawer
      aria-label="Debug panels"
      className="uv-island relative flex shrink-0 flex-col"
      style={{ height: Math.round(height) }}
    >
      <div
        role="separator"
        aria-orientation="horizontal"
        aria-label="Resize debug drawer"
        aria-valuenow={Math.round(height)}
        aria-valuemin={Math.round(defaultHeight)}
        aria-valuemax={Math.round(maxHeight)}
        tabIndex={0}
        data-debug-resize=""
        data-dragging={dragging ? "true" : undefined}
        onPointerDown={(event) => {
          event.preventDefault();
          if (typeof event.currentTarget.setPointerCapture === "function") {
            event.currentTarget.setPointerCapture(event.pointerId);
          }
          drag.current = { pointer: event.clientY, height, next: height };
          setDragging(true);
          document.body.style.userSelect = "none";
          document.body.style.cursor = "row-resize";
        }}
        onPointerMove={(event) => {
          const current = drag.current;
          if (!current) return;
          // glisser vers le haut agrandit le tiroir
          const next = clampHeight(current.height + (current.pointer - event.clientY), defaultHeight, maxHeight);
          current.next = next;
          setLiveHeight(next);
        }}
        onPointerUp={endDrag}
        onPointerCancel={endDrag}
        onKeyDown={(event) => {
          if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
          event.preventDefault();
          const direction = event.key === "ArrowUp" ? 1 : -1;
          const next = clampHeight(height + direction * DEBUG_DRAWER_STEP, defaultHeight, maxHeight);
          setLiveHeight(null);
          setLayoutPrefs({ debugDrawerHeight: Math.round(next) });
        }}
        onDoubleClick={() => {
          setLiveHeight(null);
          setLayoutPrefs({ debugDrawerHeight: 0 });
        }}
        className="group absolute inset-x-0 top-0 z-10 flex h-[6px] cursor-row-resize items-center justify-center outline-none focus-visible:bg-horizon-glow/30"
      >
        <span
          aria-hidden="true"
          className="h-[2px] w-9 rounded-full bg-border transition group-hover:bg-iris-bright group-data-[dragging]:bg-iris-bright"
        />
      </div>

      <div
        ref={roving.ref}
        onKeyDown={roving.onKeyDown}
        role="tablist"
        aria-label="Debug panels"
        className="side-tabs flex-wrap min-w-0 max-w-full shrink-0 border-b border-glass-white-10 px-2 py-1"
      >
        {TABS.map((entry, index) => (
          <button
            key={entry.id}
            type="button"
            role="tab"
            {...roving.itemProps(index)}
            data-debug-tab={entry.id}
            aria-selected={tab === entry.id}
            className={[
              "shrink-0 whitespace-nowrap rounded-full px-2 py-[2px] text-[calc(11px*var(--uv-ui-scale))] transition",
              tab === entry.id ? "bg-elevated text-t1" : "text-dim-fog hover:text-soft-quartz",
            ].join(" ")}
            onClick={() => onTab(entry.id)}
          >
            {entry.label}
          </button>
        ))}
      </div>
      <div className="min-h-0 flex-1 overflow-hidden">
        {tab === "registers" && state ? (
          <RegistersPanel state={state} onSetRegister={onSetRegister} onFollow={onFollow} />
        ) : null}
        {tab === "stack" ? <StackPanel active={active} seq={state?.seq} onFollow={onFollow} symbols={symbols} /> : null}
        {tab === "memory" ? (
          <MemoryPanel
            active={active}
            address={memoryAddress}
            seq={state?.seq}
            onWatch={onWatch ?? (() => undefined)}
            onMakePatch={onMakePatch ?? (() => undefined)}
            onEditByte={onEditByte ?? (() => undefined)}
            notice={notice}
            onNotice={onNotice ?? (() => undefined)}
          />
        ) : null}
        {tab === "console" ? (
          <EmuConsole active={active} finished={state?.status === "exited" || state?.status === "faulted"} onStdin={onStdin} />
        ) : null}
        {tab === "breakpoints" ? (
          <BreakpointsPanel
            breakpoints={breakpoints}
            watchpoints={watchpoints}
            active={active}
            onEdit={onEditBreakpoint}
            onRemove={onRemoveBreakpoint}
            onGoTo={onGoTo}
            onRemoveWatch={onRemoveWatch ?? (() => undefined)}
          />
        ) : null}
        {tab === "trace" ? <TracePanel active={active} seq={state?.seq} onGoTo={onGoTo} /> : null}
        {tab === "registers" && !state ? (
          <div className="p-2 text-dim-fog text-[calc(11px*var(--uv-ui-scale))]">No state yet.</div>
        ) : null}
        {/* onOpenData est utilisé par les panneaux qui distinguent code et données */}
        <span hidden data-open-data={typeof onOpenData} />
      </div>
    </section>
  );
}
