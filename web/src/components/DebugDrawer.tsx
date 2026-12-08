/**
 * Tiroir Debug, en bas : **hauteur fixe**, seulement fermable (même règle que la
 * barre latérale, voulue par Thomas — pas de redimensionnement).
 *
 * Onglets : Registres, Pile, Mémoire, Console, Points d'arrêt, Trace.
 * Les textes suivent `--uv-ui-scale` ; les valeurs hexadécimales portent
 * `.uv-code` (donc `--uv-code-size`).
 */
import type { EmuBreakpoint, EmuState, EmuWatchpoint } from "../lib/emu-api";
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

export const DEBUG_DRAWER_HEIGHT = 260;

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
  return (
    <section
      data-debug-drawer
      aria-label="Debug panels"
      className="flex shrink-0 flex-col border-t border-glass-white-10 bg-glass-white-02"
      style={{ height: DEBUG_DRAWER_HEIGHT }}
    >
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
              tab === entry.id ? "bg-glass-white-10 text-soft-quartz" : "text-dim-fog hover:text-soft-quartz",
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
