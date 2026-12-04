/**
 * Tiroir Debug, en bas : **hauteur fixe**, seulement fermable (même règle que la
 * barre latérale, voulue par Thomas — pas de redimensionnement).
 *
 * Onglets : Registres, Pile, Mémoire, Console, Points d'arrêt, Trace.
 * Les textes suivent `--uv-ui-scale` ; les valeurs hexadécimales portent
 * `.uv-code` (donc `--uv-code-size`).
 */
import { useEffect, useState } from "react";
import { emuApi, type EmuEvent, type EmuState } from "../lib/emu-api";
import type { EmuBreakpoint } from "../lib/emu-api";
import { BreakpointsPanel } from "./BreakpointsPanel";
import { EmuConsole } from "./EmuConsole";
import { MemoryPanel } from "./MemoryPanel";
import { RegistersPanel } from "./RegistersPanel";
import { StackPanel } from "./StackPanel";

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
  symbols?: (address: string) => string | null;
}

function TracePanel({ active, seq }: { active: boolean; seq?: number }) {
  const [events, setEvents] = useState<EmuEvent[]>([]);
  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    const controller = new AbortController();
    void emuApi
      .events(0, controller.signal)
      .then((result) => {
        if (!cancelled) setEvents(result.events ?? []);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [active, seq]);
  if (events.length === 0) {
    return <div className="p-2 text-dim-fog text-[calc(11px*var(--uv-ui-scale))]">No events yet.</div>;
  }
  return (
    <div data-emu-trace className="h-full overflow-auto p-2 text-[calc(11px*var(--uv-ui-scale))]">
      {events.map((event) => (
        <div key={`${event.seq}-${event.pc}`} data-emu-event={event.kind} className="uv-code flex gap-2 whitespace-pre">
          <span className="text-dim-fog">{event.pc}</span>
          <span className="text-ash-lilac">{event.kind}</span>
          <span className="truncate text-soft-quartz">{event.text}</span>
        </div>
      ))}
    </div>
  );
}

export function DebugDrawer({
  state,
  active,
  breakpoints,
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
  symbols,
}: Props) {
  return (
    <section
      data-debug-drawer
      aria-label="Debug panels"
      className="flex shrink-0 flex-col border-t border-glass-white-10 bg-glass-white-02"
      style={{ height: DEBUG_DRAWER_HEIGHT }}
    >
      <div className="side-tabs flex-wrap min-w-0 max-w-full shrink-0 border-b border-glass-white-10 px-2 py-1">
        {TABS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            role="tab"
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
        {tab === "memory" ? <MemoryPanel active={active} address={memoryAddress} seq={state?.seq} /> : null}
        {tab === "console" ? (
          <EmuConsole active={active} finished={state?.status === "exited" || state?.status === "faulted"} onStdin={onStdin} />
        ) : null}
        {tab === "breakpoints" ? (
          <BreakpointsPanel breakpoints={breakpoints} active={active} onEdit={onEditBreakpoint} onRemove={onRemoveBreakpoint} onGoTo={onGoTo} />
        ) : null}
        {tab === "trace" ? <TracePanel active={active} seq={state?.seq} /> : null}
        {tab === "registers" && !state ? (
          <div className="p-2 text-dim-fog text-[calc(11px*var(--uv-ui-scale))]">No state yet.</div>
        ) : null}
        {/* onOpenData est utilisé par les panneaux qui distinguent code et données */}
        <span hidden data-open-data={typeof onOpenData} />
      </div>
    </section>
  );
}
