/**
 * Points d'arrêt et watchpoints de la session : liste, suppression, et édition
 * de la condition / action (le clic droit sur une pastille du code ouvre la
 * même boîte).
 */
import type { EmuBreakpoint, EmuWatchpoint } from "../lib/emu-api";

interface Props {
  breakpoints: EmuBreakpoint[];
  watchpoints: EmuWatchpoint[];
  active: boolean;
  onEdit: (address: string) => void;
  onRemove: (address: string) => void;
  onGoTo: (address: string) => void;
  onRemoveWatch: (address: string) => void;
}

const describe = (bp: EmuBreakpoint): string => {
  const parts: string[] = [];
  if (bp.condition) parts.push(`if ${bp.condition}`);
  const set = bp.action?.set ? Object.entries(bp.action.set).map(([key, value]) => `${key}=${value}`) : [];
  if (set.length > 0) parts.push(`set ${set.join(", ")}`);
  if (bp.autoContinue) parts.push("auto-continue");
  return parts.join(" · ");
};

export function BreakpointsPanel({ breakpoints, watchpoints, active, onEdit, onRemove, onGoTo, onRemoveWatch }: Props) {
  return (
    <div data-breakpoints className="h-full overflow-auto p-2 text-[calc(11px*var(--uv-ui-scale))]">
      {breakpoints.length === 0 ? <p className="text-dim-fog">No breakpoint. Select a line and press F2.</p> : null}
      <ul className="flex flex-col gap-1">
        {breakpoints.map((bp) => (
          <li key={bp.address} data-breakpoint={bp.address} className="flex min-w-0 items-center gap-2">
            <span aria-hidden="true" className="shrink-0 text-emu-bp">
              ●
            </span>
            <button type="button" className="uv-code shrink-0 text-soft-quartz" onClick={() => onGoTo(bp.address)}>
              {bp.address}
            </button>
            <span className="min-w-0 flex-1 truncate text-dim-fog">{describe(bp)}</span>
            <button type="button" aria-label={`Edit breakpoint ${bp.address}`} className="shrink-0 whitespace-nowrap rounded-full border border-glass-white-10 px-2 py-[1px]" onClick={() => onEdit(bp.address)} disabled={!active}>
              Condition / Action…
            </button>
            <button type="button" aria-label={`Remove breakpoint ${bp.address}`} className="shrink-0 whitespace-nowrap rounded-full border border-glass-white-10 px-2 py-[1px]" onClick={() => onRemove(bp.address)}>
              Remove
            </button>
          </li>
        ))}
      </ul>

      <h3 className="mt-3 text-dim-fog">Watchpoints</h3>
      {watchpoints.length === 0 ? <p className="text-dim-fog">No watchpoint.</p> : null}
      <ul className="flex flex-col gap-1">
        {watchpoints.map((watch) => (
          <li key={`${watch.address}-${watch.access}`} data-watchpoint={watch.address} className="flex min-w-0 items-center gap-2">
            <span aria-hidden="true" className="shrink-0 text-warning">
              ◆
            </span>
            <button type="button" className="uv-code shrink-0 text-soft-quartz" onClick={() => onGoTo(watch.address)}>
              {watch.address}
            </button>
            <span className="min-w-0 flex-1 truncate text-dim-fog">
              {watch.size > 0 ? `${watch.size} byte(s) · ${watch.access}` : "address only"}
            </span>
            <button type="button" aria-label={`Remove watchpoint ${watch.address}`} className="shrink-0 whitespace-nowrap rounded-full border border-glass-white-10 px-2 py-[1px]" onClick={() => onRemoveWatch(watch.address)}>
              Remove
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}
