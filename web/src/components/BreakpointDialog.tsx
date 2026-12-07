/**
 * Édition d'un point d'arrêt : condition (`rcx==0`, `ZF==1`, `[rsp]==0x10`) et
 * action (`{"set": {"ZF": 1}}` avec poursuite automatique), telles que le
 * contrat les définit. Indispensable à la recette : le `jnz` de `0x1001922` est
 * parcouru 12 fois, seule une action `ZF=1` + auto-continue force la sortie.
 */
import { useState } from "react";
import type { EmuBreakpoint } from "../lib/emu-api";

interface Props {
  breakpoint: EmuBreakpoint;
  onCancel: () => void;
  onSave: (patch: Partial<EmuBreakpoint>) => void;
}

const FIELD =
  "w-full rounded border border-glass-white-10 bg-glass-white-04 px-2 py-1 font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none";

const FLAGS = ["CF", "PF", "AF", "ZF", "SF", "TF", "IF", "DF", "OF"];

export function BreakpointDialog({ breakpoint, onCancel, onSave }: Props) {
  const [condition, setCondition] = useState(breakpoint.condition ?? "");
  const [register, setRegister] = useState(Object.keys(breakpoint.action?.set ?? {})[0] ?? "");
  const [value, setValue] = useState(() => {
    const first = Object.values(breakpoint.action?.set ?? {})[0];
    return first === undefined ? "" : String(first);
  });
  const [autoContinue, setAutoContinue] = useState(breakpoint.autoContinue ?? false);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50" data-breakpoint-dialog>
      <div role="dialog" aria-label={`Breakpoint ${breakpoint.address}`} className="w-[380px] rounded-lg border border-glass-white-10 bg-void-plum p-4 text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz">
        <h2 className="mb-3 text-[calc(13px*var(--uv-ui-scale))] font-semibold">Breakpoint {breakpoint.address}</h2>

        <label className="mb-1 block text-dim-fog" htmlFor="bp-condition">
          Condition
        </label>
        <input
          autoComplete="off"
          spellCheck={false}
          id="bp-condition"
          aria-label="Breakpoint condition"
          className={FIELD}
          placeholder="rcx==0"
          value={condition}
          onChange={(event) => setCondition(event.target.value)}
        />

        <div className="mt-3 flex gap-2">
          <div className="min-w-0 flex-1">
            <label className="mb-1 block text-dim-fog" htmlFor="bp-register">
              Action · register
            </label>
            <select id="bp-register" aria-label="Breakpoint action register" className={FIELD} value={register} onChange={(event) => setRegister(event.target.value)}>
              <option value="">none</option>
              {FLAGS.map((flag) => (
                <option key={flag} value={flag}>
                  {flag}
                </option>
              ))}
              <option value="rax">rax</option>
              <option value="rcx">rcx</option>
              <option value="rdx">rdx</option>
            </select>
          </div>
          <div className="min-w-0 flex-1">
            <label className="mb-1 block text-dim-fog" htmlFor="bp-value">
              Value
            </label>
            <input autoComplete="off" spellCheck={false} id="bp-value" aria-label="Breakpoint action value" className={FIELD} placeholder="1" value={value} onChange={(event) => setValue(event.target.value)} />
          </div>
        </div>

        <label className="mt-3 flex items-center gap-2 text-dim-fog">
          <input type="checkbox" aria-label="Breakpoint auto continue" checked={autoContinue} onChange={(event) => setAutoContinue(event.target.checked)} />
          Auto-continue
        </label>

        <div className="mt-4 flex justify-end gap-2">
          <button type="button" className="rounded-full border border-glass-white-10 px-3 py-[3px]" onClick={onCancel}>
            Cancel
          </button>
          <button
            type="button"
            aria-label="Save breakpoint"
            className="rounded-full border border-horizon-glow px-3 py-[3px] text-horizon-glow"
            onClick={() =>
              onSave({
                condition: condition.trim().length > 0 ? condition.trim() : null,
                action: register.length > 0 ? { set: { [register]: Number(value.trim() || "1") } } : null,
                autoContinue,
              })
            }
          >
            Save
          </button>
        </div>
      </div>
    </div>
  );
}
