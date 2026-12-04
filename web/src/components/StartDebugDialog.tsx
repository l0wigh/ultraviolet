/**
 * Boîte de démarrage de l'émulation : arguments, entrée standard initiale et
 * mode (processus complet ou fonction isolée). Ouverte par le bouton « Debug »
 * ou par `F9` quand aucune session n'est active.
 */
import { useState } from "react";
import type { StartInput } from "../lib/use-emu";

interface Props {
  projectName: string;
  /** Dernier démarrage : relance préremplie après `exited` / `faulted`. */
  initial?: StartInput | null;
  onCancel: () => void;
  onStart: (input: StartInput) => void;
}

const FIELD =
  "w-full rounded border border-glass-white-10 bg-glass-white-04 px-2 py-1 font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none";

export function StartDebugDialog({ projectName, initial = null, onCancel, onStart }: Props) {
  const [argv, setArgv] = useState((initial?.argv ?? []).join(" "));
  const [stdin, setStdin] = useState(initial?.stdin ?? "");
  const [mode, setMode] = useState<"process" | "function">(initial?.mode ?? "process");

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50" data-start-dialog>
      <div role="dialog" aria-label="Start debug session" className="w-[420px] rounded-lg border border-glass-white-10 bg-prussian-deep p-4 text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz">
        <h2 className="mb-3 text-[calc(13px*var(--uv-ui-scale))] font-semibold">Debug — {projectName}</h2>
        <label className="mb-1 block text-dim-fog" htmlFor="emu-argv">
          Arguments (argv)
        </label>
        <input
          id="emu-argv"
          aria-label="Arguments"
          className={FIELD}
          value={argv}
          placeholder="hello"
          onChange={(event) => setArgv(event.target.value)}
        />
        <label className="mb-1 mt-3 block text-dim-fog" htmlFor="emu-stdin">
          Stdin
        </label>
        <textarea
          id="emu-stdin"
          aria-label="Stdin"
          className={`${FIELD} h-16`}
          value={stdin}
          onChange={(event) => setStdin(event.target.value)}
        />
        <label className="mb-1 mt-3 block text-dim-fog" htmlFor="emu-mode">
          Mode
        </label>
        <select
          id="emu-mode"
          aria-label="Mode"
          className={FIELD}
          value={mode}
          onChange={(event) => setMode(event.target.value as "process" | "function")}
        >
          <option value="process">Process</option>
          <option value="function">Function</option>
        </select>
        <div className="mt-4 flex justify-end gap-2">
          <button type="button" className="rounded-full border border-glass-white-10 px-3 py-[3px]" onClick={onCancel}>
            Cancel
          </button>
          <button
            type="button"
            aria-label="Start emulation"
            className="rounded-full border border-horizon-glow px-3 py-[3px] text-horizon-glow"
            onClick={() =>
              onStart({
                argv: argv.trim().length > 0 ? argv.trim().split(/\s+/) : [],
                stdin,
                mode,
              })
            }
          >
            Start
          </button>
        </div>
      </div>
    </div>
  );
}
