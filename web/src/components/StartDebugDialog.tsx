/**
 * Boîte de démarrage de l'émulation.
 *
 * Mode `process` : argv et entrée standard.
 * Mode `function` (E4) : entrée (préremplie avec la fonction affichée),
 * convention d'appel (`sysv` pour un ELF, `ms` pour un PE) et liste d'arguments
 * typés (`int`, `string`, `ptr`, `bytes`) — la forme exacte du contrat.
 *
 * Un PE en mode `process` est refusé par le service (`emu_unsupported_format`) :
 * le message du service s'affiche et la boîte propose de passer en mode fonction.
 */
import { useState } from "react";
import type { EmuArg } from "../lib/emu-api";
import type { StartInput } from "../lib/use-emu";

interface Props {
  projectName: string;
  initial?: StartInput | null;
  /** Fonction affichée, préremplie dans le champ `entry`. */
  defaultEntry?: string | null;
  /** Mode stdin retenu par projet (`tty` par défaut). */
  stdinMode?: "tty" | "pipe";
  /** Format du binaire : un PE impose la convention `ms`. */
  format?: string | null;
  error?: string | null;
  errorCode?: string | null;
  onCancel: () => void;
  onStart: (input: StartInput) => void;
}

const FIELD =
  "w-full rounded-md border border-glass-white-10 bg-glass-white-04 px-2 py-1 font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none";
const BUTTON = "rounded-md border border-glass-white-10 px-2 py-[1px] text-[calc(11px*var(--uv-ui-scale))]";

interface DraftArg {
  type: EmuArg["type"];
  value: string;
}

export function StartDebugDialog({
  projectName,
  initial = null,
  defaultEntry = null,
  stdinMode: initialStdinMode = "tty",
  format = null,
  error = null,
  errorCode = null,
  onCancel,
  onStart,
}: Props) {
  const [argv, setArgv] = useState((initial?.argv ?? []).join(" "));
  const [stdin, setStdin] = useState(initial?.stdin ?? "");
  const [stdinMode, setStdinMode] = useState<"tty" | "pipe">(initial?.stdinMode ?? initialStdinMode);
  const [mode, setMode] = useState<"process" | "function">(initial?.mode ?? "process");
  const [entry, setEntry] = useState(initial?.entry ?? defaultEntry ?? "");
  const [convention, setConvention] = useState<"sysv" | "ms">(
    initial?.convention ?? (format === "pe" ? "ms" : "sysv"),
  );
  const [args, setArgs] = useState<DraftArg[]>(
    (initial?.args ?? []).map((arg) => ({ type: arg.type, value: String(arg.value) })),
  );

  const toArgs = (): EmuArg[] =>
    args
      .filter((arg) => arg.value.trim().length > 0)
      .map((arg) =>
        arg.type === "int"
          ? { type: "int" as const, value: Number(arg.value.trim()) }
          : { type: arg.type, value: arg.value.trim() },
      );

  const switchToFunction = () => {
    setMode("function");
    if (format === "pe") setConvention("ms");
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50" data-start-dialog>
      <div
        role="dialog"
        aria-label="Start debug session"
        className="max-h-[80vh] w-[460px] overflow-auto rounded-xl border border-glass-white-10 bg-void-plum p-4 text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz"
      >
        <h2 className="mb-3 text-[calc(13px*var(--uv-ui-scale))] font-semibold">Debug — {projectName}</h2>

        {error ? (
          <div data-emu-error={errorCode ?? "error"} className="mb-3 rounded-md border border-danger-line bg-danger-tint px-2 py-1 text-danger">
            <p>{error}</p>
            {errorCode === "emu_unsupported_format" && mode === "process" ? (
              <button type="button" aria-label="Use function mode" className={`${BUTTON} mt-2 border-danger-line`} onClick={switchToFunction}>
                Use function mode
              </button>
            ) : null}
          </div>
        ) : null}

        <label className="mb-1 block text-dim-fog" htmlFor="emu-mode">
          Mode
        </label>
        <select id="emu-mode" aria-label="Mode" className={FIELD} value={mode} onChange={(event) => setMode(event.target.value as "process" | "function")}>
          <option value="process">Process</option>
          <option value="function">Function</option>
        </select>

        {mode === "process" ? (
          <>
            <label className="mb-1 mt-3 block text-dim-fog" htmlFor="emu-argv">
              Arguments (argv)
            </label>
            <input autoComplete="off" spellCheck={false} id="emu-argv" aria-label="Arguments" className={FIELD} value={argv} placeholder="arg1 arg2" onChange={(event) => setArgv(event.target.value)} />
            <label className="mb-1 mt-3 block text-dim-fog" htmlFor="emu-stdin">
              Stdin
            </label>
            <textarea autoComplete="off" spellCheck={false} id="emu-stdin" aria-label="Stdin" className={`${FIELD} h-16`} value={stdin} onChange={(event) => setStdin(event.target.value)} />

            <label className="mb-1 mt-3 block text-dim-fog" htmlFor="emu-stdin-mode">
              Stdin mode
            </label>
            <select
              id="emu-stdin-mode"
              aria-label="Stdin mode"
              className={FIELD}
              value={stdinMode}
              onChange={(event) => setStdinMode(event.target.value as "tty" | "pipe")}
            >
              <option value="tty">Terminal (line by line)</option>
              <option value="pipe">Pipe (all at once)</option>
            </select>
            <p className="mt-1 text-dim-fog">
              Terminal feeds stdin one line per read, like a terminal; Pipe gives the whole buffer at once.
            </p>
          </>
        ) : (
          <>
            <label className="mb-1 mt-3 block text-dim-fog" htmlFor="emu-entry">
              Entry
            </label>
            <input autoComplete="off" spellCheck={false} id="emu-entry" aria-label="Function entry" className={FIELD} value={entry} placeholder="0x401000" onChange={(event) => setEntry(event.target.value)} />

            <label className="mb-1 mt-3 block text-dim-fog" htmlFor="emu-convention">
              Convention
            </label>
            <select id="emu-convention" aria-label="Calling convention" className={FIELD} value={convention} onChange={(event) => setConvention(event.target.value as "sysv" | "ms")}>
              <option value="sysv">sysv (rdi, rsi, rdx, rcx, r8, r9)</option>
              <option value="ms">ms (rcx, rdx, r8, r9 + shadow space)</option>
            </select>

            <div className="mb-1 mt-3 flex items-center justify-between text-dim-fog">
              <span>Arguments</span>
              <button type="button" aria-label="Add argument" className={BUTTON} onClick={() => setArgs((current) => [...current, { type: "string", value: "" }])}>
                +
              </button>
            </div>
            {args.length === 0 ? <p className="text-dim-fog">No argument.</p> : null}
            <ul className="flex flex-col gap-1">
              {args.map((arg, index) => (
                <li key={index} className="flex items-center gap-2" data-emu-arg={index}>
                  <select
                    aria-label={`Argument ${index} type`}
                    className={`${FIELD} w-24 shrink-0`}
                    value={arg.type}
                    onChange={(event) =>
                      setArgs((current) => current.map((item, at) => (at === index ? { ...item, type: event.target.value as EmuArg["type"] } : item)))
                    }
                  >
                    <option value="int">int</option>
                    <option value="string">string</option>
                    <option value="ptr">ptr</option>
                    <option value="bytes">bytes</option>
                  </select>
                  <input
                    autoComplete="off"
                    spellCheck={false}
                    aria-label={`Argument ${index} value`}
                    className={FIELD}
                    value={arg.value}
                    placeholder={arg.type === "string" ? "AAAA" : "0x10"}
                    onChange={(event) => setArgs((current) => current.map((item, at) => (at === index ? { ...item, value: event.target.value } : item)))}
                  />
                  <button type="button" aria-label={`Remove argument ${index}`} className={`${BUTTON} shrink-0`} onClick={() => setArgs((current) => current.filter((_, at) => at !== index))}>
                    ×
                  </button>
                </li>
              ))}
            </ul>
          </>
        )}

        <div className="mt-4 flex justify-end gap-2">
          <button type="button" className={BUTTON} onClick={onCancel}>
            Cancel
          </button>
          <button
            type="button"
            aria-label="Start emulation"
            className="rounded-md border border-horizon-glow px-3 py-[3px] text-horizon-glow"
            onClick={() =>
              onStart({
                argv: argv.trim().length > 0 ? argv.trim().split(/\s+/) : [],
                stdin,
                stdinMode,
                mode,
                entry: mode === "function" && entry.trim().length > 0 ? entry.trim() : undefined,
                convention: mode === "function" ? convention : undefined,
                args: mode === "function" ? toArgs() : undefined,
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
