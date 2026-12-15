/**
 * Colonne droite du tiroir Scripts (G12) : état du run, journal (stdout / stderr), bandeaux
 * `Program modified` + `Undo` et erreur. Aucun détail interne du service à l'écran.
 */
import { useEffect, useRef, useState } from "react";
import { scriptStatusText, type ScriptRunView } from "../lib/use-script-run";
import { CANCEL_CLASS } from "./InlineEditor";
import { SECONDARY_CLASS } from "./InlineRefPopover";

interface Props {
  run: ScriptRunView | null;
  /** Échec avant le run (déjà en cours, script introuvable…) ou de l'annulation. */
  notice?: string | null;
  onUndo: () => void;
  undoing?: boolean;
  onClear: () => void;
}

export function ScriptOutputPane({ run, notice = null, onUndo, undoing = false, onClear }: Props) {
  const log = useRef<HTMLDivElement | null>(null);
  const [copied, setCopied] = useState(false);
  const lineCount = run?.lines.length ?? 0;

  // le journal suit la fin du flux
  useEffect(() => {
    const element = log.current;
    if (element) element.scrollTop = element.scrollHeight;
  }, [lineCount]);

  const copy = () => {
    const text = (run?.lines ?? []).map((line) => line.text).join("");
    void navigator.clipboard?.writeText(text).then(
      () => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1500);
      },
      () => undefined,
    );
  };

  const failure = run?.phase === "failed" ? (run.error ?? "The script failed.") : null;
  const banner = notice ?? failure;

  return (
    <div data-script-output="" className="flex min-h-0 min-w-0 flex-col border-l border-border">
      <div className="flex min-h-[36px] shrink-0 items-center justify-between gap-2 border-b border-border px-3">
        <span className="flex min-w-0 items-baseline gap-2 whitespace-nowrap">
          <span className="text-[calc(12px*var(--uv-ui-scale))] font-medium text-t1">Output</span>
          <span data-script-status="" aria-live="polite" className="text-[calc(11.5px*var(--uv-ui-scale))] text-t2">
            {scriptStatusText(run)}
          </span>
        </span>
        <span className="flex shrink-0 items-center gap-1">
          <button type="button" onClick={copy} disabled={lineCount === 0} className={`${CANCEL_CLASS} disabled:opacity-50`}>
            {copied ? "Copied" : "Copy"}
          </button>
          <button type="button" onClick={onClear} disabled={!run} className={`${CANCEL_CLASS} disabled:opacity-50`}>
            Clear
          </button>
        </span>
      </div>

      {run?.programModified ? (
        <div
          data-script-banner="modified"
          className="mx-2 mt-2 flex shrink-0 items-center justify-between gap-2 rounded-md border border-success-line bg-success-tint/15 px-2 py-1 text-[calc(11.5px*var(--uv-ui-scale))] text-success"
        >
          <span>{run.undone ? "Change undone" : "Program modified"}</span>
          {!run.undone && run.undoable ? (
            <button type="button" onClick={onUndo} disabled={undoing} className={SECONDARY_CLASS}>
              Undo
            </button>
          ) : null}
        </div>
      ) : null}

      {banner ? (
        <div
          role="alert"
          data-script-banner="error"
          className="mx-2 mt-2 shrink-0 rounded-md border border-danger-line bg-danger-tint/15 px-2 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] leading-[1.35] text-danger"
        >
          {banner}
        </div>
      ) : null}

      <div
        ref={log}
        role="log"
        aria-label="Script output"
        className="m-2 min-h-0 flex-1 overflow-auto rounded-md border border-glass-white-04 bg-well p-2 font-mono text-[calc(11.5px*var(--uv-ui-scale))] leading-[18px]"
      >
        {lineCount === 0 ? (
          <p className="text-t3">No output yet.</p>
        ) : (
          run?.lines.map((line) => (
            <div key={line.seq} data-fd={line.fd} className={`whitespace-pre-wrap break-words ${line.fd === 2 ? "text-danger" : "text-t1"}`}>
              {line.text.replace(/\n$/, "") || " "}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
