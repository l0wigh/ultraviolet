import { useEffect, useRef, useState, type DragEvent } from "react";
import { GhidraTypesError, ghidraTypes, notifyTypesChanged, type GhidraTypeDetail } from "../api/ghidra-types";
import { CANCEL_CLASS, CARD_BODY_CLASS, CARD_CLASS, CARD_HEAD_CLASS, CARD_TITLE_CLASS, SAVE_CLASS } from "./InlineEditor";
import { TypeKindBadge, formatTypeSize } from "./TypeKindBadge";

/** Délai avant l'aperçu `dryRun` après une frappe (le service compile à chaque appel). */
const PREVIEW_DELAY_MS = 250;

type Input = { file: File } | { source: string };

interface Props {
  onClose: () => void;
  /** Après un import réussi (en plus de `notifyTypesChanged`) : nombre de types écrits. */
  onImported?: (count: number) => void;
}

/** `Line 3, col 14: CParser error — <message>` ; sans position (0), le message seul. */
function parseErrorText(error: unknown): string {
  if (error instanceof GhidraTypesError && error.code === "invalid-declaration") {
    const where = error.line ? `Line ${error.line}, col ${error.column ?? 0}: ` : "";
    return `${where}CParser error — ${error.message}`;
  }
  return error instanceof Error ? error.message : String(error);
}

/** Import d'un `.h` (SPEC § 1.4) : fichier déposé ou C collé, aperçu des types avant écriture. */
export function HeaderImportModal({ onClose, onImported }: Props) {
  const [source, setSource] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<{ count: number; types: GhidraTypeDetail[] } | null>(null);
  const [parsing, setParsing] = useState(false);
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const picker = useRef<HTMLInputElement>(null);
  const area = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    area.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  const input: Input | null = file ? { file } : source.trim() ? { source } : null;

  // Aperçu : rien n'est créé (`dryRun`), la liste annonce exactement ce que « Import » écrira.
  useEffect(() => {
    setPreview(null);
    setError(null);
    if (!input) {
      setParsing(false);
      return;
    }
    setParsing(true);
    const controller = new AbortController();
    const timer = setTimeout(() => {
      ghidraTypes
        .parseHeader(input, true, controller.signal)
        .then((result) => {
          setPreview({ count: result.count, types: result.types });
          setParsing(false);
        })
        .catch((cause: unknown) => {
          if (controller.signal.aborted) return;
          setError(parseErrorText(cause));
          setParsing(false);
        });
    }, PREVIEW_DELAY_MS);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
    // `input` est dérivé de `file` et `source`
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [file, source]);

  const count = preview?.count ?? 0;
  const busy = parsing || importing;

  const runImport = async () => {
    if (!input || count === 0 || busy) return;
    setImporting(true);
    setError(null);
    try {
      const result = await ghidraTypes.parseHeader(input, false);
      notifyTypesChanged({ paths: result.types.map((type) => type.path) });
      onImported?.(result.count);
      onClose();
    } catch (cause) {
      setError(parseErrorText(cause));
      setImporting(false);
    }
  };

  const onDrop = (event: DragEvent) => {
    event.preventDefault();
    setDragging(false);
    const dropped = event.dataTransfer?.files?.[0];
    if (dropped) setFile(dropped);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50" data-header-import>
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Import C Header (.h)"
        className={`${CARD_CLASS} w-[480px] max-w-[calc(100vw-32px)]`}
      >
        <div className={CARD_HEAD_CLASS}>
          <h2 className={CARD_TITLE_CLASS}>Import C Header (.h)</h2>
        </div>
        <div className={CARD_BODY_CLASS}>
          <div
            data-testid="header-dropzone"
            onDragOver={(event) => {
              event.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
            className={[
              "flex flex-col gap-1.5 rounded-lg border border-dashed p-2.5",
              dragging ? "border-horizon-glow bg-horizon-glow/10" : "border-border-top bg-well",
            ].join(" ")}
          >
            {file ? (
              <div className="flex items-center justify-between gap-2 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1">
                <span className="min-w-0 truncate">{file.name}</span>
                <button type="button" onClick={() => setFile(null)} className={CANCEL_CLASS} aria-label="Remove file">
                  Remove
                </button>
              </div>
            ) : (
              <>
                <textarea
                  ref={area}
                  autoComplete="off"
                  aria-label="C declarations"
                  value={source}
                  onChange={(event) => setSource(event.target.value)}
                  placeholder="Drop .h here or paste C declarations"
                  spellCheck={false}
                  className="h-[120px] w-full resize-y bg-transparent font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[1.45] text-t1 placeholder:text-t3 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => picker.current?.click()}
                  className="self-start text-[calc(11px*var(--uv-ui-scale))] text-iris-soft hover:text-t1"
                >
                  Choose a .h file…
                </button>
              </>
            )}
            <input
              ref={picker}
              type="file"
              aria-label="Header file"
              accept=".h,.hpp,.hh,.txt,text/plain"
              className="hidden"
              onChange={(event) => {
                const chosen = event.target.files?.[0];
                if (chosen) setFile(chosen);
                event.target.value = "";
              }}
            />
          </div>

          {parsing ? (
            <p className="text-[calc(11.5px*var(--uv-ui-scale))] text-t3">Parsing…</p>
          ) : error ? (
            <p
              role="alert"
              className="rounded-md border border-danger bg-danger-tint/15 px-2.5 py-1.5 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-danger"
            >
              {error}
            </p>
          ) : preview ? (
            <div data-header-preview className="flex flex-col gap-1">
              <p className="text-[calc(11.5px*var(--uv-ui-scale))] text-t2">Detected ({preview.count} types ready to import):</p>
              <ul className="flex max-h-[180px] flex-col gap-0.5 overflow-y-auto">
                {preview.types.map((type) => (
                  <li key={type.path} className="flex items-center gap-1.5 px-1 py-0.5">
                    <TypeKindBadge kind={type.kind} />
                    <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-t1" title={type.path}>
                      {type.name}
                    </span>
                    <span className="font-mono text-[10.5px] text-t3">{formatTypeSize(type.size)}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          <div className="flex justify-end gap-2 pt-1">
            <button type="button" onClick={onClose} className={CANCEL_CLASS}>
              Cancel
            </button>
            <button type="button" onClick={() => void runImport()} disabled={count === 0 || busy} className={SAVE_CLASS}>
              {importing ? "Importing…" : `Import ${count} types`}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
