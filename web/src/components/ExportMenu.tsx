/**
 * Menu Export du workspace (Ghidra, G13, `docs/CONTRACT-interop.md` § 5) : télécharge l'archive, les annotations
 * ou le source C du projet ouvert, et importe un fichier d'annotations après confirmation dans l'application.
 * Menu ancré au bouton, fermé par Échap ou un clic extérieur. Le sélecteur de fichier natif reste caché : un
 * bouton de l'application l'ouvre.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { ghidraInterop, type ExportFormat } from "../api/ghidra-interop";
import { notifyFunctionChanged } from "../api/ghidra-function";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";
import { useMenuEscape } from "../lib/use-menu-escape";
import { CANCEL_CLASS, SAVE_CLASS } from "./InlineEditor";

interface Props {
  projectId: string;
  capabilities?: CapabilityGate;
  /** Appelé après un import réussi (le rechargement du workspace est déjà demandé par `notifyFunctionChanged`). */
  onImported?: (result: { functions: number; epoch: number }) => void;
}

const ENTRIES: { format: ExportFormat; action: string; label: string }[] = [
  { format: "gzf", action: "export-gzf", label: "Ghidra archive (.gzf)" },
  { format: "sarif", action: "export-sarif", label: "Annotations (SARIF)" },
  { format: "c", action: "export-c", label: "C source" },
];

export const C_EXPORT_NOTICE = "Exporting C source can take a few minutes.";
export const IMPORT_DONE = "Annotations imported.";

const TINY = "text-[calc(11px*var(--uv-ui-scale))]";
const ITEM_CLASS =
  "flex w-full items-center rounded-md px-2 py-1 text-left text-[calc(12px*var(--uv-ui-scale))] text-t1 hover:bg-elevated focus:bg-elevated focus:outline-none disabled:opacity-50";

/** Télécharge un Blob sous ce nom : lien temporaire, retiré aussitôt. */
function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  link.remove();
  // le navigateur a déjà pris le fichier : la libération peut attendre le tour suivant
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

type Busy = null | { kind: "export"; format: ExportFormat } | { kind: "import" };

export function ExportMenu({ projectId, capabilities = PERMISSIVE_GATE, onImported }: Props) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState<Busy>(null);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  /** Fichier d'annotations choisi, en attente de confirmation. */
  const [pending, setPending] = useState<File | null>(null);
  const root = useRef<HTMLDivElement | null>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const picker = useRef<HTMLInputElement | null>(null);
  const menu = useRef<HTMLDivElement | null>(null);
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const entries = ENTRIES.filter((entry) => capabilities.can("interop", entry.action));
  const canImport = capabilities.can("interop", "import-sarif");

  const close = useCallback(() => {
    setOpen(false);
    setPending(null);
  }, []);
  useMenuEscape(open, close, () => trigger.current?.focus());

  // clic extérieur
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (root.current && !root.current.contains(event.target as Node)) close();
    };
    window.addEventListener("mousedown", onPointerDown, true);
    return () => window.removeEventListener("mousedown", onPointerDown, true);
  }, [open, close]);

  // à l'ouverture, le focus va à la première entrée
  useEffect(() => {
    if (open && !pending && !busy) menu.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
  }, [open, pending, busy]);

  const download = useCallback(
    async (format: ExportFormat) => {
      setBusy({ kind: "export", format });
      setError(null);
      setDone(null);
      try {
        const file = await ghidraInterop.export(projectId, format);
        saveBlob(file.blob, file.filename);
        if (alive.current) setOpen(false);
      } catch (cause) {
        if (!alive.current) return;
        setError(cause instanceof Error ? cause.message : String(cause));
        setOpen(true);
      } finally {
        if (alive.current) setBusy(null);
      }
    },
    [projectId],
  );

  const importFile = useCallback(
    async (file: File) => {
      setPending(null);
      setBusy({ kind: "import" });
      setError(null);
      setDone(null);
      try {
        const result = await ghidraInterop.importSarif(projectId, file);
        if (!alive.current) return;
        setDone(IMPORT_DONE);
        notifyFunctionChanged();
        onImported?.({ functions: result.functions, epoch: result.epoch });
      } catch (cause) {
        if (alive.current) setError(cause instanceof Error ? cause.message : String(cause));
      } finally {
        if (alive.current) setBusy(null);
      }
    },
    [projectId, onImported],
  );

  const onPick = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setError(null);
    setDone(null);
    setPending(file);
    setOpen(true);
  };

  const onMenuKey = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp" && event.key !== "Home" && event.key !== "End") return;
    const items = [...(menu.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])];
    if (items.length === 0) return;
    event.preventDefault();
    const at = items.indexOf(document.activeElement as HTMLElement);
    const next =
      event.key === "Home" ? 0 : event.key === "End" ? items.length - 1 : event.key === "ArrowDown" ? (at + 1) % items.length : (at <= 0 ? items.length : at) - 1;
    items[next]?.focus();
  };

  if (entries.length === 0 && !canImport) return null;

  const exporting = busy?.kind === "export" ? busy.format : null;
  const label = busy?.kind === "import" ? "Importing…" : exporting ? "Exporting…" : "Export";
  const note = exporting === "c" ? C_EXPORT_NOTICE : null;

  return (
    <div className="relative" ref={root}>
      <button
        ref={trigger}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        disabled={busy !== null}
        onClick={() => {
          if (open) close();
          else {
            setError(null);
            setDone(null);
            setOpen(true);
          }
        }}
        title={note ?? "Export the program or import annotations"}
        className={`inline-flex h-6 shrink-0 items-center rounded-md px-2 text-[calc(11.5px*var(--uv-ui-scale))] font-medium transition hover:text-t1 disabled:opacity-60 ${open ? "bg-elevated text-iris-soft" : "text-t2 hover:bg-elevated"}`}
      >
        {label}
      </button>
      <input
        ref={picker}
        type="file"
        aria-label="Annotations file"
        accept=".sarif,.json"
        tabIndex={-1}
        className="hidden"
        onChange={onPick}
      />

      {open ? (
        <div
          data-export-menu=""
          className="absolute right-0 top-[26px] z-40 flex w-[250px] flex-col gap-1 rounded-lg border border-border bg-island p-1 shadow-[inset_0_1px_0_var(--color-border-top),var(--uv-island-shadow)]"
        >
          {pending ? (
            <div role="group" aria-label="Confirm import" className="flex flex-col gap-2 p-2">
              <p className="m-0 text-[calc(12px*var(--uv-ui-scale))] leading-[1.4] text-t1">
                Import annotations from {pending.name}? This cannot be undone.
              </p>
              <div className="flex justify-end gap-1">
                <button type="button" onClick={() => setPending(null)} className={CANCEL_CLASS}>
                  Cancel
                </button>
                <button type="button" autoFocus onClick={() => void importFile(pending)} className={SAVE_CLASS}>
                  Import
                </button>
              </div>
            </div>
          ) : busy ? (
            <p role="status" className={`m-0 px-2 py-1.5 ${TINY} text-t2`}>
              {busy.kind === "import" ? "Importing annotations…" : (note ?? "Exporting…")}
            </p>
          ) : (
            <div ref={menu} role="menu" aria-label="Export" onKeyDown={onMenuKey} className="flex flex-col">
              {entries.map((entry) => (
                <button key={entry.format} type="button" role="menuitem" onClick={() => void download(entry.format)} className={ITEM_CLASS}>
                  {entry.label}
                </button>
              ))}
              {canImport ? (
                <>
                  {entries.length > 0 ? <div role="separator" className="my-1 h-px bg-border" /> : null}
                  <button type="button" role="menuitem" onClick={() => picker.current?.click()} className={ITEM_CLASS}>
                    Import annotations…
                  </button>
                </>
              ) : null}
            </div>
          )}
          {error ? (
            <p role="alert" className={`m-0 px-2 py-1 ${TINY} leading-[1.4] text-danger`}>
              {error}
            </p>
          ) : null}
          {done ? (
            <p role="status" className={`m-0 px-2 py-1 ${TINY} leading-[1.4] text-mint`}>
              {done}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
