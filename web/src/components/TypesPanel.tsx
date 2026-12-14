import { useCallback, useEffect, useRef, useState } from "react";
import {
  GhidraTypesError,
  ghidraTypes,
  notifyTypesChanged,
  onTypesChanged,
  type GhidraTypeEntry,
  type TypeUsage,
} from "../api/ghidra-types";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";
import { HeaderImportModal } from "./HeaderImportModal";
import { TypeDeleteDialog } from "./TypeDeleteDialog";
import { TypesArchives } from "./TypesArchives";
import { TypesTree } from "./TypesTree";

const TOOL_CLASS =
  "inline-flex h-[calc(26px*var(--uv-ui-scale))] w-[calc(26px*var(--uv-ui-scale))] shrink-0 items-center justify-center rounded-md border border-border bg-elevated text-t2 hover:border-border-top hover:text-t1 aria-pressed:border-horizon-glow aria-pressed:text-t1";

function Icon({ children }: { children: React.ReactNode }) {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {children}
    </svg>
  );
}

const errorText = (cause: unknown): string => (cause instanceof Error ? cause.message : String(cause));

/** Champ de saisie ou zone éditable : `/` n'y vole pas le focus. */
function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName);
}

interface PendingDelete {
  entry: GhidraTypeEntry;
  usageCount: number;
  usages: TypeUsage[];
  busy: boolean;
  failure: string | null;
}

interface Props {
  /** Change à chaque projet/epoch : relit l'arbre. */
  epochToken: string | number;
  capabilities?: CapabilityGate;
  /** Ouvre l'éditeur de struct (`null` : nouvelle struct). L'hôte (Workspace) monte `StructEditorDialog`. */
  onOpenType: (path: string | null) => void;
  /** Nombre de types, pour le badge de l'onglet. */
  onCount?: (count: number | null) => void;
}

/** Contenu de l'onglet `Types` du panneau latéral (Ghidra) : recherche, arbre, archives, import `.h`, suppression. */
export function TypesPanel({ epochToken, capabilities = PERMISSIVE_GATE, onOpenType, onCount }: Props) {
  const [types, setTypes] = useState<GhidraTypeEntry[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [archivesOpen, setArchivesOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [pending, setPending] = useState<PendingDelete | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const root = useRef<HTMLDivElement>(null);
  const onCountRef = useRef(onCount);
  onCountRef.current = onCount;

  const can = (action: string) => capabilities.can("type", action);

  // Toute écriture de type (ici, éditeur de struct, menu du C…) relit l'arbre.
  useEffect(() => onTypesChanged(() => setReloadTick((tick) => tick + 1)), []);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    ghidraTypes
      .list({}, controller.signal)
      .then((result) => {
        setTypes(result.types);
        setLoading(false);
        setSelected((current) => (current && result.types.some((entry) => entry.path === current) ? current : null));
        onCountRef.current?.(result.types.length);
      })
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return;
        setError(errorText(cause));
        setLoading(false);
      });
    return () => controller.abort();
  }, [epochToken, reloadTick]);

  const overlayOpen = importOpen || pending !== null;
  // `/` : focus sur le filtre (SPEC § 4), sauf dans un champ de saisie ou sous une modale
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey || event.defaultPrevented) return;
      if (overlayOpen || isTypingTarget(event.target)) return;
      event.preventDefault();
      input.current?.focus();
      input.current?.select();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [overlayOpen]);

  const remove = useCallback(async (entry: GhidraTypeEntry) => {
    setActionError(null);
    try {
      await ghidraTypes.remove(entry.path);
      notifyTypesChanged({ paths: [entry.path] });
    } catch (cause) {
      if (cause instanceof GhidraTypesError && cause.code === "type-in-use") {
        setPending({ entry, usageCount: cause.usageCount ?? cause.usages.length, usages: cause.usages, busy: false, failure: null });
      } else {
        setActionError(errorText(cause));
      }
    }
  }, []);

  const forceRemove = async () => {
    if (!pending) return;
    setPending({ ...pending, busy: true, failure: null });
    try {
      await ghidraTypes.remove(pending.entry.path, true);
      notifyTypesChanged({ paths: [pending.entry.path] });
      setPending(null);
    } catch (cause) {
      setPending((current) => (current ? { ...current, busy: false, failure: errorText(cause) } : current));
    }
  };

  const focusTree = () => root.current?.querySelector<HTMLElement>('[data-type-row][tabindex="0"]')?.focus();

  return (
    <div ref={root} data-types-panel className="flex min-h-0 min-w-0 flex-1 flex-col">
      <div className="flex items-center gap-1.5 border-b border-glass-white-10 p-2">
        <input
          ref={input}
          autoComplete="off"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Escape") {
              if (query) setQuery("");
              else input.current?.blur();
            } else if (event.key === "ArrowDown" || event.key === "Enter") {
              event.preventDefault();
              focusTree();
            }
          }}
          placeholder="Fuzzy filter types… (/)"
          aria-label="Filter types"
          className="h-[calc(26px*var(--uv-ui-scale))] w-full min-w-0 flex-1 rounded-md border border-border bg-well px-3 py-0 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-soft-quartz placeholder:text-dim-fog focus:border-horizon-glow focus:outline-none"
        />
        {can("create-type") ? (
          <button type="button" aria-label="New struct" title="New struct" onClick={() => onOpenType(null)} className={TOOL_CLASS}>
            <Icon>
              <path d="M8 3.5v9M3.5 8h9" />
            </Icon>
          </button>
        ) : null}
        {can("import-header") ? (
          <button type="button" aria-label="Import .h" title="Import C header (.h)" onClick={() => setImportOpen(true)} className={TOOL_CLASS}>
            <Icon>
              <path d="M8 2.5v7m0 0L5 6.5M8 9.5l3-3M3 13h10" />
            </Icon>
          </button>
        ) : null}
        {can("archives") ? (
          <button
            type="button"
            aria-label="Archives"
            title="Type archives"
            aria-pressed={archivesOpen}
            onClick={() => setArchivesOpen((value) => !value)}
            className={TOOL_CLASS}
          >
            <Icon>
              <path d="M2.5 4.5h11v2h-11ZM3.5 6.5v6h9v-6M6.5 9h3" />
            </Icon>
          </button>
        ) : null}
      </div>

      {archivesOpen && can("archives") ? <TypesArchives refreshToken={`${epochToken}:${reloadTick}`} /> : null}

      {error || actionError ? (
        <div role="alert" className="m-1.5 flex items-center justify-between gap-2 rounded-md border border-danger px-2 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] text-danger">
          <span className="min-w-0 break-words">{error ?? actionError}</span>
          <button
            type="button"
            onClick={() => (error ? setReloadTick((tick) => tick + 1) : setActionError(null))}
            className="shrink-0 rounded-md border border-danger px-1.5 py-0.5 hover:bg-danger/10"
          >
            {error ? "Retry" : "Dismiss"}
          </button>
        </div>
      ) : null}

      <div className={`min-h-0 flex-1 overflow-y-auto p-1.5 ${loading && types ? "pointer-events-none opacity-50" : ""}`}>
        {types === null ? (
          error ? null : (
            <p className="p-2 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">Loading types…</p>
          )
        ) : (
          <TypesTree
            types={types}
            query={query}
            selectedPath={selected}
            onSelect={setSelected}
            onOpen={(entry) => onOpenType(entry.path)}
            onDelete={can("delete-type") ? (entry) => void remove(entry) : undefined}
          />
        )}
      </div>

      {importOpen ? <HeaderImportModal onClose={() => setImportOpen(false)} /> : null}
      {pending ? (
        <TypeDeleteDialog
          name={pending.entry.name}
          usageCount={pending.usageCount}
          usages={pending.usages}
          busy={pending.busy}
          failure={pending.failure}
          onCancel={() => setPending(null)}
          onConfirm={() => void forceRemove()}
        />
      ) : null}
    </div>
  );
}
