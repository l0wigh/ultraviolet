import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { isDefaultStubName, isHiddenRelay, relaySuffix } from "../lib/relays";
import type {
  AddressRef,
  Engine,
  ExportEntry,
  FunctionSummary,
  ImportEntry,
  NameEntry,
  SegmentEntry,
  StringEntry,
} from "../api/types";
import type { NavSource } from "../api/nav";
import type { Patch } from "../api/types";
import type { IndexSource } from "../api/indexSource";
import { filterBy } from "../lib/fuzzy";
import { formatBytes } from "../lib/format";
import { useIndex } from "../lib/useIndex";
import { service } from "../api/service";
import { serviceDisasmSource } from "../api/disasm";
import { StringRefsDrawer } from "./StringRefsDrawer";
import { InlineEditor } from "./InlineEditor";
import { VirtualList } from "./VirtualList";
import { useRovingTabindex } from "../lib/use-roving-tabindex";

export type SideTab = "functions" | "imports" | "strings" | "names" | "exports" | "segments" | "patches";
const SIDE_TABS: SideTab[] = ["functions", "imports", "strings", "names", "exports", "segments", "patches"];

/** Clé de mémorisation de la case « Show PLT stubs ». */
export const SHOW_STUBS_KEY = "ultraviolet.showPltStubs";

const ROW = 26;
/** Deux lignes : la valeur, puis adresse · taille · section. */
const STRING_ROW = 38;

function refCountLabel(count: number | undefined): string {
  if (count === undefined) return "refs";
  return `${count} ${count === 1 ? "ref" : "refs"}`;
}

interface Props {
  /** Moteur du projet : en Rizin, imports/names/exports/segments sont indisponibles. */
  engine?: Engine;
  functions: FunctionSummary[];
  selectedId: string | null;
  onSelect: (id: string) => void;
  index: IndexSource;
  /** Change à chaque epoch : force la relecture des index. */
  epochToken: string | number;
  /** Bouton dédié de la ligne : copie la chaîne. */
  onCopyString: (value: string) => void;
  /** Bouton dédié de la ligne : ouvre le hex viewer sur l'octet. */
  onShowInHex: (fileOffset: number) => void;
  /** Références d'une chaîne (`/xrefs/address`) : le tiroir les charge au clic. */
  loadRefs?: (address: string) => Promise<AddressRef[]>;
  /** Mode démo : aucun service derrière, donc pas de bouton de références. */
  demo?: boolean;
  /** Ouvre l'instruction qui référence la chaîne, dans l'ASM. */
  onOpenRef?: (ref: AddressRef) => void;
  /** Navigation : noms, exports et segments. */
  nav: NavSource;
  /** Ouvre la cible d'un nom (fonction, import, chaîne, globale). */
  onOpenName: (entry: NameEntry) => void;
  /** Ouvre le hex viewer au début d'un segment. */
  onOpenSegment: (entry: SegmentEntry) => void;
  /**
   * Édition (ghidra uniquement) : renommage d'un segment via `POST /edits`.
   * Absent = pas d'édition (projet rev.ng, démo).
   */
  onEdit?: (action: "rename", target: string, value: string) => Promise<void>;
  /** Appelé après un renommage réussi : la liste des segments se relit. */
  onSegmentRenamed?: () => void;
  /** Patchs d'octets (onglet Patches). */
  patches?: Patch[];
  /** Revert d'un patch, revert de tous, navigation vers un patch. */
  onRevertPatch?: (id: string) => void;
  onRevertAllPatches?: () => void;
  onOpenPatch?: (address: string) => void;
  /** Liens d'export (téléchargement direct par le navigateur). */
  exportBinaryHref?: string;
  exportDifHref?: string;
  /** Fork du projet patché : rev.ng seulement. */
  onForkPatched?: () => Promise<void>;
  loadingFunctions: boolean;
  errorFunctions?: string | null;
}

/**
 * Barre latérale à onglets : Functions / Imports / Strings.
 *
 * Chaque onglet a son filtre instantané (côté client) et sa liste virtualisée :
 * un binaire réel expose des milliers de fonctions et des dizaines de milliers
 * de chaînes.
 */
export function SidePanel({
  functions,
  selectedId,
  onSelect,
  index,
  epochToken,
  onCopyString,
  onShowInHex,
  loadRefs = async (address) => (await serviceDisasmSource.xrefs(address)).refs,
  demo = false,
  onOpenRef,
  nav,
  onOpenName,
  onOpenSegment,
  onEdit,
  onSegmentRenamed,
  patches = [],
  onRevertPatch,
  onRevertAllPatches,
  onOpenPatch,
  exportBinaryHref,
  exportDifHref,
  onForkPatched,
  loadingFunctions,
  errorFunctions,
  engine = "revng",
}: Props) {
  const [tab, setTab] = useState<SideTab>("functions");
  const [refsShown, setRefsShown] = useState<{ entry: StringEntry; refs: AddressRef[] | null; error: string | null } | null>(null);
  /** Nombres découverts au chargement du détail, quand les données n'en portent pas. */
  const [loadedCounts, setLoadedCounts] = useState<Record<string, number>>({});
  const returnFocusTo = useRef<string | null>(null);
  const openRefs = (item: StringEntry) => {
    setRefsShown({ entry: item, refs: null, error: null });
    loadRefs(item.address)
      .then((refs) => {
        setLoadedCounts((current) => ({ ...current, [item.address]: refs.length }));
        setRefsShown((current) => (current?.entry.address === item.address ? { entry: item, refs, error: null } : current));
      })
      .catch((error: unknown) =>
        setRefsShown((current) =>
          current?.entry.address === item.address
            ? { entry: item, refs: null, error: error instanceof Error ? error.message : "References unavailable" }
            : current,
        ),
      );
  };
  const closeRefs = () => {
    returnFocusTo.current = refsShown?.entry.address ?? null;
    setRefsShown(null);
  };
  useEffect(() => {
    if (refsShown !== null || returnFocusTo.current === null) return;
    const address = returnFocusTo.current;
    returnFocusTo.current = null;
    const button = document.querySelector<HTMLButtonElement>(`[data-string-refs="${address}"]`);
    if (button && !button.disabled) button.focus();
    else button?.closest<HTMLElement>('[role="listbox"]')?.focus();
  }, [refsShown]);
  const tabsRef = useRef<HTMLDivElement | null>(null);
  /** Onglets cachés par le défilement horizontal, de chaque côté (indice discret). */
  const [tabsOverflow, setTabsOverflow] = useState({ left: false, right: false });
  const measureTabs = useCallback(() => {
    const bar = tabsRef.current;
    if (!bar) return;
    const left = bar.scrollLeft > 1;
    const right = bar.scrollLeft + bar.clientWidth < bar.scrollWidth - 1;
    setTabsOverflow((current) => (current.left === left && current.right === right ? current : { left, right }));
  }, []);
  // les compteurs changent la largeur des onglets : on remesure à chaque rendu (état gardé, pas de boucle)
  useEffect(measureTabs);
  useEffect(() => {
    const bar = tabsRef.current;
    if (!bar || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measureTabs);
    observer.observe(bar);
    return () => observer.disconnect();
  }, [measureTabs]);
  const roving = useRovingTabindex(SIDE_TABS.indexOf(tab), SIDE_TABS.length);
  const scrollTabs = (direction: -1 | 1) => {
    const bar = tabsRef.current;
    if (bar) bar.scrollBy?.({ left: direction * Math.max(80, bar.clientWidth * 0.6), behavior: "smooth" });
  };
  // une seule ligne, défilement horizontal : l'onglet actif reste visible
  useEffect(() => {
    const active = tabsRef.current?.querySelector('[aria-pressed="true"]') as HTMLElement | null;
    active?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }, [tab]);
  const [query, setQuery] = useState("");
  /** Filtre de type de l'onglet Names. */
  const [kind, setKind] = useState<"all" | NameEntry["kind"]>("all");
  /** Tri de l'onglet Names : par nom ou par adresse. */
  const [sort, setSort] = useState<"name" | "address">("name");
  const [names, setNames] = useState<NameEntry[] | null>(null);
  const [exports, setExports] = useState<ExportEntry[] | null>(null);
  const [segments, setSegments] = useState<SegmentEntry[] | null>(null);
  /** Menu contextuel d'un segment (ghidra) et éditeur de renommage ouvert. */
  const [segmentMenu, setSegmentMenu] = useState<{ x: number; y: number; item: SegmentEntry } | null>(null);
  const [segmentEditor, setSegmentEditor] = useState<{
    target: string;
    x: number;
    y: number;
    value: string;
    error: string | null;
    saving: boolean;
  } | null>(null);
  /** Garde synchrone : deux Entrée pendant l'attente ne font qu'un POST. */
  const segmentBusy = useRef(false);
  const [navError, setNavError] = useState<string | null>(null);
  /** Les relais PLT sont masqués par défaut ; le choix est mémorisé. */
  const [showStubs, setShowStubs] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(SHOW_STUBS_KEY) === "1";
    } catch {
      return false;
    }
  });

  const imports = useIndex((signal) => index.imports(signal), [epochToken, "imports"], {
    enabled: tab === "imports",
  });
  const strings = useIndex((signal) => index.strings(signal), [epochToken, "strings"], {
    enabled: tab === "strings",
  });

  useEffect(() => {
    if (tab !== "names" && tab !== "exports" && tab !== "segments") return;
    let cancelled = false;
    const controller = new AbortController();
    setNavError(null);
    const load =
      tab === "names"
        ? nav.names(controller.signal).then((payload) => setNames(payload.names ?? []))
        : tab === "exports"
          ? nav.exports(controller.signal).then((payload) => setExports(payload.exports ?? []))
          : nav.segments(controller.signal).then((payload) => setSegments(payload.segments ?? []));
    load.catch((cause: unknown) => {
      if (!cancelled && !controller.signal.aborted) {
        setNavError(cause instanceof Error ? cause.message : String(cause));
      }
    });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [nav, tab, epochToken]);

  const filteredNames = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const list = (names ?? []).filter((entry) => {
      if (isHiddenRelay(entry, showStubs)) return false;
      if (kind !== "all" && entry.kind !== kind) return false;
      if (needle.length === 0) return true;
      return entry.name.toLowerCase().includes(needle) || entry.address.toLowerCase().includes(needle);
    });
    return [...list].sort((a, b) =>
      sort === "name"
        ? a.name.localeCompare(b.name)
        : Number.parseInt(a.address, 16) - Number.parseInt(b.address, 16),
    );
  }, [kind, names, query, showStubs, sort]);

  const filteredExports = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (needle.length === 0) return exports ?? [];
    return (exports ?? []).filter((entry) => entry.name.toLowerCase().includes(needle));
  }, [exports, query]);

  /** Clic droit sur un segment : édition réservée au moteur ghidra. */
  const openSegmentMenu = useCallback(
    (event: React.MouseEvent<HTMLElement>, item: SegmentEntry) => {
      if (engine !== "ghidra" || !onEdit) return;
      event.preventDefault();
      event.stopPropagation();
      setSegmentMenu({ x: event.clientX, y: event.clientY, item });
    },
    [engine, onEdit],
  );

  /** Ouvre l'éditeur de renommage, prérempli par le nom courant du service. */
  const openSegmentEditor = useCallback(async (item: SegmentEntry, at: { x: number; y: number }) => {
    const target = `/segment/${item.start}`;
    const current = await service
      .getCurrentValue(target)
      .then((payload) => payload.name ?? "")
      .catch(() => "");
    setSegmentEditor({
      target,
      x: at.x,
      y: at.y,
      value: current.length > 0 ? current : item.name,
      error: null,
      saving: false,
    });
  }, []);

  /** Valide le renommage : un seul POST à la fois, erreurs sous le champ. */
  const submitSegmentRename = useCallback(async () => {
    if (!segmentEditor || !onEdit || segmentBusy.current) return;
    segmentBusy.current = true;
    setSegmentEditor((current) => (current ? { ...current, saving: true, error: null } : current));
    try {
      await onEdit("rename", segmentEditor.target, segmentEditor.value);
      setSegmentEditor(null);
      onSegmentRenamed?.();
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause);
      setSegmentEditor((current) => (current ? { ...current, saving: false, error: message } : current));
    } finally {
      segmentBusy.current = false;
    }
  }, [onEdit, onSegmentRenamed, segmentEditor]);

  const filteredSegments = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (needle.length === 0) return segments ?? [];
    return (segments ?? []).filter((entry) => entry.name.toLowerCase().includes(needle));
  }, [query, segments]);

  const visibleFunctions = useMemo(
    () => functions.filter((item) => !isHiddenRelay(item, showStubs)),
    [functions, showStubs],
  );
  const filteredFunctions = useMemo(
    () => filterBy(visibleFunctions, query, (item) => [item.name, item.address]),
    [query, visibleFunctions],
  );
  const filteredImports = useMemo(
    () => filterBy(imports.value ?? [], query, (item: ImportEntry) => [item.name, item.library]),
    [imports.value, query],
  );
  const filteredStrings = useMemo(
    () => filterBy(strings.value ?? [], query, (item: StringEntry) => [item.value, item.address, item.section]),
    [strings.value, query],
  );

  const counts: Partial<Record<SideTab, number | null>> = {
    functions: visibleFunctions.length,
    imports: imports.value?.length ?? null,
    strings: strings.value?.length ?? null,
    names: names ? names.filter((entry) => !isHiddenRelay(entry, showStubs)).length : null,
    exports: exports?.length ?? null,
    segments: segments?.length ?? null,
  };

  const placeholder =
    tab === "functions"
      ? "Filter functions"
      : tab === "imports"
        ? "Filter imports"
        : tab === "strings"
          ? "Filter strings"
          : tab === "names"
            ? "Filter names"
            : tab === "exports"
              ? "Filter exports"
              : tab === "patches"
                ? "Filter patches"
                : "Filter segments";

  return (
    <aside className="flex h-full w-full min-h-0 min-w-0 flex-1 shrink-0 flex-col">
      <div className="relative min-w-0 shrink-0 border-b border-glass-white-10">
      <div className="relative mx-2 my-1 min-w-0 max-w-full rounded-lg border border-border bg-well p-[4px]">
      <div
        ref={(node) => {
          tabsRef.current = node;
          roving.ref.current = node;
        }}
        onKeyDown={roving.onKeyDown}
        data-side-tabs
        onScroll={measureTabs}
        className="side-tabs side-tabs-row h-[calc(22px*var(--uv-ui-scale))] min-w-0 max-w-full items-center"
      >
        {SIDE_TABS.map((entry, index) => (
          <button
            key={entry}
            type="button"
            {...roving.itemProps(index)}
            onClick={() => {
              setTab(entry);
              setQuery("");
            }}
            aria-pressed={tab === entry}

            className={[
              "h-[calc(22px*var(--uv-ui-scale))] shrink-0 whitespace-nowrap rounded-sm px-2 text-[calc(11px*var(--uv-ui-scale))] font-medium capitalize transition",
              tab === entry
                ? "bg-elevated text-t1"
                : "text-t2 hover:bg-island-head hover:text-t1",
            ].join(" ")}
          >
            {entry}
            {counts[entry] !== null && counts[entry] !== undefined ? (
              <span className="ml-1 text-dim-fog">{counts[entry]}</span>
            ) : null}
          </button>
        ))}
      </div>
      {tabsOverflow.left ? (
        <button
          type="button"
          data-tabs-more="left"
          aria-label="Scroll tabs left"
          onClick={() => scrollTabs(-1)}
          className="absolute bottom-[4px] left-[4px] top-[4px] z-10 flex w-[calc(22px*var(--uv-ui-scale))] items-center justify-center rounded-sm bg-linear-to-r from-well via-well to-transparent text-ash-lilac transition hover:text-soft-quartz"
        >
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
            <path d="M10 3 5 8l5 5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </button>
      ) : null}
      {tabsOverflow.right ? (
        <button
          type="button"
          data-tabs-more="right"
          aria-label="Scroll tabs right"
          onClick={() => scrollTabs(1)}
          className="absolute bottom-[4px] right-[4px] top-[4px] z-10 flex w-[calc(22px*var(--uv-ui-scale))] items-center justify-center rounded-sm bg-linear-to-l from-well via-well to-transparent text-ash-lilac transition hover:text-soft-quartz"
        >
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
            <path d="M6 3l5 5-5 5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </button>
      ) : null}
      </div>
      </div>

      {tab === "functions" || tab === "names" ? (
        engine !== "rizin" ? (
  <label className="flex min-w-0 items-center gap-1 border-b border-glass-white-10 px-2 py-1 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">
            <input
              type="checkbox"
              aria-label="Show PLT stubs"
              checked={showStubs}
              onChange={(event) => {
                const value = event.target.checked;
                setShowStubs(value);
                try {
                  window.localStorage.setItem(SHOW_STUBS_KEY, value ? "1" : "0");
                } catch {
                  // stockage indisponible : la case reste fonctionnelle pour la session
                }
              }}
            />
            Show PLT stubs
          </label>
        ) : null
      ) : null}

      <div className="border-b border-glass-white-10 p-2">
        <input
          autoComplete="off"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder={placeholder}
          aria-label={placeholder}
          className="min-w-0 w-full h-[calc(26px*var(--uv-ui-scale))] rounded-md border border-border bg-well px-3 py-0 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-soft-quartz placeholder:text-dim-fog focus:border-horizon-glow focus:outline-none"
        />
      </div>

      <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-visible">
        {tab === "functions" ? (
          loadingFunctions ? (
            <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">Loading…</p>
          ) : errorFunctions ? (
            <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-danger">{errorFunctions}</p>
          ) : (
            <VirtualList
              items={filteredFunctions}
              rowHeight={ROW}
              label="Function list"
              rowKey={(item) => item.id}
              onActivate={(item) => onSelect(item.id)}
              empty="No function matches"
              renderRow={(item) => (
                <button
                  type="button"
                  onClick={() => onSelect(item.id)}
                  title={`${item.name} — ${item.address}`}
                  aria-selected={item.id === selectedId}
                  aria-current={item.id === selectedId ? "true" : undefined}
                  className={[
                    "flex h-full w-full items-center gap-2 px-3 text-left font-mono text-[calc(11.5px*var(--uv-ui-scale))] leading-[18px] truncate",
                    item.id === selectedId
                      ? "bg-elevated text-t1"
                      : "text-ash-lilac hover:bg-glass-white-02 hover:text-soft-quartz",
                  ].join(" ")}
                >
                  <span className="w-[9px] shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">
                    {item.kind === "thunk" ? "t" : item.kind === "imported" ? "i" : "ƒ"}
                  </span>
                  <span
                    className={
                      item.relayOf && isDefaultStubName(item.name, item.relayOf)
                        ? "truncate text-dim-fog"
                        : "truncate"
                    }
                  >
                    {item.name}
                  </span>
                  {item.relayOf ? (
                    <span className="ml-2 shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">{relaySuffix(item.relayOf)}</span>
                  ) : null}
                  <span data-function-address="" className="ml-auto shrink-0 pl-2 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
                    {item.address}
                  </span>
                </button>
              )}
            />
          )
        ) : null}

        {tab === "imports" ? (
          imports.status && !imports.value ? (
            <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">Indexing imports…</p>
          ) : imports.error ? (
            <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-danger">{imports.error}</p>
          ) : (
            <VirtualList
              items={filteredImports}
              rowHeight={ROW}
              label="Import list"
              rowKey={(item) => item.id}
              onActivate={(item) => onSelect(item.id)}
              empty="No import matches"
              renderRow={(item) => (
                <button
                  type="button"
                  onClick={() => onSelect(item.id)}
                  title={`${item.name}${item.library ? ` — ${item.library}` : ""}`}
                  className="flex h-full w-full items-center gap-2 px-3 text-left font-mono text-[calc(11.5px*var(--uv-ui-scale))] leading-[18px] text-ash-lilac truncate hover:bg-glass-white-02 hover:text-soft-quartz"
                >
                  <span className="w-[9px] shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">i</span>
                  <span className="truncate">{item.name}</span>
                  {item.library ? <span className="ml-auto text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">{item.library}</span> : null}
                </button>
              )}
            />
          )
        ) : null}

        {tab === "names" ? (
          <div className="flex h-full flex-col">
            <div className="flex items-center gap-1 px-2 py-1 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">
              <select
                aria-label="Filter by kind"
                value={kind}
                onChange={(event) => setKind(event.target.value as typeof kind)}
                className="rounded-sm border border-glass-white-10 bg-glass-white-04 px-1 py-[1px] text-[calc(10px*var(--uv-ui-scale))] text-ash-lilac"
              >
                {(["all", "function", "import", "string", "global", "label"] as const).map((value) => (
                  <option key={value} value={value}>
                    {value}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() => setSort((current) => (current === "name" ? "address" : "name"))}
                aria-label={`Sort by ${sort === "name" ? "address" : "name"}`}
                className="rounded-sm border border-glass-white-10 px-1 hover:text-soft-quartz"
              >
                {sort}
              </button>
            </div>
            <div className="min-h-0 flex-1">
              {navError ? (
                <p role="alert" className="p-2 text-[calc(11px*var(--uv-ui-scale))] text-danger">
                  {navError}
                </p>
              ) : names === null ? (
                <p className="p-2 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">Loading…</p>
              ) : (
                <VirtualList
                  items={filteredNames}
                  rowHeight={ROW}
                  label="Name list"
                  rowKey={(item) => `${item.target}-${item.address}`}
                  onActivate={(item) => onOpenName(item)}
                  empty="No name matches"
                  renderRow={(item) => (
                    <button
                      type="button"
                      onClick={() => onOpenName(item)}
                      title={`${item.name} — ${item.address}`}
                      className="flex h-full w-full items-center gap-2 px-3 text-left font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[18px] text-ash-lilac hover:bg-glass-white-02 hover:text-soft-quartz"
                    >
                      <span
                        className={
                          item.relayOf && isDefaultStubName(item.name, item.relayOf)
                            ? "truncate text-dim-fog"
                            : item.renamed
                              ? "truncate text-lilac-beam"
                              : "truncate"
                        }
                      >
                        {item.name}
                      </span>
                      {item.relayOf ? (
                        <span className="shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">{relaySuffix(item.relayOf)}</span>
                      ) : null}
                      <span className="ml-auto shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">
                        {item.kind} · {item.address}
                      </span>
                    </button>
                  )}
                />
              )}
            </div>
          </div>
        ) : null}

        {tab === "exports" ? (
          <div className="h-full">
            {navError ? (
              <p role="alert" className="p-2 text-[calc(11px*var(--uv-ui-scale))] text-danger">
                {navError}
              </p>
            ) : exports === null ? (
              <p className="p-2 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">Loading…</p>
            ) : filteredExports.length === 0 ? (
              <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">No exports in this binary</p>
            ) : (
              <VirtualList
                items={filteredExports}
                rowHeight={ROW}
                label="Export list"
                rowKey={(item) => `${item.name}-${item.address}`}
                onActivate={(item) => onOpenName({ ...item, kind: "function", target: item.target ?? "", renamed: false })}
                renderRow={(item) => (
                  <button
                    type="button"
                    onClick={() => onOpenName({ ...item, kind: "function", target: item.target ?? "", renamed: false })}
                    className="flex h-full w-full items-center gap-2 px-3 text-left font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[18px] text-ash-lilac hover:bg-glass-white-02 hover:text-soft-quartz"
                  >
                    <span className="truncate">{item.name}</span>
                    <span className="ml-auto shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">{item.address}</span>
                  </button>
                )}
              />
            )}
          </div>
        ) : null}

        {tab === "segments" ? (
          <div className="h-full">
            {navError ? (
              <p role="alert" className="p-2 text-[calc(11px*var(--uv-ui-scale))] text-danger">
                {navError}
              </p>
            ) : segments === null ? (
              <p className="p-2 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">Loading…</p>
            ) : (
              <VirtualList
                items={filteredSegments}
                rowHeight={ROW}
                label="Segment list"
                rowKey={(item) => `${item.name}-${item.start}`}
                onActivate={(item) => onOpenSegment(item)}
                empty="No segment matches"
                renderRow={(item) => (
                  <button
                    type="button"
                    data-segment={item.start}
                    onClick={() => onOpenSegment(item)}
                    onContextMenu={(event) => openSegmentMenu(event, item)}
                    title={`${item.name} — ${item.start}..${item.end} (${item.perms})`}
                    className="flex h-full w-full items-center gap-2 px-3 text-left font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[18px] text-ash-lilac hover:bg-glass-white-02 hover:text-soft-quartz"
                  >
                    <span className="truncate">{item.name}</span>
                    <span className="shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">{item.perms}</span>
                    <span className="ml-auto shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">
                      {item.start}–{item.end} · {item.functions}
                    </span>
                  </button>
                )}
              />
            )}
          </div>
        ) : null}

        {tab === "patches" ? (
          <div className="h-full min-w-0 overflow-auto p-2" data-patch-tab="">
            {patches.length === 0 ? (
              <p className="p-2 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">No patched bytes.</p>
            ) : (
              <table className="w-full max-w-full table-fixed text-left text-[calc(11px*var(--uv-ui-scale))]">
                <thead className="text-dim-fog">
                  <tr>
                    <th className="pr-2">address</th>
                    <th className="pr-2">original → patched</th>
                    <th className="pr-2">kind</th>
                    <th />
                  </tr>
                </thead>
                <tbody className="font-mono text-ash-lilac">
                  {patches.map((patch) => (
                    <tr key={patch.id} data-patch-row={patch.id}>
                      <td className="pr-2">
                        <button type="button" onClick={() => onOpenPatch?.(patch.address)} className="text-soft-quartz hover:underline">
                          {patch.address}
                        </button>
                      </td>
                      <td className="pr-2">
                        <span className="text-dim-fog">{patch.original}</span> → <span className="text-lilac-beam">{patch.patched}</span>
                      </td>
                      <td className="pr-2">{patch.kind}</td>
                      <td>
                        <button
                          type="button"
                          aria-label={`Revert ${patch.address}`}
                          onClick={() => onRevertPatch?.(patch.id)}
                          className="rounded-md border border-glass-white-10 px-2 text-[calc(10px*var(--uv-ui-scale))] text-ash-lilac hover:text-soft-quartz"
                        >
                          Revert
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <div className="mt-2 flex flex-wrap items-center gap-2 text-[calc(11px*var(--uv-ui-scale))]">
              <button
                type="button"
                onClick={() => onRevertAllPatches?.()}
                disabled={patches.length === 0}
                className="shrink-0 whitespace-nowrap rounded-md border border-glass-white-10 px-2 py-[1px] text-ash-lilac hover:text-soft-quartz disabled:opacity-40"
              >
                Revert all
              </button>
              <a href={exportBinaryHref ?? "#"} download className="rounded-md border border-glass-white-10 px-2 py-[1px] text-ash-lilac hover:text-soft-quartz">
                Export binary
              </a>
              <a href={exportDifHref ?? "#"} download className="rounded-md border border-glass-white-10 px-2 py-[1px] text-ash-lilac hover:text-soft-quartz">
                Export .dif
              </a>
              {onForkPatched ? (
                <button
                  type="button"
                  onClick={() => void onForkPatched()}
                  className="rounded-md border border-horizon-glow/60 px-2 py-[1px] text-soft-quartz"
                >
                  Fork patched project
                </button>
              ) : null}
            </div>
          </div>
        ) : null}

        {tab === "strings" ? (
          strings.status && !strings.value ? (
            <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">
              Indexing… {strings.status.done} / {strings.status.total} functions
            </p>
          ) : strings.error ? (
            <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-danger">{strings.error}</p>
          ) : (
            <VirtualList
              items={filteredStrings}
              rowHeight={STRING_ROW}
              label="String list"
              rowKey={(item) => `${item.address}-${item.encoding}`}
              onActivate={(item) => onShowInHex(item.fileOffset)}
              empty="No string matches"
              renderRow={(item) => (
                <div
                  title={`${item.value} — ${item.address}`}
                  data-string-row=""
                  className="flex h-full w-full min-w-0 items-center gap-2 pl-3 pr-1 font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[18px] text-ash-lilac"
                >
                  <span className="flex min-w-0 flex-1 flex-col justify-center">
                    <span data-string-value="" className="truncate text-soft-quartz">{item.value}</span>
                    <span className="truncate text-[calc(10px*var(--uv-ui-scale))] leading-[14px] text-dim-fog">
                      {item.address} · {formatBytes(item.length)}
                      {item.section ? ` · ${item.section}` : ""}
                    </span>
                  </span>
                  <span data-string-actions="" className="flex shrink-0 items-center gap-1">
                    {demo ? null : (
                      <button
                        type="button"
                        data-string-refs={item.address}
                        disabled={(item.refs ?? loadedCounts[item.address]) === 0}
                        onClick={(event) => {
                          event.stopPropagation();
                          openRefs(item);
                        }}
                        className="shrink-0 rounded-md border border-border px-[6px] text-[calc(10px*var(--uv-ui-scale))] leading-[16px] text-ash-lilac disabled:opacity-50 disabled:hover:bg-transparent hover:bg-glass-white-04 hover:text-soft-quartz"
                      >
                        {refCountLabel(item.refs ?? loadedCounts[item.address])}
                      </button>
                    )}
                    <button
                      type="button"
                      aria-label="Show in hex"
                      title="Show in hex"
                      onClick={(event) => {
                        event.stopPropagation();
                        onShowInHex(item.fileOffset);
                      }}
                      className="shrink-0 rounded-sm px-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog hover:bg-glass-white-04 hover:text-soft-quartz"
                    >
                      ⌗
                    </button>
                    <button
                      type="button"
                      aria-label="Copy string"
                      title="Copy string"
                      onClick={(event) => {
                        // le clic sur l'icône ne doit pas activer la ligne
                        event.stopPropagation();
                        onCopyString(item.value);
                      }}
                      className="shrink-0 rounded-sm px-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog hover:bg-glass-white-04 hover:text-soft-quartz"
                    >
                      ⧉
                    </button>
                  </span>
                </div>
              )}
            />
          )
        ) : null}
      </div>

      {tab === "strings" && refsShown ? (
        <StringRefsDrawer
          entry={refsShown.entry}
          refs={refsShown.refs}
          error={refsShown.error}
          functions={functions}
          onOpen={(ref) => onOpenRef?.(ref)}
          onClose={closeRefs}
        />
      ) : null}

      {segmentMenu ? (
        <div
          role="menu"
          aria-label="Segment edit"
          style={{ position: "fixed", left: segmentMenu.x, top: segmentMenu.y }}
          className="z-50 min-w-[160px] rounded-lg border border-glass-white-10 bg-night-violet p-1 text-[calc(12px*var(--uv-ui-scale))] shadow-lg"
        >
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              const { item, x, y } = segmentMenu;
              setSegmentMenu(null);
              void openSegmentEditor(item, { x, y });
            }}
            className="block w-full rounded-md px-2 py-1 text-left text-soft-quartz hover:bg-glass-white-04"
          >
            Rename
          </button>
        </div>
      ) : null}

      {segmentEditor ? (
        <div
          style={{ position: "fixed", left: segmentEditor.x, top: segmentEditor.y, zIndex: 50, width: 340 }}
        >
          <InlineEditor
            action="rename"
            variant="inline"
            value={segmentEditor.value}
            error={segmentEditor.error}
            saving={segmentEditor.saving}
            disabled={segmentEditor.saving}
            onChange={(value) => setSegmentEditor((current) => (current ? { ...current, value } : current))}
            onSubmit={() => void submitSegmentRename()}
            onCancel={() => setSegmentEditor(null)}
          />
        </div>
      ) : null}
    </aside>
  );
}
