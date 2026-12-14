/**
 * Panneau Search à 5 modes (Ghidra, G10, `docs/CONTRACT-search.md` § 1 et § 4, SPEC « search-panel »).
 *
 * Ancré à droite, pleine hauteur : en-tête, barre de contrôle (modes, saisie, filtres du mode),
 * historique du projet, résultats (lignes de 28 px), pied avec `Load more`. Les barres d'état
 * (`partial`, erreur de motif) ne prennent de place que lorsqu'elles sont actives.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  GhidraSearchError,
  SEARCH_MODES,
  SEARCH_MODE_LABELS,
  ghidraSearch,
  validateBytePattern,
  type SearchEncoding,
  type SearchHistoryEntry,
  type SearchMode,
  type SearchRequest,
  type SearchResult,
} from "../api/ghidra-search";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";
import { historyLabel, loadSearchHistory, pushSearchHistory, sameSearch } from "../lib/search-history";
import { CANCEL_CLASS, SAVE_CLASS } from "./InlineEditor";
import { SECONDARY_CLASS } from "./InlineRefPopover";
import { SearchResults } from "./SearchResults";
import { Segmented } from "./Segmented";

const PLACEHOLDERS: Record<SearchMode, string> = {
  bytes: "Hex bytes with ?? wildcards (e.g. 48 8b ?? 24)",
  instruction: "Assembly wildcard pattern (e.g. mov ?, [rsp+?])",
  scalar: "Value or range (e.g. 0x1000 or 0x100..0x200)",
  text: "Search in decompiled C, comments, labels, listing",
  strings: "Filter strings…",
};

const ENCODINGS: { id: SearchEncoding; label: string }[] = [
  { id: "ascii", label: "ASCII" },
  { id: "utf8", label: "UTF-8" },
  { id: "utf16", label: "UTF-16" },
];

const CHECKBOX_CLASS = "h-3 w-3 accent-[var(--color-uv-solid)]";
const DEFAULT_MIN_LENGTH = "4";
/** Codes de service qui visent le motif lui-même (bordure du champ en `danger`). */
const PATTERN_ERRORS = new Set(["invalid-pattern", "invalid-regex", "invalid-query"]);

/** Entrée complète (options du mode seulement) → corps de requête. */
function toRequest(entry: SearchHistoryEntry, cursor?: string): SearchRequest {
  const request: SearchRequest = { mode: entry.mode, query: entry.query };
  if (entry.mode === "scalar") request.base = entry.base ?? "hex";
  if (entry.mode === "text") request.regex = entry.regex ?? false;
  if (entry.mode === "strings") {
    if (entry.minLength !== undefined) request.minLength = entry.minLength;
    request.encoding = entry.encoding ?? "ascii";
    request.referencedOnly = entry.referencedOnly ?? false;
  }
  if (cursor !== undefined) request.cursor = cursor;
  return request;
}

/** `null` si la longueur minimale (texte) est valide : vide = défaut du service, sinon entier 1..4096. */
function parseMinLength(text: string): { ok: true; value: number | undefined } | { ok: false } {
  const trimmed = text.trim();
  if (trimmed === "") return { ok: true, value: undefined };
  if (!/^\d+$/.test(trimmed)) return { ok: false };
  const value = Number(trimmed);
  return value >= 1 && value <= 4096 ? { ok: true, value } : { ok: false };
}

interface ResultsState {
  results: SearchResult[];
  truncated: boolean;
  partial: boolean;
  decompiledDone?: number;
  decompiledTotal?: number;
  nextCursor?: string;
}

interface Props {
  projectId: string;
  /** Modes accordés au moteur (famille `search`) ; seuls ceux-là sont proposés. */
  capabilities?: CapabilityGate;
  /** Résultat « C » dans une fonction connue : ouvre la fonction. */
  onSelectFunction?: (functionId: string) => void;
  /** Adresse du service : navigation dans l'ASM / le listing (même mécanisme que les signets). */
  onGotoAddress?: (address: string) => void;
  onClose: () => void;
}

export function GhidraSearchPanel({ projectId, capabilities = PERMISSIVE_GATE, onSelectFunction, onGotoAddress, onClose }: Props) {
  const modes = useMemo(() => SEARCH_MODES.filter((entry) => capabilities.can("search", entry)), [capabilities]);
  const [mode, setMode] = useState<SearchMode>(modes[0] ?? "bytes");
  const [query, setQuery] = useState("");
  const [regex, setRegex] = useState(false);
  const [base, setBase] = useState<"hex" | "dec">("hex");
  const [minLength, setMinLength] = useState(DEFAULT_MIN_LENGTH);
  const [encoding, setEncoding] = useState<SearchEncoding>("ascii");
  const [referencedOnly, setReferencedOnly] = useState(false);

  const [history, setHistory] = useState<SearchHistoryEntry[]>(() => loadSearchHistory(projectId));
  const [state, setState] = useState<ResultsState | null>(null);
  const [searching, setSearching] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [failure, setFailure] = useState<{ code: string; message: string } | null>(null);
  const [selected, setSelected] = useState(0);
  /** Dernière recherche aboutie (pour `Load more` et pour distinguer « modifiée » de « à ouvrir »). */
  const lastRun = useRef<SearchHistoryEntry | null>(null);
  const abort = useRef<AbortController | null>(null);
  const input = useRef<HTMLInputElement | null>(null);

  useEffect(() => setHistory(loadSearchHistory(projectId)), [projectId]);
  useEffect(() => () => abort.current?.abort(), []);

  // une édition des champs efface l'erreur du service (elle visait la saisie précédente)
  useEffect(() => setFailure(null), [mode, query, regex, base, minLength, encoding, referencedOnly]);

  const min = parseMinLength(minLength);
  const patternError = mode === "bytes" ? validateBytePattern(query) : null;
  const minError = mode === "strings" && !min.ok ? "Min length must be between 1 and 4096" : null;
  const bannerError = patternError ?? failure?.message ?? minError;
  const queryInvalid = patternError !== null || (failure !== null && PATTERN_ERRORS.has(failure.code));
  const queryRequired = mode !== "strings";
  const canRun = patternError === null && minError === null && (!queryRequired || query.trim() !== "");

  const currentEntry = (): SearchHistoryEntry => {
    const entry: SearchHistoryEntry = { mode, query: query.trim() };
    if (mode === "scalar") entry.base = base;
    if (mode === "text") entry.regex = regex;
    if (mode === "strings") {
      if (min.ok) entry.minLength = min.value ?? Number(DEFAULT_MIN_LENGTH);
      entry.encoding = encoding;
      entry.referencedOnly = referencedOnly;
    }
    return entry;
  };
  const dirty = lastRun.current === null || !sameSearch(lastRun.current, currentEntry());

  const execute = useCallback(
    async (entry: SearchHistoryEntry, cursor?: string) => {
      abort.current?.abort();
      const controller = new AbortController();
      abort.current = controller;
      if (cursor === undefined) {
        lastRun.current = null;
        setSearching(true);
        setState(null);
        setFailure(null);
      } else {
        setLoadingMore(true);
      }
      try {
        const response = await ghidraSearch.run(toRequest(entry, cursor), controller.signal);
        if (controller.signal.aborted) return;
        const page: ResultsState = {
          results: response.results,
          truncated: response.truncated,
          partial: response.partial,
          decompiledDone: response.decompiledDone,
          decompiledTotal: response.decompiledTotal,
          nextCursor: response.nextCursor,
        };
        if (cursor === undefined) {
          lastRun.current = entry;
          setSelected(0);
          setState(page);
          setHistory(pushSearchHistory(projectId, entry));
        } else {
          setState((previous) => ({ ...page, results: [...(previous?.results ?? []), ...page.results] }));
        }
      } catch (cause) {
        if (controller.signal.aborted) return;
        setFailure(
          cause instanceof GhidraSearchError
            ? { code: cause.code, message: cause.message }
            : { code: "error", message: cause instanceof Error ? cause.message : String(cause) },
        );
      } finally {
        if (abort.current === controller) {
          setSearching(false);
          setLoadingMore(false);
        }
      }
    },
    [projectId],
  );

  const run = () => {
    if (!canRun) return;
    void execute(currentEntry());
  };

  const changeMode = (next: SearchMode) => {
    if (next === mode || !modes.includes(next)) return;
    abort.current?.abort();
    setSearching(false);
    setLoadingMore(false);
    lastRun.current = null;
    setState(null);
    setSelected(0);
    setMode(next);
    input.current?.focus();
  };

  const recall = (stored: SearchHistoryEntry) => {
    const entry = stored.mode === "strings" && stored.minLength === undefined ? { ...stored, minLength: Number(DEFAULT_MIN_LENGTH) } : stored;
    setMode(entry.mode);
    setQuery(entry.query);
    setRegex(entry.regex ?? false);
    setBase(entry.base ?? "hex");
    setMinLength(entry.minLength === undefined ? DEFAULT_MIN_LENGTH : String(entry.minLength));
    setEncoding(entry.encoding ?? "ascii");
    setReferencedOnly(entry.referencedOnly ?? false);
    void execute(entry);
  };

  /**
   * Navigation : un résultat « C » d'une fonction connue ouvre la fonction ; tout le reste va à
   * l'adresse (l'espace de travail ouvre alors la fonction qui la contient, sinon le Listing).
   */
  const open = (result: SearchResult) => {
    if (result.kind === "c" && result.functionId && onSelectFunction) onSelectFunction(result.functionId);
    else if (onGotoAddress) onGotoAddress(result.address);
    else if (result.functionId && onSelectFunction) onSelectFunction(result.functionId);
  };

  const openSelected = (close: boolean) => {
    const result = state?.results[selected];
    if (!result) return;
    open(result);
    if (close) onClose();
  };

  // Ctrl+Shift+F quand le panneau est déjà ouvert : redonne le focus à la saisie
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key.toLowerCase() === "f") input.current?.focus();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const onKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      onClose();
      return;
    }
    // Alt+1..Alt+5 : modes (`code` : sous macOS, Option+chiffre produit un autre caractère)
    if (event.altKey && !event.ctrlKey && !event.metaKey) {
      const digit = /^[1-5]$/.test(event.key) ? event.key : /^(?:Digit|Numpad)([1-5])$/.exec(event.code)?.[1];
      if (digit) {
        event.preventDefault();
        event.stopPropagation();
        const target = SEARCH_MODES[Number(digit) - 1];
        if (target) changeMode(target);
        return;
      }
    }
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      const count = state?.results.length ?? 0;
      event.preventDefault(); // le curseur reste dans la saisie
      if (count === 0) return;
      setSelected((current) => Math.min(count - 1, Math.max(0, current + (event.key === "ArrowDown" ? 1 : -1))));
      return;
    }
    if (event.key === "Enter" && event.target instanceof HTMLInputElement && event.target.type === "text") {
      event.preventDefault();
      if (dirty) run();
      else openSelected(event.ctrlKey || event.metaKey);
    }
  };

  const filters =
    mode === "scalar" ? (
      <Segmented
        label="Number base"
        size="sm"
        segments={[
          { id: "hex", label: "Hex", pressed: base === "hex", onClick: () => setBase("hex") },
          { id: "dec", label: "Dec", pressed: base === "dec", onClick: () => setBase("dec") },
        ]}
      />
    ) : mode === "text" ? (
      <label className="flex items-center gap-1.5 text-[calc(12px*var(--uv-ui-scale))] text-t2">
        <input type="checkbox" checked={regex} onChange={(event) => setRegex(event.target.checked)} className={CHECKBOX_CLASS} />
        Regex
      </label>
    ) : mode === "strings" ? (
      <>
        <label className="flex items-center gap-1.5 text-[calc(12px*var(--uv-ui-scale))] text-t2">
          Min len:
          <input
            type="text"
            inputMode="numeric"
            autoComplete="off"
            value={minLength}
            aria-label="Min len"
            aria-invalid={minError !== null}
            onChange={(event) => setMinLength(event.target.value)}
            className={`h-[26px] w-[52px] rounded-md border bg-well px-2 py-0 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-soft-quartz focus:outline-none ${
              minError ? "border-danger" : "border-border focus:border-horizon-glow"
            }`}
          />
        </label>
        <Segmented
          label="String encoding"
          size="sm"
          segments={ENCODINGS.map((entry) => ({ id: entry.id, label: entry.label, pressed: encoding === entry.id, onClick: () => setEncoding(entry.id) }))}
        />
        <label className="flex items-center gap-1.5 text-[calc(12px*var(--uv-ui-scale))] text-t2">
          <input type="checkbox" checked={referencedOnly} onChange={(event) => setReferencedOnly(event.target.checked)} className={CHECKBOX_CLASS} />
          Referenced only
        </label>
      </>
    ) : null;

  const count = state?.results.length ?? 0;

  return (
    <div
      role="dialog"
      aria-label="Search"
      data-search-panel=""
      onKeyDown={onKeyDown}
      className="absolute inset-y-0 right-0 z-20 flex w-[560px] max-w-full flex-col overflow-hidden border-l border-border bg-island shadow-xl"
    >
      <div className="flex items-center justify-between gap-2 border-b border-border bg-island-head px-3 py-2">
        <span className="text-[calc(12px*var(--uv-ui-scale))] font-semibold text-t1">Search</span>
        <button type="button" onClick={onClose} className={CANCEL_CLASS}>
          Close
        </button>
      </div>

      <div className="flex flex-col gap-2 border-b border-glass-white-10 px-3 py-2.5">
        <Segmented
          label="Search mode"
          size="sm"
          fill
          segments={modes.map((entry) => ({
            id: entry,
            label: SEARCH_MODE_LABELS[entry],
            title: `${SEARCH_MODE_LABELS[entry]} (Alt+${SEARCH_MODES.indexOf(entry) + 1})`,
            pressed: mode === entry,
            onClick: () => changeMode(entry),
          }))}
        />
        <div className="flex items-center gap-1.5">
          <input
            ref={input}
            autoFocus
            autoComplete="off"
            spellCheck={false}
            type="text"
            value={query}
            aria-label="Search query"
            aria-invalid={queryInvalid}
            placeholder={PLACEHOLDERS[mode]}
            onChange={(event) => setQuery(event.target.value)}
            className={`h-[26px] min-w-0 flex-1 rounded-md border bg-well px-3 py-0 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-soft-quartz placeholder:text-dim-fog focus:outline-none ${
              queryInvalid ? "border-danger" : "border-border focus:border-horizon-glow"
            }`}
          />
          <button type="button" disabled={!canRun || searching} onClick={run} className={`${SAVE_CLASS} shrink-0`}>
            Search
          </button>
        </div>
        {/* rangée réservée dans tous les modes : changer de mode ne décale pas la liste */}
        <div className="flex min-h-[26px] flex-wrap items-center gap-3">{filters}</div>
      </div>

      <div className="flex h-[30px] shrink-0 items-center gap-3 overflow-hidden border-b border-glass-white-10 px-3">
        <span className="shrink-0 text-[calc(11px*var(--uv-ui-scale))] text-t3">Recent:</span>
        {history.map((entry) => (
          <button
            key={historyLabel(entry)}
            type="button"
            title={historyLabel(entry)}
            onClick={() => recall(entry)}
            className="min-w-0 max-w-[200px] truncate font-mono text-[calc(11px*var(--uv-ui-scale))] text-t2 hover:text-t1"
          >
            {historyLabel(entry)}
          </button>
        ))}
      </div>

      {bannerError ? (
        <p role="alert" className="border-b border-danger-line bg-danger/10 px-3 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] text-danger">
          {bannerError}
        </p>
      ) : null}
      {state?.partial ? (
        <p role="status" className="bg-amber/8 px-3 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] text-amber">
          {state.decompiledDone !== undefined && state.decompiledTotal !== undefined
            ? `Partial results — ${state.decompiledDone} / ${state.decompiledTotal} functions decompiled`
            : "Partial results — decompilation in progress"}
        </p>
      ) : null}

      {searching ? (
        <p role="status" className="min-h-0 flex-1 px-3 py-3 text-[calc(12px*var(--uv-ui-scale))] text-t2">
          Searching…
        </p>
      ) : state && count === 0 ? (
        <p className="min-h-0 flex-1 px-3 py-3 text-[calc(12px*var(--uv-ui-scale))] text-t3">No match.</p>
      ) : state ? (
        <SearchResults results={state.results} selected={selected} onSelect={setSelected} onOpen={open} />
      ) : (
        <div className="min-h-0 flex-1" />
      )}

      <div className="flex h-[45px] shrink-0 items-center justify-between gap-2 border-t border-border bg-glass-white-02 px-3 py-2">
        {state && count > 0 ? (
          <>
            <span className="text-[calc(11.5px*var(--uv-ui-scale))] text-t2" aria-live="polite">
              {state.truncated ? `Showing first ${count} results (truncated)` : `${count} ${count === 1 ? "result" : "results"}`}
            </span>
            {state.nextCursor ? (
              <button
                type="button"
                disabled={loadingMore}
                onClick={() => lastRun.current && void execute(lastRun.current, state.nextCursor)}
                className={SECONDARY_CLASS}
              >
                Load more
              </button>
            ) : null}
          </>
        ) : null}
      </div>
    </div>
  );
}
