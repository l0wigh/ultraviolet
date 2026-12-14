/**
 * Popover « Apply type to <cible> » (G6, SPEC § 1.3) : touche `T` sur une variable, une globale ou une adresse.
 *
 * Recherche floue auto-focus, liste ↑/↓/Entrée/Échap, application par `ghidraTypes.apply`, puis
 * `notifyTypesChanged({ functions })`. Le même `applyTypeTo` sert au glisser-déposer d'un type sur le C.
 */
import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactElement } from "react";
import {
  ghidraTypes,
  GhidraTypesError,
  notifyTypesChanged,
  type ApplyResult,
  type GhidraTypeEntry,
  type GhidraTypeKind,
  type WithEditState,
} from "../api/ghidra-types";
import { CARD_BODY_CLASS, CARD_CLASS, CARD_HEAD_CLASS, KeyCap } from "./InlineEditor";

export interface QuickApplyTypePopoverProps {
  /** Cible côté service (`/function/0x401136/param/1`, `/data/0x406920`…). */
  target: string;
  /** Libellé affiché dans l'en-tête (nom de la variable, adresse…). */
  targetName: string;
  onClose(): void;
  /** Appelé après une application réussie (le C doit être rechargé). */
  onApplied?(result: WithEditState<ApplyResult>): void;
  /** Position écran de l'ancrage (clic droit, curseur) ; centré si absent. */
  anchor?: { x: number; y: number } | null;
}

/**
 * Rang d'un nom pour une requête floue : 0 requête vide, 1 préfixe, 2 sous-chaîne, 3 sous-séquence ;
 * `null` si le nom ne correspond pas. Plus petit = meilleur.
 */
export function fuzzyRank(name: string, query: string): number | null {
  const q = query.trim().toLowerCase();
  if (q === "") return 0;
  const text = name.toLowerCase();
  if (text.startsWith(q)) return 1;
  if (text.includes(q)) return 2;
  let from = 0;
  for (const char of q) {
    const found = text.indexOf(char, from);
    if (found < 0) return null;
    from = found + 1;
  }
  return 3;
}

/** Message d'erreur affichable d'un échec d'application (messages du service en anglais). */
export function describeApplyError(cause: unknown): string {
  if (cause instanceof GhidraTypesError || cause instanceof Error) return cause.message;
  return "Request failed";
}

/** Applique un type (chemin) à une cible puis prévient les vues ; partagé par le popover et le glisser-déposer. */
export async function applyTypeTo(target: string, typePath: string, signal?: AbortSignal): Promise<WithEditState<ApplyResult>> {
  const result = await ghidraTypes.apply(target, typePath, signal);
  notifyTypesChanged({ functions: result.changedFunctions });
  return result;
}

const KIND_CLASS: Partial<Record<GhidraTypeKind, string>> = {
  struct: "text-token-type",
  enum: "text-amber",
  union: "text-token-constant",
  typedef: "text-iris-soft",
  function: "text-indigo-curve",
};

const FIELD_CLASS =
  "h-[26px] w-full rounded-md border border-border bg-well px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:border-horizon-glow focus:outline-none";

export function QuickApplyTypePopover({ target, targetName, onClose, onApplied, anchor = null }: QuickApplyTypePopoverProps): ReactElement {
  const [types, setTypes] = useState<GhidraTypeEntry[] | null>(null);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const [applying, setApplying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const activeRow = useRef<HTMLLIElement | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    ghidraTypes
      .list({}, controller.signal)
      .then((listed) => setTypes(listed.types))
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return;
        setTypes([]);
        setError(describeApplyError(cause));
      });
    return () => controller.abort();
  }, []);

  const matches = useMemo(() => {
    const ranked: Array<{ entry: GhidraTypeEntry; rank: number }> = [];
    for (const entry of types ?? []) {
      const rank = fuzzyRank(entry.name, query);
      if (rank !== null) ranked.push({ entry, rank });
    }
    // tri stable : à rang égal, l'ordre du service est conservé
    return ranked.sort((a, b) => a.rank - b.rank).map((item) => item.entry);
  }, [types, query]);

  useEffect(() => setActive(0), [query]);
  useEffect(() => {
    activeRow.current?.scrollIntoView?.({ block: "nearest" });
  }, [active, matches]);

  async function apply(entry: GhidraTypeEntry) {
    if (applying) return;
    setApplying(true);
    setError(null);
    try {
      const result = await applyTypeTo(target, entry.path);
      onApplied?.(result);
      onClose();
    } catch (cause) {
      setError(describeApplyError(cause));
      setApplying(false);
    }
  }

  /** Les touches du popover ne remontent pas aux raccourcis du C (n, y, t… ne doivent rien déclencher). */
  function onKeyDown(event: ReactKeyboardEvent<HTMLElement>) {
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive((index) => (matches.length === 0 ? 0 : Math.min(index + 1, matches.length - 1)));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive((index) => Math.max(index - 1, 0));
    } else if (event.key === "Enter") {
      event.preventDefault();
      const entry = matches[active];
      if (entry) void apply(entry);
    }
  }

  const style = anchor
    ? { left: Math.max(8, Math.min(anchor.x, window.innerWidth - 348)), top: Math.max(8, Math.min(anchor.y, window.innerHeight - 320)) }
    : { left: "50%", top: "20%", transform: "translateX(-50%)" };

  return (
    <div
      className="fixed inset-0 z-50"
      data-quick-apply
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-label={`Apply type to ${targetName}`}
        onKeyDown={onKeyDown}
        style={style}
        className={`${CARD_CLASS} absolute w-[340px] max-w-full`}
      >
        <div className={CARD_HEAD_CLASS}>
          <span className="min-w-0 truncate text-[calc(12px*var(--uv-ui-scale))] text-t2">
            Apply type to <span className="font-mono text-iris-soft">{targetName}</span>
          </span>
          <KeyCap>Esc</KeyCap>
        </div>
        <div className={CARD_BODY_CLASS}>
          <input
            role="combobox"
            aria-label="Search types"
            aria-expanded="true"
            aria-controls="quick-apply-types"
            aria-autocomplete="list"
            autoFocus
            autoComplete="off"
            spellCheck={false}
            placeholder="Search types…"
            value={query}
            disabled={applying}
            onChange={(event) => setQuery(event.target.value)}
            className={FIELD_CLASS}
          />
          {types === null ? (
            <p className="px-1 py-2 text-[calc(11.5px*var(--uv-ui-scale))] text-t3">Loading types…</p>
          ) : matches.length === 0 ? (
            <p className="px-1 py-2 text-[calc(11.5px*var(--uv-ui-scale))] text-t3">No matching types</p>
          ) : (
            <ul id="quick-apply-types" role="listbox" aria-label="Types" className="max-h-[220px] overflow-y-auto">
              {matches.map((entry, index) => (
                <li
                  key={entry.path}
                  role="option"
                  aria-selected={index === active}
                  ref={index === active ? activeRow : undefined}
                  onMouseEnter={() => setActive(index)}
                  onClick={() => void apply(entry)}
                  className={`flex cursor-pointer items-center gap-1.5 rounded-md px-2 py-1 ${index === active ? "bg-elevated outline-[1px] outline-border" : ""}`}
                >
                  <span
                    className={`min-w-[44px] rounded-sm border border-border bg-well px-[5px] py-[1px] text-center font-mono text-[calc(9.5px*var(--uv-ui-scale))] font-semibold ${KIND_CLASS[entry.kind] ?? "text-t2"}`}
                  >
                    {entry.kind}
                  </span>
                  <span className="flex-1 truncate font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t1">{entry.name}</span>
                  {entry.size !== undefined ? (
                    <span className="font-mono text-[calc(10.5px*var(--uv-ui-scale))] text-t3">{entry.size}</span>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
          {applying ? <p className="px-1 text-[calc(11.5px*var(--uv-ui-scale))] text-t3">Applying…</p> : null}
          {error ? (
            <p
              role="alert"
              className="rounded-md border border-danger-line bg-danger-tint/15 px-2 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] leading-[1.35] text-danger"
            >
              {error}
            </p>
          ) : null}
        </div>
      </div>
    </div>
  );
}
