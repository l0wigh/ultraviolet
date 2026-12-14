import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { UvLanguage } from "../api/types";
import { fuzzyMatch } from "../lib/fuzzy";
import { fieldBorder } from "./InlineEditor";
import { Segmented } from "./Segmented";

/** Choix d'architecture : `auto` laisse le loader décider, `other` ouvre la liste complète. */
export type Arch = "auto" | "x86" | "x86-64" | "arm" | "arm64" | "other";

interface Quick {
  arch: Exclude<Arch, "auto" | "other">;
  label: string;
  /** Langage Ghidra le plus courant de la famille, utilisé tant que la liste du service manque. */
  fallback: string;
  /** Appartenance à la famille (processeur, boutisme, taille). */
  match: (language: UvLanguage) => boolean;
  /** Variante préférée quand la famille en compte plusieurs. */
  variant: string;
}

const is = (language: UvLanguage, processor: string, size: number) =>
  language.processor.toLowerCase() === processor && language.endian === "LE" && language.size === size;

/** Les quatre architectures garanties et testées (plan G5 § 6). */
const QUICK: Quick[] = [
  { arch: "x86", label: "x86", fallback: "x86:LE:32:default", match: (l) => is(l, "x86", 32), variant: "default" },
  { arch: "x86-64", label: "x86-64", fallback: "x86:LE:64:default", match: (l) => is(l, "x86", 64), variant: "default" },
  { arch: "arm", label: "ARM", fallback: "ARM:LE:32:v8", match: (l) => is(l, "arm", 32), variant: "v8" },
  { arch: "arm64", label: "ARM64", fallback: "AARCH64:LE:64:v8A", match: (l) => is(l, "aarch64", 64), variant: "v8A" },
];

/** Langage d'un choix rapide : celui du service si on l'a, sinon le repli de la famille. */
export function resolveQuick(arch: Arch, languages: readonly UvLanguage[] | null): string | null {
  const quick = QUICK.find((entry) => entry.arch === arch);
  if (!quick) return null;
  const family = (languages ?? []).filter(quick.match);
  return (family.find((l) => l.variant === quick.variant) ?? family[0])?.id ?? quick.fallback;
}

/** Filtre flou sur l'identifiant et la description ; l'ordre du service (testés d'abord) est gardé. */
export function filterLanguages(languages: readonly UvLanguage[], query: string): UvLanguage[] {
  if (query.trim() === "") return [...languages];
  return languages.filter(
    (language) => fuzzyMatch(query, language.id) !== null || fuzzyMatch(query, language.description) !== null,
  );
}

interface Props {
  /** `null` : liste pas encore reçue. */
  languages: UvLanguage[] | null;
  /** Message d'échec de `GET /api/uv/languages`. */
  loadError?: string | null;
  arch: Arch;
  /** Langage retenu (`null` en `auto`, ou en `other` tant qu'aucun n'est choisi). */
  language: string | null;
  onChange: (next: { arch: Arch; language: string | null }) => void;
  disabled?: boolean;
  /** Erreur en ligne sous le sélecteur (langage requis en raw). */
  error?: string | null;
}

/**
 * Sélecteur d'architecture en deux temps (G5, SPEC § 1) : des choix rapides pour les
 * architectures garanties, puis `Other…` qui ouvre la liste complète des langages de Ghidra,
 * filtrable au clavier (↑ ↓ Entrée Échap). Les langages jamais testés portent « untested ».
 */
export function LanguagePicker({ languages, loadError = null, arch, language, onChange, disabled = false, error = null }: Props) {
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(arch === "other");
  const [highlight, setHighlight] = useState(0);
  const filter = useRef<HTMLInputElement | null>(null);
  const list = useRef<HTMLDivElement | null>(null);
  const root = useRef<HTMLDivElement | null>(null);
  const listId = useId();

  const filtered = useMemo(() => filterLanguages(languages ?? [], query), [languages, query]);
  const selected = languages?.find((entry) => entry.id === language) ?? null;
  const showList = arch === "other" && open;

  // `Other…` activé : le champ de filtre prend le focus
  useEffect(() => {
    if (showList) filter.current?.focus();
  }, [showList]);

  // la ligne surlignée suit le clavier
  useEffect(() => {
    if (!showList) return;
    const row = list.current?.querySelector<HTMLElement>(`[data-lang-index="${highlight}"]`);
    row?.scrollIntoView?.({ block: "nearest" });
  }, [highlight, showList]);

  const choose = (id: string) => {
    onChange({ arch: "other", language: id });
    // la liste se referme sur le choix ; le focus revient sur `Other…` (pas de perte au clavier)
    setOpen(false);
    const buttons = root.current?.querySelectorAll<HTMLElement>("[data-segmented] button");
    buttons?.[buttons.length - 1]?.focus();
  };

  const onKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setHighlight((current) => Math.min(filtered.length - 1, current + 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setHighlight((current) => Math.max(0, current - 1));
    } else if (event.key === "Enter") {
      // Entrée ne doit jamais envoyer un formulaire parent
      event.preventDefault();
      const target = filtered[highlight];
      if (target) choose(target.id);
    } else if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      setOpen(false);
    }
  };

  const small = "text-[calc(11.5px*var(--uv-ui-scale))]";
  return (
    <div ref={root} className="flex flex-col gap-1">
      <div className={`${small} text-t2`}>Architecture</div>
      <Segmented
        label="Architecture"
        fill
        segments={[
          {
            id: "auto",
            label: "Auto",
            pressed: arch === "auto",
            onClick: () => !disabled && onChange({ arch: "auto", language: null }),
          },
          ...QUICK.map((entry) => ({
            id: entry.arch,
            label: entry.label,
            pressed: arch === entry.arch,
            onClick: () => !disabled && onChange({ arch: entry.arch, language: resolveQuick(entry.arch, languages) }),
          })),
          {
            id: "other",
            label: "Other…",
            pressed: arch === "other",
            onClick: () => {
              if (disabled) return;
              setOpen(true);
              setQuery("");
              setHighlight(Math.max(0, (languages ?? []).findIndex((entry) => entry.id === language)));
              onChange({ arch: "other", language: arch === "other" ? language : null });
            },
          },
        ]}
      />
      {error ? (
        <p role="alert" className={`m-0 ${small} text-danger`}>
          {error}
        </p>
      ) : null}

      {arch === "other" ? (
        <>
          {showList ? (
            <div className="mt-1 overflow-hidden rounded-lg border border-border bg-well">
              <div className="border-b border-border p-[6px]">
                <input
                  ref={filter}
                  type="text"
                  role="combobox"
                  aria-label="Filter Ghidra languages"
                  aria-expanded="true"
                  aria-controls={listId}
                  aria-activedescendant={filtered[highlight] ? `${listId}-${highlight}` : undefined}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="Filter Ghidra languages…"
                  value={query}
                  disabled={disabled}
                  onChange={(event) => {
                    setQuery(event.target.value);
                    setHighlight(0);
                  }}
                  onKeyDown={onKeyDown}
                  className={`h-[26px] w-full rounded-md border bg-well px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:outline-none ${fieldBorder(null)}`}
                />
              </div>
              <div ref={list} id={listId} role="listbox" aria-label="Ghidra languages" className="max-h-[150px] overflow-y-auto">
                {languages === null ? (
                  <p role={loadError ? "alert" : "status"} className={`m-0 px-2 py-2 ${small} ${loadError ? "text-danger" : "text-t3"}`}>
                    {loadError ?? "Loading languages…"}
                  </p>
                ) : filtered.length === 0 ? (
                  <p className={`m-0 px-2 py-2 ${small} text-t3`}>No language matches &quot;{query}&quot;.</p>
                ) : (
                  filtered.map((entry, index) => (
                    <div
                      key={entry.id}
                      id={`${listId}-${index}`}
                      role="option"
                      aria-selected={entry.id === language}
                      data-lang-index={index}
                      // classes de ligne sélectionnée de l'app : violet pâle en thème clair
                      data-row=""
                      data-selected={index === highlight ? "true" : undefined}
                      title={entry.description}
                      onMouseEnter={() => setHighlight(index)}
                      onClick={() => choose(entry.id)}
                      className={[
                        "flex w-full cursor-pointer items-center justify-between gap-2 px-2 py-1 text-left font-mono",
                        small,
                        index === highlight || entry.id === language ? "text-t1" : "text-t2",
                      ].join(" ")}
                    >
                      <span className="truncate">{entry.id}</span>
                      {entry.tested ? null : (
                        <span className="shrink-0 font-sans text-[calc(10.5px*var(--uv-ui-scale))] text-amber">untested</span>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          ) : language ? (
            <p className={`m-0 font-mono ${small} text-t2`} data-selected-language="">
              {language}
            </p>
          ) : null}
          {selected && !selected.tested ? (
            <p role="status" className={`m-0 ${small} text-amber`}>
              Untested architecture — analysis may be incomplete.
            </p>
          ) : null}
        </>
      ) : null}
    </div>
  );
}
