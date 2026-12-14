import { useMemo, useRef, useState, type KeyboardEvent } from "react";
import { TYPE_DRAG_MIME, type GhidraTypeEntry } from "../api/ghidra-types";
import { fuzzyMatch } from "../lib/fuzzy";
import { TypeKindBadge, formatTypeSize } from "./TypeKindBadge";

/** Lignes rendues par section avant « Show N more » : une archive peut avoir des dizaines de milliers de types. */
const PAGE = 200;

/** Genres que l'éditeur de struct sait ouvrir (SPEC § 7 : struct, union, enum, typedef). */
const OPENABLE = new Set(["struct", "union", "enum", "typedef"]);
export const canOpenType = (entry: GhidraTypeEntry): boolean => OPENABLE.has(entry.kind);

/** Seuls les types du programme sont supprimables (les archives et les built-ins sont en lecture seule). */
export const canDeleteType = (entry: GhidraTypeEntry): boolean => entry.archive === "program";

export type TypeRow =
  | { kind: "group"; id: string; label: string; count: number; open: boolean }
  | { kind: "category"; id: string; label: string; count: number; open: boolean }
  | { kind: "row"; entry: GhidraTypeEntry; level: number; indices: number[] }
  | { kind: "more"; key: string; hidden: number; level: number };

const PROGRAM = "program";
const BUILTIN = "builtin";

function groupOf(entry: GhidraTypeEntry): { id: string; label: string; order: number } {
  if (entry.archive === "program") return { id: PROGRAM, label: "Program", order: 0 };
  if (entry.archive === "BuiltInTypes") return { id: BUILTIN, label: "Built-ins", order: 2 };
  return { id: `archive:${entry.archive}`, label: entry.archive, order: 1 };
}

interface Scored {
  entry: GhidraTypeEntry;
  score: number;
  indices: number[];
}

const byName = (a: Scored, b: Scored) => a.entry.name.localeCompare(b.entry.name, undefined, { sensitivity: "base" });

/**
 * Modèle plat de l'arbre : groupe (archive) → catégorie → types. Sans recherche, seul `Program` est ouvert ;
 * avec une recherche, tout ce qui a un résultat s'ouvre et les types sont classés par score.
 */
export function buildTypeRows(
  types: readonly GhidraTypeEntry[],
  query: string,
  open: Record<string, boolean>,
  limits: Record<string, number>,
): TypeRow[] {
  const searching = query.trim().length > 0;
  const groups = new Map<string, { label: string; order: number; items: Scored[] }>();
  for (const entry of types) {
    const match = fuzzyMatch(query, entry.name);
    if (!match) continue;
    const meta = groupOf(entry);
    let group = groups.get(meta.id);
    if (!group) groups.set(meta.id, (group = { label: meta.label, order: meta.order, items: [] }));
    group.items.push({ entry, score: match.score, indices: match.indices });
  }
  const sorter = searching ? (a: Scored, b: Scored) => b.score - a.score || byName(a, b) : byName;
  const isOpen = (id: string, fallback: boolean) => searching || (open[id] ?? fallback);

  const rows: TypeRow[] = [];
  const pushRows = (items: Scored[], key: string, level: number) => {
    const limit = limits[key] ?? PAGE;
    for (const item of items.slice(0, limit)) rows.push({ kind: "row", entry: item.entry, level, indices: item.indices });
    if (items.length > limit) rows.push({ kind: "more", key, hidden: items.length - limit, level });
  };

  const ordered = [...groups.entries()].sort(([idA, a], [idB, b]) => a.order - b.order || idA.localeCompare(idB));
  for (const [id, group] of ordered) {
    const groupOpen = isOpen(id, id === PROGRAM);
    rows.push({ kind: "group", id, label: group.label, count: group.items.length, open: groupOpen });
    if (!groupOpen) continue;
    const byCategory = new Map<string, Scored[]>();
    for (const item of group.items) {
      const list = byCategory.get(item.entry.category) ?? [];
      list.push(item);
      byCategory.set(item.entry.category, list);
    }
    const root = (byCategory.get("/") ?? []).sort(sorter);
    pushRows(root, id, 1);
    for (const category of [...byCategory.keys()].filter((name) => name !== "/").sort()) {
      const items = byCategory.get(category)!.sort(sorter);
      const categoryId = `${id}|${category}`;
      const categoryOpen = isOpen(categoryId, true);
      rows.push({ kind: "category", id: categoryId, label: category, count: items.length, open: categoryOpen });
      if (categoryOpen) pushRows(items, categoryId, 2);
    }
  }
  return rows;
}

const HEADER_CLASS =
  "flex w-full items-center gap-1.5 rounded-md px-2 py-1 text-left text-[calc(11px*var(--uv-ui-scale))] font-medium text-t2 transition-colors duration-100 hover:bg-glass-white-04 hover:text-t1";

// Sombre : `elevated` + contour ; clair : violet pâle (`ultraviolet-core` à 12 %, comme les onglets et les lignes de ASM).
const SELECTED_CLASS =
  "bg-elevated outline outline-[1px] outline-border [html[data-theme=light]_&]:bg-[color-mix(in_oklab,var(--color-ultraviolet-core)_12%,transparent)]";

function Chevron({ open }: { open: boolean }) {
  return (
    <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" className={`shrink-0 transition-transform ${open ? "rotate-90" : ""}`}>
      <path d="M3 1.5 7 5 3 8.5" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function Highlighted({ text, indices }: { text: string; indices: number[] }) {
  if (indices.length === 0) return <>{text}</>;
  const marked = new Set(indices);
  // runs consécutifs : un seul `<span>` par suite de caractères retenus
  const parts: { text: string; match: boolean }[] = [];
  [...text].forEach((char, index) => {
    const match = marked.has(index);
    const last = parts[parts.length - 1];
    if (last && last.match === match) last.text += char;
    else parts.push({ text: char, match });
  });
  return (
    <>
      {parts.map((part, index) =>
        part.match ? (
          <span key={index} className="text-iris-bright">
            {part.text}
          </span>
        ) : (
          part.text
        ),
      )}
    </>
  );
}

interface Props {
  types: readonly GhidraTypeEntry[];
  query: string;
  selectedPath: string | null;
  onSelect: (path: string) => void;
  /** Double-clic ou Entrée sur un type ouvrable. */
  onOpen: (entry: GhidraTypeEntry) => void;
  /** Bouton `×` ou touche Suppr (types du programme seulement) ; absent = pas de suppression. */
  onDelete?: (entry: GhidraTypeEntry) => void;
}

/** Arbre des types : groupes repliables, recherche floue, lignes glissables vers le C (`TYPE_DRAG_MIME`). */
export function TypesTree({ types, query, selectedPath, onSelect, onOpen, onDelete }: Props) {
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [limits, setLimits] = useState<Record<string, number>>({});
  const tree = useRef<HTMLDivElement>(null);
  const rows = useMemo(() => buildTypeRows(types, query, open, limits), [types, query, open, limits]);
  const typeRows = rows.filter((row): row is Extract<TypeRow, { kind: "row" }> => row.kind === "row");
  // roving tabindex : la ligne sélectionnée (sinon la première) est seule dans l'ordre de tabulation
  const tabbable = typeRows.some((row) => row.entry.path === selectedPath) ? selectedPath : (typeRows[0]?.entry.path ?? null);

  if (types.length === 0) return <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">No types defined</p>;
  if (rows.length === 0) {
    return <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">No types match "{query.trim()}"</p>;
  }

  const move = (from: HTMLElement, target: "next" | "prev" | "first" | "last") => {
    const all = [...(tree.current?.querySelectorAll<HTMLElement>("[data-type-row]") ?? [])];
    const index = all.indexOf(from);
    const next =
      target === "first" ? all[0] : target === "last" ? all[all.length - 1] : all[index + (target === "next" ? 1 : -1)];
    if (!next?.dataset.typePath) return;
    next.focus();
    onSelect(next.dataset.typePath);
  };

  const onRowKey = (event: KeyboardEvent<HTMLElement>, entry: GhidraTypeEntry) => {
    if (event.target !== event.currentTarget) return;
    switch (event.key) {
      case "ArrowDown":
        event.preventDefault();
        move(event.currentTarget, "next");
        break;
      case "ArrowUp":
        event.preventDefault();
        move(event.currentTarget, "prev");
        break;
      case "Home":
        event.preventDefault();
        move(event.currentTarget, "first");
        break;
      case "End":
        event.preventDefault();
        move(event.currentTarget, "last");
        break;
      case "Enter":
        event.preventDefault();
        if (canOpenType(entry)) onOpen(entry);
        break;
      case "Delete":
        if (onDelete && canDeleteType(entry)) {
          event.preventDefault();
          onDelete(entry);
        }
        break;
      default:
    }
  };

  return (
    <div ref={tree} role="tree" aria-label="Types" className="flex flex-col gap-px">
      {rows.map((row) => {
        if (row.kind === "group" || row.kind === "category") {
          const group = row.kind === "group";
          return (
            <button
              key={row.id}
              type="button"
              aria-expanded={row.open}
              {...(group ? { "data-type-group": row.id } : { "data-type-category": row.id })}
              onClick={() => setOpen((current) => ({ ...current, [row.id]: !row.open }))}
              className={`${HEADER_CLASS} ${group ? "" : "pl-4"}`}
            >
              <Chevron open={row.open} />
              <span className={`min-w-0 flex-1 truncate ${group ? "uppercase tracking-wide" : "font-mono"}`}>{row.label}</span>
              <span className="font-mono text-[calc(10px*var(--uv-ui-scale))] text-t3">{row.count}</span>
            </button>
          );
        }
        if (row.kind === "more") {
          return (
            <button
              key={`more:${row.key}`}
              type="button"
              onClick={() => setLimits((current) => ({ ...current, [row.key]: (current[row.key] ?? PAGE) + PAGE }))}
              className={`${HEADER_CLASS} ${row.level === 2 ? "pl-6" : "pl-4"} text-iris-soft`}
            >
              Show {row.hidden} more
            </button>
          );
        }
        const { entry } = row;
        const selected = entry.path === selectedPath;
        return (
          <div
            key={entry.path}
            role="treeitem"
            aria-selected={selected}
            aria-level={row.level + 1}
            data-type-row
            data-type-path={entry.path}
            tabIndex={entry.path === tabbable ? 0 : -1}
            draggable="true"
            title={entry.path}
            onClick={() => onSelect(entry.path)}
            onDoubleClick={() => {
              if (canOpenType(entry)) onOpen(entry);
            }}
            onKeyDown={(event) => onRowKey(event, entry)}
            onDragStart={(event) => {
              event.dataTransfer.setData(TYPE_DRAG_MIME, entry.path);
              event.dataTransfer.setData("text/plain", entry.name);
              event.dataTransfer.effectAllowed = "copy";
            }}
            className={[
              "group flex cursor-default items-center gap-1.5 rounded-md py-1 pr-2 transition-colors duration-100 focus-visible:outline focus-visible:outline-[1px] focus-visible:outline-horizon-glow",
              row.level === 2 ? "pl-6" : "pl-4",
              selected ? SELECTED_CLASS : "hover:bg-glass-white-04",
            ].join(" ")}
          >
            <TypeKindBadge kind={entry.kind} />
            <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-t1">
              <Highlighted text={entry.name} indices={row.indices} />
            </span>
            <span className="shrink-0 font-mono text-[10.5px] text-t3" title={entry.size === undefined ? undefined : `${entry.size} bytes`}>
              {formatTypeSize(entry.size)}
            </span>
            {onDelete && canDeleteType(entry) ? (
              <button
                type="button"
                tabIndex={-1}
                aria-label={`Delete ${entry.name}`}
                title="Delete"
                onClick={(event) => {
                  event.stopPropagation();
                  onDelete(entry);
                }}
                className="shrink-0 rounded px-1 text-[calc(11px*var(--uv-ui-scale))] leading-none text-t3 opacity-0 hover:text-danger focus-visible:opacity-100 group-hover:opacity-100"
              >
                ×
              </button>
            ) : null}
            <span aria-hidden="true" className="shrink-0 cursor-grab select-none text-[calc(10px*var(--uv-ui-scale))] leading-none text-t3 opacity-0 group-hover:opacity-100">
              ⋮⋮
            </span>
          </div>
        );
      })}
    </div>
  );
}
