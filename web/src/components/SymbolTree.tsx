/**
 * Mode `Tree` du panneau Functions (Ghidra, G9, SPEC § 1.1) : `Global → namespaces → classes → méthodes / fonctions /
 * labels`, noms démanglés. Le filtre vient du champ du panneau ; un clic sur une fonction, une méthode ou un label
 * navigue à son adresse.
 */
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { SYMBOLS_CHANGED_EVENT, ghidraSymbols, type SymbolNode, type TreeKind } from "../api/ghidra-symbols";
import { fuzzyMatch } from "../lib/fuzzy";

/** Enfants rendus par nœud avant « Show N more » : un espace de noms peut porter des milliers de fonctions. */
const PAGE = 200;

const KIND_BADGE: Record<TreeKind, { text: string; color: string }> = {
  global: { text: "ns", color: "text-t2" },
  namespace: { text: "ns", color: "text-t2" },
  class: { text: "cls", color: "text-token-type" },
  method: { text: "mth", color: "text-iris-bright" },
  function: { text: "fn", color: "text-iris-soft" },
  label: { text: "lbl", color: "text-amber" },
};

/** Feuilles navigables : une adresse y mène. */
const isNavigable = (node: SymbolNode): boolean => node.address !== undefined && (node.kind === "function" || node.kind === "method" || node.kind === "label");

// Sombre : `elevated` + contour ; clair : violet pâle (`ultraviolet-core` à 12 %).
const SELECTED_CLASS =
  "bg-elevated outline outline-[1px] outline-border [html[data-theme=light]_&]:bg-[color-mix(in_oklab,var(--color-ultraviolet-core)_12%,transparent)]";

export type TreeRow =
  | { kind: "node"; id: string; node: SymbolNode; level: number; hasChildren: boolean; open: boolean }
  | { kind: "more"; id: string; parent: string; hidden: number; level: number };

/** Le nœud ou un descendant correspond au filtre. */
function matches(node: SymbolNode, query: string, cache: Map<SymbolNode, boolean>): boolean {
  const known = cache.get(node);
  if (known !== undefined) return known;
  let result = fuzzyMatch(query, node.name) !== null || (node.address !== undefined && node.address.toLowerCase().includes(query.trim().toLowerCase()));
  if (!result) result = (node.children ?? []).some((child) => matches(child, query, cache));
  cache.set(node, result);
  return result;
}

/** Modèle plat de l'arbre. Avec un filtre, seules les branches qui portent un résultat sont gardées, et ouvertes. */
export function buildSymbolRows(root: SymbolNode, query: string, open: Record<string, boolean>, limits: Record<string, number>): TreeRow[] {
  const searching = query.trim().length > 0;
  const cache = new Map<SymbolNode, boolean>();
  const rows: TreeRow[] = [];
  const visit = (node: SymbolNode, id: string, level: number) => {
    const children = (node.children ?? []).filter((child) => !searching || matches(child, query, cache));
    const hasChildren = (node.children?.length ?? 0) > 0;
    const isOpen = searching ? children.length > 0 : (open[id] ?? level === 0);
    rows.push({ kind: "node", id, node, level, hasChildren, open: hasChildren && isOpen });
    if (!hasChildren || !isOpen) return;
    const limit = limits[id] ?? PAGE;
    children.slice(0, limit).forEach((child, index) => visit(child, `${id}/${index}:${child.kind}:${child.name}`, level + 1));
    if (children.length > limit) rows.push({ kind: "more", id: `${id}#more`, parent: id, hidden: children.length - limit, level: level + 1 });
  };
  if (!searching || matches(root, query, cache)) visit(root, "root", 0);
  return rows;
}

function Chevron({ open }: { open: boolean }) {
  return (
    <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" className={`shrink-0 transition-transform ${open ? "rotate-90" : ""}`}>
      <path d="M3 1.5 7 5 3 8.5" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

const errorText = (cause: unknown): string => (cause instanceof Error ? cause.message : String(cause));

interface Props {
  /** Change à chaque projet/epoch : relit l'arbre. */
  epochToken: string | number;
  /** Texte du champ « Filter symbols… » du panneau. */
  query: string;
  /** Navigue à l'adresse d'une fonction, d'une méthode ou d'un label. */
  onGoToAddress: (address: string) => void;
  /** Nombre de symboles (racine), pour le badge. */
  onCount?: (count: number | null) => void;
}

export function SymbolTree({ epochToken, query, onGoToAddress, onCount }: Props) {
  const [root, setRoot] = useState<SymbolNode | null>(null);
  const [truncated, setTruncated] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [limits, setLimits] = useState<Record<string, number>>({});
  const [selected, setSelected] = useState<string | null>(null);
  const container = useRef<HTMLDivElement>(null);
  const onCountRef = useRef(onCount);
  onCountRef.current = onCount;

  // un label / signet / référence a changé : l'arbre se relit
  useEffect(() => {
    const onChanged = () => setTick((value) => value + 1);
    window.addEventListener(SYMBOLS_CHANGED_EVENT, onChanged);
    return () => window.removeEventListener(SYMBOLS_CHANGED_EVENT, onChanged);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    ghidraSymbols
      .tree(controller.signal)
      .then((body) => {
        setRoot(body.root);
        setTruncated(body.truncated);
        setError(null);
        setLoading(false);
        onCountRef.current?.(body.root.count ?? null);
      })
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return;
        setError(errorText(cause));
        setLoading(false);
      });
    return () => controller.abort();
  }, [epochToken, tick]);

  const rows = useMemo(() => (root ? buildSymbolRows(root, query, open, limits) : []), [root, query, open, limits]);

  if (loading && !root) return <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">Loading…</p>;
  if (error && !root) return <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-danger">{error}</p>;
  if (!root || (root.children?.length ?? 0) === 0) return <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">No symbols</p>;
  if (rows.length === 0) return <p className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-dim-fog">No symbols match "{query.trim()}"</p>;

  const tabbable = rows.find((row) => row.kind === "node" && row.id === selected)?.id ?? rows[0].id;

  const toggle = (id: string, now: boolean) => setOpen((current) => ({ ...current, [id]: !now }));

  const activate = (row: Extract<TreeRow, { kind: "node" }>) => {
    setSelected(row.id);
    if (isNavigable(row.node) && row.node.address) onGoToAddress(row.node.address);
    else if (row.hasChildren) toggle(row.id, row.open);
  };

  const focusRow = (from: HTMLElement, delta: number | "first" | "last") => {
    const all = [...(container.current?.querySelectorAll<HTMLElement>("[data-tree-row]") ?? [])];
    const index = all.indexOf(from);
    const target = delta === "first" ? all[0] : delta === "last" ? all[all.length - 1] : all[index + delta];
    target?.focus();
  };

  const onRowKey = (event: KeyboardEvent<HTMLElement>, row: Extract<TreeRow, { kind: "node" }>) => {
    if (event.target !== event.currentTarget) return;
    switch (event.key) {
      case "ArrowDown":
        event.preventDefault();
        focusRow(event.currentTarget, 1);
        break;
      case "ArrowUp":
        event.preventDefault();
        focusRow(event.currentTarget, -1);
        break;
      case "Home":
        event.preventDefault();
        focusRow(event.currentTarget, "first");
        break;
      case "End":
        event.preventDefault();
        focusRow(event.currentTarget, "last");
        break;
      case "ArrowRight":
        if (row.hasChildren && !row.open) {
          event.preventDefault();
          toggle(row.id, false);
        }
        break;
      case "ArrowLeft":
        if (row.hasChildren && row.open) {
          event.preventDefault();
          toggle(row.id, true);
        }
        break;
      case "Enter":
      case " ":
        event.preventDefault();
        activate(row);
        break;
      default:
    }
  };

  return (
    <div ref={container} role="tree" aria-label="Symbols" data-symbol-tree className="flex flex-col gap-px p-1.5">
      {rows.map((row) => {
        if (row.kind === "more") {
          return (
            <button
              key={row.id}
              type="button"
              onClick={() => setLimits((current) => ({ ...current, [row.parent]: (current[row.parent] ?? PAGE) + PAGE }))}
              style={{ paddingLeft: 8 + row.level * 14 }}
              className="flex w-full items-center rounded-md py-1 pr-2 text-left text-[calc(11px*var(--uv-ui-scale))] font-medium text-iris-soft hover:bg-glass-white-04"
            >
              Show {row.hidden} more
            </button>
          );
        }
        const { node } = row;
        const badge = KIND_BADGE[node.kind];
        const isSelected = row.id === selected;
        return (
          <div
            key={row.id}
            role="treeitem"
            aria-level={row.level + 1}
            aria-selected={isSelected}
            aria-expanded={row.hasChildren ? row.open : undefined}
            data-tree-row={row.id}
            data-tree-kind={node.kind}
            tabIndex={row.id === tabbable ? 0 : -1}
            title={node.address ? `${node.name} — ${node.address}` : node.name}
            onClick={() => activate(row)}
            onKeyDown={(event) => onRowKey(event, row)}
            style={{ paddingLeft: 4 + row.level * 14 }}
            className={[
              "flex cursor-default items-center gap-1.5 rounded-md py-1 pr-2 transition-colors duration-100 focus-visible:outline focus-visible:outline-[1px] focus-visible:outline-horizon-glow",
              isSelected ? SELECTED_CLASS : "hover:bg-glass-white-04",
            ].join(" ")}
          >
            <span className="flex w-[10px] shrink-0 items-center justify-center text-t3">{row.hasChildren ? <Chevron open={row.open} /> : null}</span>
            <span className={`min-w-[24px] shrink-0 rounded border border-border bg-well px-1 py-[1px] text-center font-mono text-[calc(9.5px*var(--uv-ui-scale))] ${badge.color}`}>
              {badge.text}
            </span>
            <span className="min-w-0 flex-1 truncate font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t1">{node.name}</span>
            {node.count !== undefined && row.hasChildren ? (
              <span className="shrink-0 font-mono text-[calc(10px*var(--uv-ui-scale))] text-t3">{node.count}</span>
            ) : null}
          </div>
        );
      })}
      {truncated ? <p className="px-2 py-1.5 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">Tree is truncated. Use the filter to narrow it.</p> : null}
    </div>
  );
}
