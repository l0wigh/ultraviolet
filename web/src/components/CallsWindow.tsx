import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { NavSource } from "../api/nav";
import type { IndexSource } from "../api/indexSource";
import type { CalleeEntry, CallNode } from "../api/types";
import { focusIsEditable } from "./PtmlView";
import { useRovingTabindex } from "../lib/use-roving-tabindex";

interface Props {
  /** Fonction courante : racine des appels sortants et des appelants. */
  functionId: string;
  functionName?: string;
  nav: NavSource;
  index: IndexSource;
  /** Onglet affiché à l'ouverture (`Ctrl+X` → callees, `X` → callers). */
  initialTab: "callers" | "callees";
  epochToken: string | number;
  onClose: () => void;
  /** Ouvre une fonction, éventuellement sur une adresse précise. */
  onOpenFunction: (id: string, address?: string) => void;
  /** Saute à une instruction de la fonction affichée. */
  onOpenAddress: (address: string) => void;
}

interface Row {
  key: string;
  depth: number;
  label: string;
  detail?: string;
  /** Entrée repliable (site list ou nœud d'arbre). */
  expandable?: boolean;
  expanded?: boolean;
  cycle?: boolean;
  activate: () => void;
}

/**
 * Fenêtre « Calls » : appelants / appelés de la fonction courante, sites
 * d'appel dépliables, et arbre d'appels (profondeur 1 à 3, cycles marqués ↻).
 *
 * Tout se pilote au clavier : ↑/↓, ←/→ pour plier/déplier, Entrée pour suivre,
 * Échap ou la croix pour fermer (le focus revient ensuite à la vue).
 */
export function CallsWindow({
  functionId,
  functionName,
  nav,
  index,
  initialTab,
  epochToken,
  onClose,
  onOpenFunction,
  onOpenAddress,
}: Props) {
  const [tab, setTab] = useState<"callers" | "callees">(initialTab);
  const [callees, setCallees] = useState<CalleeEntry[] | null>(null);
  const [callers, setCallers] = useState<{ function: string; name: string; count: number; lines?: number[] }[] | null>(
    null,
  );
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [cursor, setCursor] = useState(0);
  const [tree, setTree] = useState<{ node: CallNode; depth: number } | null>(null);
  const [treeOpen, setTreeOpen] = useState<Record<string, boolean>>({});
  const [depth, setDepth] = useState(2);

  const panel = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  // Appelés : `/api/uv/xrefs/from`.
  useEffect(() => {
    let cancelled = false;
    setError(null);
    nav
      .xrefsFrom(functionId)
      .then((payload) => {
        if (!cancelled) setCallees(payload.callees ?? []);
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => {
      cancelled = true;
    };
  }, [nav, functionId, epochToken]);

  // Appelants : route existante `/api/uv/xrefs?target=`.
  useEffect(() => {
    let cancelled = false;
    index
      .xrefs(functionId)
      .then((payload) => {
        if (!cancelled) setCallers(payload.ready ? payload.value : []);
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => {
      cancelled = true;
    };
  }, [index, functionId, epochToken]);

  // Arbre : relu à chaque changement de direction/profondeur.
  useEffect(() => {
    if (tree === null) return;
    let cancelled = false;
    nav
      .callGraph(functionId, tab === "callers" ? "callers" : "callees", depth)
      .then((payload) => {
        if (!cancelled) setTree({ node: payload.root, depth });
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => {
      cancelled = true;
    };
  }, [nav, functionId, depth, tab, tree === null]);

  /** Lignes affichées, dans l'ordre du clavier. */
  const rows = useMemo<Row[]>(() => {
    if (tree) {
      const out: Row[] = [];
      const walk = (node: CallNode, level: number, path: string) => {
        const key = `${path}/${node.target}`;
        const children = node.children ?? [];
        const open = treeOpen[key] ?? true;
        out.push({
          key,
          depth: level,
          label: node.name,
          detail: node.cycle ? "↻" : node.kind === "import" ? "import" : undefined,
          expandable: children.length > 0,
          expanded: open,
          cycle: node.cycle,
          activate: () => onOpenFunction(node.target),
        });
        if (children.length > 0 && open) {
          children.forEach((child) => walk(child, level + 1, key));
        }
      };
      walk(tree.node, 0, "");
      return out;
    }

    const out: Row[] = [];
    if (tab === "callees") {
      for (const callee of callees ?? []) {
        const key = callee.target;
        const open = expanded[key] ?? false;
        out.push({
          key,
          depth: 0,
          label: callee.name,
          detail: `${callee.kind} · ${callee.count}×${callee.indirect ? " · indirect" : ""}`,
          expandable: callee.sites.length > 0,
          expanded: open,
          activate: () => onOpenFunction(callee.target),
        });
        if (open) {
          callee.sites.forEach((site) => {
            out.push({
              key: `${key}@${site}`,
              depth: 1,
              label: site,
              detail: "call site",
              activate: () => onOpenAddress(site),
            });
          });
        }
      }
    } else {
      for (const caller of callers ?? []) {
        out.push({
          key: caller.function,
          depth: 0,
          label: caller.name,
          detail: `${caller.count}×`,
          activate: () => onOpenFunction(caller.function),
        });
      }
    }
    return out;
  }, [callees, callers, expanded, onOpenAddress, onOpenFunction, tab, tree, treeOpen]);

  const active = rows[Math.min(cursor, Math.max(0, rows.length - 1))];

  const activate = useCallback((row: Row | undefined) => {
    row?.activate();
  }, []);

  const toggle = useCallback(
    (row: Row | undefined) => {
      if (!row || !row.expandable) return;
      if (tree) {
        setTreeOpen((current) => ({ ...current, [row.key]: !(current[row.key] ?? true) }));
      } else {
        setExpanded((current) => ({ ...current, [row.key]: !current[row.key] }));
      }
    },
    [tree],
  );

  const loadTree = useCallback(() => {
    setTree({ node: { target: functionId, name: functionName ?? functionId, kind: "function" }, depth });
    setTreeOpen({});
    setCursor(0);
  }, [depth, functionId, functionName]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (focusIsEditable()) return;
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key === "ArrowDown") {
        event.preventDefault();
        setCursor((current) => Math.min(rows.length - 1, current + 1));
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        setCursor((current) => Math.max(0, current - 1));
      } else if (event.key === "ArrowRight") {
        event.preventDefault();
        if (active?.expandable && !active.expanded) toggle(active);
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        if (active?.expandable && active.expanded) toggle(active);
      } else if (event.key === "Enter") {
        event.preventDefault();
        activate(active);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [activate, active, onClose, rows.length, toggle]);

  const roving = useRovingTabindex(tab === "callers" ? 0 : 1, 2);
  return (
    <aside
      ref={panel}
      aria-label="Calls"
      className="flex w-[340px] shrink-0 flex-col border-l border-glass-white-10"
    >
      <div
        ref={roving.ref}
        onKeyDown={roving.onKeyDown}
        role="group"
        aria-label="Calls direction"
        className="flex items-center gap-1 border-b border-glass-white-10 px-2 py-1"
      >
        {(["callers", "callees"] as const).map((entry, index) => (
          <button
            key={entry}
            type="button"
            {...roving.itemProps(index)}
            onClick={() => {
              setTab(entry);
              setCursor(0);
            }}
            aria-pressed={tab === entry}
            className={[
              "rounded-full px-2 py-[2px] text-[calc(11px*var(--uv-ui-scale))] capitalize",
              tab === entry ? "bg-glass-white-04 text-soft-quartz" : "text-ash-lilac hover:text-soft-quartz",
            ].join(" ")}
          >
            {entry}
          </button>
        ))}
        <button
          type="button"
          onClick={() => {
            if (tree) setTree(null);
            else loadTree();
            setCursor(0);
          }}
          aria-pressed={Boolean(tree)}
          className="ml-1 rounded-full border border-glass-white-10 px-2 py-[1px] text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac hover:text-soft-quartz"
        >
          Tree
        </button>
        {tree ? (
          <span className="flex items-center gap-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
            {[1, 2, 3].map((value) => (
              <button
                key={value}
                type="button"
                onClick={() => setDepth(value)}
                aria-pressed={depth === value}
                aria-label={`Tree depth ${value}`}
                className={[
                  "rounded px-1",
                  depth === value ? "bg-glass-white-04 text-soft-quartz" : "hover:text-soft-quartz",
                ].join(" ")}
              >
                {value}
              </button>
            ))}
          </span>
        ) : null}
        <button
          type="button"
          aria-label="Close calls"
          title="Close (Esc)"
          onClick={onClose}
          className="ml-auto rounded px-1 text-[calc(13px*var(--uv-ui-scale))] leading-none text-ash-lilac transition hover:bg-glass-white-04 hover:text-soft-quartz"
        >
          ×
        </button>
      </div>

      <p className="truncate px-2 py-1 text-[calc(10px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog">
        {tree ? `Call tree — ${functionName ?? functionId}` : `${tab} of ${functionName ?? functionId}`}
      </p>

      {error ? (
        <p role="alert" className="px-2 py-1 text-[calc(11px*var(--uv-ui-scale))] text-danger">
          {error}
        </p>
      ) : null}

      <div className="min-h-0 flex-1 overflow-y-auto" role="listbox" aria-label="Calls list">
        {rows.length === 0 ? (
          <p className="px-2 py-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
            {tab === "callers" ? "No caller found." : "No callee found."}
          </p>
        ) : (
          rows.map((row, index) => (
            <div
              key={row.key}
              role="option"
              aria-selected={index === cursor}
              data-calls-row={row.key}
              onClick={() => {
                setCursor(index);
                activate(row);
              }}
              onDoubleClick={() => activate(row)}
              className={[
                "flex w-full items-center gap-1 px-2 py-[2px] text-left font-mono text-[calc(12px*var(--uv-ui-scale))]",
                index === cursor ? "bg-glass-white-04 text-soft-quartz" : "text-ash-lilac hover:bg-glass-white-02",
              ].join(" ")}
            >
              <span style={{ width: row.depth * 12 }} aria-hidden="true" />
              {row.expandable ? (
                <button
                  type="button"
                  aria-label={`${row.expanded ? "Collapse" : "Expand"} ${row.label}`}
                  onClick={(event) => {
                    event.stopPropagation();
                    setCursor(index);
                    toggle(row);
                  }}
                  className="w-3 shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog"
                >
                  {row.expanded ? "▾" : "▸"}
                </button>
              ) : (
                <span className="w-3 shrink-0" aria-hidden="true" />
              )}
              <span className={row.cycle ? "truncate text-lilac-beam" : "truncate"}>{row.label}</span>
              {row.detail ? <span className="ml-auto shrink-0 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">{row.detail}</span> : null}
            </div>
          ))
        )}
      </div>

      <p className="border-t border-glass-white-10 px-2 py-1 text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">
        ↑↓ move · ←/→ collapse · Enter open · Esc close
      </p>
    </aside>
  );
}
