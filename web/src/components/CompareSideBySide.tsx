/**
 * C décompilé côte à côte du Compare (G14, SPEC §1 « Decompiled C ») : deux volets (source, destination),
 * texte brut du service avec numéros de ligne ; les lignes retirées (source) et ajoutées (destination) sont
 * surlignées par un diff par lignes. Pas de coloration PTML : l'API de lecture d'une paire de projets n'a pas
 * de jetons (écart signalé, `docs/CONTRACT-diff.md` §8).
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { ghidraDiff, type GhidraDiffApi } from "../api/ghidra-diff";
import type { CompareRow } from "../lib/compare-rows";
import { diffLines } from "../lib/line-diff";

export const NO_SOURCE_FUNCTION = "No matching function in source.";
export const NO_DESTINATION_FUNCTION = "No matching function in destination.";

/** Attente avant de demander le C d'une paire : les ↑ / ↓ rapides ne lancent pas une décompilation par ligne. */
const FETCH_DELAY_MS = 120;

type PaneState =
  | { kind: "absent" }
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; name: string; address: string; c: string };

interface Target {
  projectId: string;
  address: string | undefined;
}

/** Le C d'une fonction par projet et adresse ; les paires déjà vues se rouvrent sans nouvel appel. */
function useFunctionC(target: Target, api: GhidraDiffApi, wait: boolean, refreshKey: number): PaneState {
  const cache = useRef(new Map<string, { name: string; address: string; c: string }>());
  const [state, setState] = useState<PaneState>({ kind: "idle" });
  const { projectId, address } = target;

  // nouvelle comparaison ou transfert appliqué : le C déjà lu n'est plus fiable
  useEffect(() => {
    cache.current.clear();
  }, [refreshKey]);

  useEffect(() => {
    if (address === undefined) {
      setState({ kind: "absent" });
      return;
    }
    if (wait) {
      setState({ kind: "idle" });
      return;
    }
    const key = `${projectId}:${address}`;
    const hit = cache.current.get(key);
    if (hit) {
      setState({ kind: "ready", ...hit });
      return;
    }
    setState({ kind: "loading" });
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      api
        .functionC(projectId, address, controller.signal)
        .then((result) => {
          if (controller.signal.aborted) return;
          const value = { name: result.name, address: result.address, c: result.c };
          cache.current.set(key, value);
          setState({ kind: "ready", ...value });
        })
        .catch((cause: unknown) => {
          if (controller.signal.aborted) return;
          setState({ kind: "error", message: cause instanceof Error ? cause.message : String(cause) });
        });
    }, FETCH_DELAY_MS);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [projectId, address, api, wait, refreshKey]);

  return state;
}

interface PaneProps {
  side: "source" | "destination";
  project: string;
  state: PaneState;
  absentText: string;
  /** Lignes à surligner (indices 0-based) et teinte. */
  marked: ReadonlySet<number>;
}

/* En clair, `danger-tint` est déjà un rose pâle : à 15 % il disparaît sur le fond
   lavande (ratio ~1,03:1). On le pose plein dans ce thème seulement, comme la
   teinte `mint/15` de la destination ; le sombre garde exactement sa valeur. */
const MARK_CLASS = {
  source: "bg-danger-tint/15 [html[data-theme=light]_&]:bg-danger-tint",
  destination: "bg-mint/15",
} as const;

function Pane({ side, project, state, absentText, marked }: PaneProps) {
  const lines = useMemo(() => (state.kind === "ready" ? state.c.split("\n") : []), [state]);
  return (
    <div data-compare-pane={side} className="flex min-h-0 min-w-0 flex-col border-border first:border-r max-[899px]:first:border-b max-[899px]:first:border-r-0">
      <div className="flex shrink-0 items-baseline gap-2 border-b border-border bg-well px-3 py-1.5 text-[calc(12px*var(--uv-ui-scale))] text-t1">
        <span className="truncate">
          {project}
          {state.kind === "ready" ? ` · ${state.name}` : ""}
        </span>
        {state.kind === "ready" ? <span className="shrink-0 font-mono text-t3">{state.address}</span> : null}
      </div>
      <div aria-label={`${side === "source" ? "Source" : "Destination"} C`} role="region" className="min-h-0 flex-1 overflow-auto" aria-busy={state.kind === "loading"}>
        {state.kind === "absent" ? (
          <p className="m-0 px-3 py-3 text-[calc(12px*var(--uv-ui-scale))] text-t3">{absentText}</p>
        ) : state.kind === "error" ? (
          <p role="alert" className="m-0 px-3 py-3 text-[calc(12px*var(--uv-ui-scale))] text-danger">
            {state.message}
          </p>
        ) : state.kind === "ready" ? (
          <pre className="uv-code m-0 min-w-max py-1">
            {lines.map((text, index) => (
              <div key={index} data-line={index + 1} data-diff={marked.has(index) ? (side === "source" ? "removed" : "added") : undefined} className={`flex ${marked.has(index) ? MARK_CLASS[side] : ""}`}>
                <span aria-hidden="true" className="w-11 shrink-0 select-none pr-3 text-right text-t3">
                  {index + 1}
                </span>
                <span className="whitespace-pre text-t1">{text === "" ? " " : text}</span>
              </div>
            ))}
          </pre>
        ) : (
          <div aria-hidden="true" data-compare-skeleton="" className="flex flex-col gap-2 px-3 py-3">
            {[64, 48, 70, 56, 40].map((width, index) => (
              <div key={index} className="h-3 animate-pulse rounded-sm bg-elevated" style={{ width: `${width}%` }} />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

interface Props {
  /** Paire affichée (`null` : rien de sélectionné). */
  row: CompareRow | null;
  /** Projets de la comparaison : identifiants (pour le service) et noms (pour les en-têtes de volet). */
  source: { id: string; name: string };
  destination: { id: string; name: string };
  /** Analyse en cours ou pas encore de résultat : volets d'attente. */
  pending: boolean;
  /** Change à chaque nouvelle comparaison ou transfert appliqué : le C en cache est relu. */
  refreshKey?: number;
  api?: GhidraDiffApi;
}

export function CompareSideBySide({ row, source, destination, pending, refreshKey = 0, api = ghidraDiff }: Props) {
  const hold = pending || row === null;
  const left = useFunctionC({ projectId: source.id, address: row?.sourceAddress }, api, hold, refreshKey);
  const right = useFunctionC({ projectId: destination.id, address: row?.destinationAddress }, api, hold, refreshKey);

  const marks = useMemo(() => {
    if (left.kind !== "ready" || right.kind !== "ready") return { removed: new Set<number>(), added: new Set<number>() };
    return diffLines(left.c.split("\n"), right.c.split("\n"));
  }, [left, right]);

  // volets d'attente (aucune paire, ou analyse en cours) : un état « idle » sans texte
  const empty = new Set<number>();
  return (
    <div data-compare-split="" className="grid min-h-0 flex-1 grid-cols-1 min-[900px]:grid-cols-2 max-[899px]:grid-rows-2">
      <Pane side="source" project={source.name} state={row === null ? { kind: "idle" } : left} absentText={NO_SOURCE_FUNCTION} marked={hold ? empty : marks.removed} />
      <Pane side="destination" project={destination.name} state={row === null ? { kind: "idle" } : right} absentText={NO_DESTINATION_FUNCTION} marked={hold ? empty : marks.added} />
    </div>
  );
}
