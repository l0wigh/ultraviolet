/**
 * Tableau des correspondances du Compare (G14, SPEC §1 « Matches ») : coche de transfert, fonction source,
 * fonction destination, score, statut. Un vrai `<table>` ; roving tabindex (une seule ligne dans l'ordre de
 * tabulation) — ↑ / ↓ changent la paire affichée, Espace coche ou décoche la paire.
 */
import { memo, useCallback, useRef, type KeyboardEvent } from "react";
import { isTransferable, type CompareRow, type CompareRowStatus } from "../lib/compare-rows";

/** Case à cocher de l'app (vérifiée en thème sombre, trou n° 34). */
export const COMPARE_CHECKBOX_CLASS = "h-3 w-3 accent-[var(--color-uv-solid)]";

const STATUS_CLASS: Record<CompareRowStatus, string> = {
  identical: "text-mint",
  changed: "text-amber",
  unmatched: "text-t3",
};

const TEXT = "text-[calc(12px*var(--uv-ui-scale))]";
const HEAD_CELL = `sticky top-0 z-10 bg-island-head px-3 py-1.5 text-left ${TEXT} font-medium text-t3`;

interface RowProps {
  row: CompareRow;
  selected: boolean;
  tabbable: boolean;
  checked: boolean;
  canTransfer: boolean;
  onSelect: (key: string) => void;
  onToggle: (key: string) => void;
  register: (key: string, element: HTMLTableRowElement | null) => void;
}

const Side = ({ name, address }: { name?: string; address?: string }) =>
  name === undefined ? (
    <span className="text-t3">—</span>
  ) : (
    <>
      <span className="text-t1">{name}</span> <span className="font-mono text-t3">{address}</span>
    </>
  );

const MatchRow = memo(function MatchRow({ row, selected, tabbable, checked, canTransfer, onSelect, onToggle, register }: RowProps) {
  return (
    <tr
      ref={(element) => register(row.key, element)}
      data-row=""
      data-key={row.key}
      data-selected={selected ? "true" : "false"}
      aria-current={selected ? "true" : undefined}
      tabIndex={tabbable ? 0 : -1}
      onClick={() => onSelect(row.key)}
      className="cursor-default border-b border-border/50 hover:bg-island-head focus:outline-none focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-horizon-glow"
    >
      {canTransfer ? (
        <td className="w-8 px-3 py-1">
          {isTransferable(row) ? (
            <input
              type="checkbox"
              tabIndex={-1}
              aria-label={`Transfer ${row.sourceName}`}
              checked={checked}
              onChange={() => onToggle(row.key)}
              onClick={(event) => event.stopPropagation()}
              className={COMPARE_CHECKBOX_CLASS}
            />
          ) : null}
        </td>
      ) : null}
      <td className={`px-3 py-1 ${TEXT}`}>
        <Side name={row.sourceName} address={row.sourceAddress} />
      </td>
      <td className={`px-3 py-1 ${TEXT}`}>
        <Side name={row.destinationName} address={row.destinationAddress} />
      </td>
      <td className={`px-3 py-1 font-mono tabular-nums ${TEXT} text-t1`}>{row.score === null ? "—" : row.score.toFixed(2)}</td>
      <td className={`px-3 py-1 ${TEXT} ${STATUS_CLASS[row.status]}`}>{row.status}</td>
    </tr>
  );
});

interface Props {
  rows: readonly CompareRow[];
  /** Clé de la paire affichée (doit appartenir à `rows`, sinon la première ligne est prise). */
  selectedKey: string | null;
  checked: ReadonlySet<string>;
  /** `diff.apply` accordé : colonne des coches affichée. */
  canTransfer: boolean;
  /** Analyse en cours : barres d'attente, à la même hauteur que le tableau. */
  pending: boolean;
  /** Texte d'état vide (`No matches found…` / `No functions match…`), ou `null`. */
  empty: string | null;
  onSelect: (key: string) => void;
  onToggle: (key: string) => void;
}

export function CompareMatchesTable({ rows, selectedKey, checked, canTransfer, pending, empty, onSelect, onToggle }: Props) {
  const elements = useRef(new Map<string, HTMLTableRowElement>());
  const register = useCallback((key: string, element: HTMLTableRowElement | null) => {
    if (element) elements.current.set(key, element);
    else elements.current.delete(key);
  }, []);

  const current = rows.find((row) => row.key === selectedKey) ?? rows[0] ?? null;

  const onKeyDown = (event: KeyboardEvent<HTMLTableSectionElement>) => {
    if (event.altKey || event.ctrlKey || event.metaKey || rows.length === 0) return;
    const at = rows.findIndex((row) => row.key === (event.target as HTMLElement).closest("tr")?.dataset.key);
    if (at < 0) return;
    if (event.key === " ") {
      event.preventDefault();
      if (canTransfer && isTransferable(rows[at])) onToggle(rows[at].key);
      return;
    }
    const next = event.key === "ArrowDown" ? Math.min(at + 1, rows.length - 1) : event.key === "ArrowUp" ? Math.max(at - 1, 0) : event.key === "Home" ? 0 : event.key === "End" ? rows.length - 1 : -1;
    if (next < 0) return;
    event.preventDefault();
    onSelect(rows[next].key);
    const element = elements.current.get(rows[next].key);
    element?.focus();
    element?.scrollIntoView?.({ block: "nearest" });
  };

  return (
    <div className="min-h-0 flex-1 overflow-auto" aria-busy={pending}>
      <table aria-label="Matches" className="w-full border-collapse">
        <thead>
          <tr>
            {canTransfer ? (
              <th scope="col" aria-label="Transfer" className={`${HEAD_CELL} w-8`} />
            ) : null}
            <th scope="col" className={HEAD_CELL}>
              Source function
            </th>
            <th scope="col" className={HEAD_CELL}>
              Destination function
            </th>
            <th scope="col" className={HEAD_CELL}>
              Score
            </th>
            <th scope="col" className={HEAD_CELL}>
              Status
            </th>
          </tr>
        </thead>
        <tbody onKeyDown={onKeyDown}>
          {pending
            ? null
            : rows.map((row) => (
                <MatchRow
                  key={row.key}
                  row={row}
                  selected={row.key === current?.key}
                  tabbable={row.key === current?.key}
                  checked={checked.has(row.key)}
                  canTransfer={canTransfer}
                  onSelect={onSelect}
                  onToggle={onToggle}
                  register={register}
                />
              ))}
        </tbody>
      </table>
      {pending ? (
        <div aria-hidden="true" data-compare-skeleton="" className="flex flex-col gap-2 px-3 py-3">
          {[72, 60, 66, 54, 70, 58].map((width, index) => (
            <div key={index} className="h-3 animate-pulse rounded-sm bg-elevated" style={{ width: `${width}%` }} />
          ))}
        </div>
      ) : empty ? (
        <p className={`m-0 px-3 py-3 ${TEXT} text-t3`}>{empty}</p>
      ) : null}
    </div>
  );
}
