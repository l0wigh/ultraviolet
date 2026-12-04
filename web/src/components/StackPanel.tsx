/**
 * Pile : 32 entrées, `rsp` marqué, adresses de retour annotées du symbole quand
 * l'appelant le fournit (le service ne les rend pas ici).
 */
import { useEffect, useState } from "react";
import { emuApi, type EmuStack } from "../lib/emu-api";

interface Props {
  active: boolean;
  seq: number | undefined;
  onFollow: (address: string) => void;
  symbols?: (address: string) => string | null;
}

export function StackPanel({ active, seq, onFollow, symbols }: Props) {
  const [stack, setStack] = useState<EmuStack | null>(null);

  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    const controller = new AbortController();
    void emuApi
      .stack(32, controller.signal)
      .then((next) => {
        if (!cancelled) setStack(next);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [active, seq]);

  if (!stack) {
    return <div className="p-2 text-dim-fog text-[calc(11px*var(--uv-ui-scale))]">No stack yet.</div>;
  }

  return (
    <div data-stack className="h-full overflow-auto p-2 text-[calc(11px*var(--uv-ui-scale))]">
      <table className="w-full table-fixed text-left">
        <tbody>
          {stack.entries.map((entry, index) => {
            const symbol = symbols?.(entry.value) ?? null;
            return (
              <tr key={`${entry.address}-${index}`} data-stack-entry={entry.address}>
                <th scope="row" className="uv-code w-1/2 truncate text-dim-fog">
                  {entry.address}
                  {entry.address.toLowerCase() === stack.sp.toLowerCase() ? " ← rsp" : ""}
                </th>
                <td className="uv-code min-w-0 truncate">
                  <button type="button" className="block w-full truncate text-left" onClick={() => onFollow(entry.value)}>
                    {entry.value}
                    {symbol ? <span className="ml-2 text-dim-fog">{symbol}</span> : null}
                  </button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
