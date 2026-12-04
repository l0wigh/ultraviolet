/**
 * Vue Mémoire de la session d'émulation : lecture seule via
 * `GET /emu/memory`, même présentation que le Hex (adresse + octets + ASCII).
 *
 * Écart au plan : `HexView` lit un `BinarySource`/`IndexSource` du fichier
 * ouvert, alors que la mémoire émulée vient du démon et change à chaque pas.
 * Réutiliser `HexView` aurait demandé une source binaire factice dupliquant le
 * cache de pages ; cette vue minimale lit la route du contrat.
 */
import { useEffect, useState } from "react";
import { emuApi } from "../lib/emu-api";

interface Props {
  active: boolean;
  address: string;
  size?: number;
  seq?: number;
}

const hexPairs = (hex: string): string[] => (hex.match(/../g) ?? []);

export function MemoryPanel({ active, address, size = 256, seq }: Props) {
  const [hex, setHex] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    const controller = new AbortController();
    setError(null);
    void emuApi
      .memory(address, size, controller.signal)
      .then((result) => {
        if (!cancelled) setHex(result.hex);
      })
      .catch((cause: unknown) => {
        if (!cancelled) setError(cause instanceof Error ? cause.message : "memory error");
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [active, address, size, seq]);

  if (error) return <div className="p-2 text-danger text-[calc(11px*var(--uv-ui-scale))]">{error}</div>;
  const bytes = hex ? hexPairs(hex) : [];
  const base = Number(BigInt(address.startsWith("0x") ? address : `0x${address}`));
  const rows: string[][] = [];
  for (let index = 0; index < bytes.length; index += 16) rows.push(bytes.slice(index, index + 16));

  return (
    <div data-emu-memory className="h-full overflow-auto p-2 text-[calc(11px*var(--uv-ui-scale))]">
      {rows.map((row, index) => (
        <div key={index} className="uv-code flex gap-2 whitespace-pre">
          <span className="text-dim-fog">{(base + index * 16).toString(16).padStart(8, "0")}</span>
          <span className="text-soft-quartz">{row.join(" ")}</span>
          <span className="text-dim-fog">
            {row
              .map((pair) => {
                const value = Number.parseInt(pair, 16);
                return value >= 32 && value < 127 ? String.fromCharCode(value) : ".";
              })
              .join("")}
          </span>
        </div>
      ))}
    </div>
  );
}
