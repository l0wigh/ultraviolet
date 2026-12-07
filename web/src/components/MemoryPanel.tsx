/**
 * Vue Mémoire de la session d'émulation : lecture via `GET /emu/memory`,
 * édition d'un octet par double-clic (`POST /memory`), watchpoints sur une
 * sélection (« Break on write » / « Break on read ») et copie vers les patchs
 * (« Make patch », `POST /to-patch`).
 *
 * Écart au plan : `HexView` lit une `BinarySource` du fichier ouvert ; la
 * mémoire émulée vient du démon et change à chaque pas.
 */
import { useEffect, useState } from "react";
import { emuApi } from "../lib/emu-api";

interface Props {
  active: boolean;
  address: string;
  size?: number;
  seq?: number;
  onWatch: (address: string, size: number, access: "r" | "w" | "rw") => void;
  onMakePatch: (address: string, size: number) => void;
  onEditByte: (address: string, hex: string) => void;
  /** Avertissement du parent (sélection qui coupe une instruction). */
  notice?: string | null;
  onNotice: (message: string | null) => void;
}

const hexPairs = (hex: string): string[] => (hex.match(/../g) ?? []);

export function MemoryPanel({
  active,
  address,
  size = 256,
  seq,
  onWatch,
  onMakePatch,
  onEditByte,
  notice,
  onNotice,
}: Props) {
  const [hex, setHex] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selection, setSelection] = useState<{ start: number; end: number } | null>(null);
  const [byteEditor, setByteEditor] = useState<{ address: string; value: string; error: string | null } | null>(null);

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

  const low = selection ? Math.min(selection.start, selection.end) : null;
  const high = selection ? Math.max(selection.start, selection.end) : null;
  const length = low !== null && high !== null ? high - low + 1 : 0;
  const at = (offset: number) => `0x${(base + offset).toString(16)}`;

  return (
    <div className="flex h-full flex-col text-[calc(11px*var(--uv-ui-scale))]">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-glass-white-10 px-2 py-1">
        <span data-selection-info className="uv-code shrink-0 text-dim-fog">
          {low !== null ? `${at(low)} + ${length}` : "no selection"}
        </span>
        <button
          type="button"
          aria-label="Break on write"
          className="shrink-0 whitespace-nowrap rounded-full border border-glass-white-10 px-2 py-[1px] text-ash-lilac disabled:opacity-40"
          disabled={low === null}
          onClick={() => low !== null && onWatch(at(low), length, "w")}
        >
          Break on write
        </button>
        <button
          type="button"
          aria-label="Break on read"
          className="shrink-0 whitespace-nowrap rounded-full border border-glass-white-10 px-2 py-[1px] text-ash-lilac disabled:opacity-40"
          disabled={low === null}
          onClick={() => low !== null && onWatch(at(low), length, "r")}
        >
          Break on read
        </button>
        <button
          type="button"
          aria-label="Make patch"
          className="shrink-0 whitespace-nowrap rounded-full border border-glass-white-10 px-2 py-[1px] text-ash-lilac disabled:opacity-40"
          disabled={low === null}
          onClick={() => low !== null && onMakePatch(at(low), length)}
        >
          Make patch
        </button>
        {notice ? <span data-memory-notice className="min-w-0 truncate text-warning">{notice}</span> : null}
      </div>
      {byteEditor ? (
        <form
          className="flex shrink-0 flex-wrap items-center gap-2 border-b border-glass-white-10 px-2 py-1"
          onSubmit={(event) => {
            event.preventDefault();
            const clean = byteEditor.value.trim().toLowerCase();
            if (!/^[0-9a-f]{2}$/.test(clean)) {
              setByteEditor({ ...byteEditor, error: "Two hex digits expected." });
              return;
            }
            onEditByte(byteEditor.address, clean);
            setByteEditor(null);
            onNotice(null);
          }}
        >
          <label className="text-dim-fog" htmlFor="memory-byte-value">
            Byte at {byteEditor.address}
          </label>
          <input
            id="memory-byte-value"
            aria-label="Byte value"
            autoFocus
            autoComplete="off"
            value={byteEditor.value}
            maxLength={2}
            onChange={(event) => setByteEditor({ ...byteEditor, value: event.target.value, error: null })}
            onKeyDown={(event) => {
              if (event.key === "Escape") {
                event.preventDefault();
                setByteEditor(null);
              }
            }}
            className="w-12 rounded border border-glass-white-10 bg-glass-white-04 px-2 py-[2px] font-mono text-soft-quartz focus:border-horizon-glow focus:outline-none"
          />
          <button type="submit" className="rounded-full border border-horizon-glow/60 px-2 py-[1px] text-soft-quartz">
            Save
          </button>
          <button type="button" onClick={() => setByteEditor(null)} className="rounded-full border border-glass-white-10 px-2 py-[1px] text-ash-lilac">
            Cancel
          </button>
          {byteEditor.error ? <span role="alert" className="text-danger">{byteEditor.error}</span> : null}
        </form>
      ) : null}
      <div data-emu-memory className="min-h-0 flex-1 overflow-auto p-2">
        {rows.map((row, index) => (
          <div key={index} className="uv-code flex gap-2 whitespace-pre">
            <span className="text-dim-fog">{(base + index * 16).toString(16).padStart(8, "0")}</span>
            <span className="flex gap-1">
              {row.map((pair, column) => {
                const offset = index * 16 + column;
                const selected = low !== null && high !== null && offset >= low && offset <= high;
                return (
                  <button
                    key={column}
                    type="button"
                    data-memory-byte={at(offset)}
                    data-memory-selected={selected ? "true" : undefined}
                    className={`rounded px-[1px] ${selected ? "bg-emu-cov/30 text-soft-quartz" : "text-soft-quartz"}`}
                    onClick={(event) => {
                      onNotice(null);
                      setSelection((current) =>
                        event.shiftKey && current ? { start: current.start, end: offset } : { start: offset, end: offset },
                      );
                    }}
                    onDoubleClick={() => {
                      setByteEditor({ address: at(offset), value: pair, error: null });
                    }}
                  >
                    {pair}
                  </button>
                );
              })}
            </span>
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
    </div>
  );
}
