import { useCodeMetrics } from "../lib/layout-prefs";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { BinarySource } from "../api/binary";
import type { IndexSource } from "../api/indexSource";
import type { BinaryInfo, Location, StringEntry } from "../api/types";
import { HexPageLoader } from "../lib/hex-cache";
import {
  formatAddress,
  formatOffset,
  formatValue,
  inRanges,
  parseGoTo,
  printable,
  readLittleEndian,
  ROW_BYTES,
  sectionAt,
  stringRanges,
  toHex,
} from "../lib/hex";
import { useIndex } from "../lib/useIndex";
import { service } from "../api/service";
import type { Patch } from "../api/types";
import { patchAtOffset } from "../lib/patch-range";


const OVERSCAN = 12;
/** Pages voisines chargées en plus de la page visible. */
const NEIGHBOUR_PAGES = 1;

interface Props {
  /** Projet affiché : entre dans toutes les clés et force la remise à zéro. */
  projectId: string;
  binary: BinarySource;
  index: IndexSource;
  /** Adresse de la fonction courante : la vue s'y place à l'ouverture. */
  functionAddress?: string | null;
  /** Offset demandé depuis l'onglet Strings (« Show in hex »). */
  initialOffset?: number | null;
  onOpenFunction: (id: string) => void;
  onShowStringUses: (target: string, value: string) => void;
  /** Appelé après un patch d'octets réussi (rechargement des vues). */
  onPatched?: () => void;
  /** Patchs : les octets de la plage portent `uv-patched` (jamais la ligne). */
  patches?: Patch[];
}

interface MenuState {
  x: number;
  y: number;
  offset: number;
  location: Location | null;
  error: string | null;
}

/**
 * Vue hexadécimale du binaire : 16 octets par ligne, lectures par pages de
 * 64 Kio, cache borné et une seule requête `bytes` en vol.
 */
export function HexView({
  projectId,
  binary,
  index,
  functionAddress,
  initialOffset,
  onOpenFunction,
  onShowStringUses,
  onPatched,
  patches = [],
}: Props) {
  /** Hauteur de ligne dérivée de la taille du code (L3). */
  const { rowHeight: ROW_HEIGHT } = useCodeMetrics();
  const [info, setInfo] = useState<BinaryInfo | null>(null);
  const [infoError, setInfoError] = useState<string | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(600);
  const [selection, setSelection] = useState<{ anchor: number; end: number } | null>(null);
  /**
   * Mode « overwrite » (`E` sur un octet sélectionné) : les chiffres hex
   * remplacent les octets un à un, Entrée envoie **un seul** patch d'octets.
   */
  const [overwrite, setOverwrite] = useState<{ offset: number; hex: string; error: string | null; saving: boolean } | null>(
    null,
  );
  const [menu, setMenu] = useState<MenuState | null>(null);
  const [goToOpen, setGoToOpen] = useState(false);
  const [goToText, setGoToText] = useState("");
  const [goToError, setGoToError] = useState<string | null>(null);
  /** Incrémenté à chaque page reçue, pour redessiner. */
  const [, setRevision] = useState(0);

  const scroller = useRef<HTMLDivElement | null>(null);
  const loader = useRef<HexPageLoader | null>(null);
  /** Offset à atteindre dès que les infos sont là (fonction ou « Show in hex »). */
  const pendingJump = useRef<number | null>(initialOffset ?? null);

  const stringsIndex = useIndex((signal) => index.strings(signal), [projectId, "hex-strings"], { enabled: true });
  const ranges = useMemo(
    () => stringRanges((stringsIndex.value ?? []) as StringEntry[]),
    [stringsIndex.value],
  );

  /* --- informations sur le binaire --- */
  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    setInfo(null);
    setInfoError(null);
    setSelection(null);
    setMenu(null);
    setScrollTop(0);
    loader.current?.dispose();
    loader.current = null;

    binary
      .info(controller.signal)
      .then((value) => {
        if (cancelled) return;
        setInfo(value);
      })
      .catch((cause: unknown) => {
        if (cancelled || controller.signal.aborted) return;
        setInfoError(cause instanceof Error ? cause.message : String(cause));
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [binary, projectId]);

  /* --- chargeur de pages --- */
  useEffect(() => {
    if (!info) return;
    const next = new HexPageLoader({
      load: (offset, length, signal) => binary.bytes(offset, length, signal),
      fileSize: info.size,
      onChange: () => setRevision((value) => value + 1),
    });
    loader.current = next;
    return () => {
      next.dispose();
      if (loader.current === next) loader.current = null;
    };
  }, [binary, info]);

  /* --- taille visible --- */
  useEffect(() => {
    const element = scroller.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry.contentRect.height > 0) setViewportHeight(entry.contentRect.height);
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, [info]);

  const size = info?.size ?? 0;

  const jumpTo = useCallback(
    (offset: number) => {
      if (!info) return;
      const clamped = Math.max(0, Math.min(offset, Math.max(0, info.size - 1)));
      const row = Math.floor(clamped / ROW_BYTES);
      const next = row * ROW_HEIGHT;
      if (scroller.current) scroller.current.scrollTop = next;
      setScrollTop(next);
    },
    [info],
  );

  /* --- position initiale : fonction courante ou « Show in hex » --- */
  useEffect(() => {
    if (!info) return;
    const wanted = pendingJump.current;
    if (wanted !== null) {
      pendingJump.current = null;
      jumpTo(wanted);
      return;
    }
    if (!functionAddress) return;
    let cancelled = false;
    binary
      .locate({ address: functionAddress })
      .then((location) => {
        if (cancelled || location.offset === null) return;
        jumpTo(location.offset);
      })
      .catch(() => {
        // adresse non adossée : on reste où on est
      });
    return () => {
      cancelled = true;
    };
  }, [binary, functionAddress, info, jumpTo]);

  /* --- fenêtre visible, pages demandées --- */
  const rowCount = Math.ceil(size / ROW_BYTES);
  const firstRow = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const visibleRows = Math.ceil(viewportHeight / ROW_HEIGHT) + OVERSCAN * 2;
  const lastRow = Math.min(rowCount, firstRow + visibleRows);

  useEffect(() => {
    const current = loader.current;
    if (!current) return;
    const pages = new Set<number>();
    const startPage = Math.floor((firstRow * ROW_BYTES) / 65536);
    const endPage = Math.floor(((lastRow * ROW_BYTES) - 1) / 65536);
    for (let page = startPage - NEIGHBOUR_PAGES; page <= endPage + NEIGHBOUR_PAGES; page += 1) {
      if (page >= 0 && page < current.pageCount()) pages.add(page);
    }
    // la page visible d'abord, puis les voisines
    current.need([...pages].sort((a, b) => Math.abs(a - startPage) - Math.abs(b - startPage)));
  }, [firstRow, lastRow, info]);

  const bytesAt = useCallback((offset: number, length: number): Uint8Array | null => {
    const current = loader.current;
    if (!current) return null;
    const out = new Uint8Array(length);
    for (let index = 0; index < length; index += 1) {
      const target = offset + index;
      const page = current.get(Math.floor(target / 65536));
      if (!page) return null;
      const within = target % 65536;
      if (within >= page.length) return null;
      out[index] = page[within];
    }
    return out;
  }, []);

  /* --- menu contextuel : fermeture au clic extérieur, scroll, resize, blur --- */
  useEffect(() => {
    if (!menu) return;
    const close = () => setMenu(null);
    const onPointerDown = (event: PointerEvent) => {
      const node = event.target as HTMLElement | null;
      if (node?.closest("[data-hex-menu]")) return;
      setMenu(null);
    };
    document.addEventListener("pointerdown", onPointerDown, true);
    window.addEventListener("resize", close);
    window.addEventListener("blur", close);
    scroller.current?.addEventListener("scroll", close, { passive: true });
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") close();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown, true);
      window.removeEventListener("resize", close);
      window.removeEventListener("blur", close);
      scroller.current?.removeEventListener("scroll", close);
      window.removeEventListener("keydown", onKey);
    };
  }, [menu]);

  /* --- raccourcis : Ctrl+G / Cmd+G et G --- */
  const selectionStart = selection ? Math.min(selection.anchor, selection.end) : null;
  /** Envoie un seul patch d'octets couvrant la plage modifiée. */
  const submitOverwrite = useCallback(async () => {
    if (!overwrite || overwrite.hex.length === 0) {
      setOverwrite(null);
      return;
    }
    const hex = overwrite.hex.length % 2 === 1 ? `${overwrite.hex}0` : overwrite.hex;
    const address = info ? addressOfRow(info, overwrite.offset) : null;
    if (!address) {
      setOverwrite({ ...overwrite, error: "This offset has no address." });
      return;
    }
    setOverwrite({ ...overwrite, saving: true, error: null });
    try {
      await service.createPatch({ kind: "bytes", address, bytes: hex });
      setOverwrite(null);
      onPatched?.();
    } catch (cause) {
      setOverwrite((current) =>
        current ? { ...current, saving: false, error: cause instanceof Error ? cause.message : String(cause) } : current,
      );
    }
  }, [info, onPatched, overwrite]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const typing =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        (target?.isContentEditable ?? false);
      const modifier = event.ctrlKey || event.metaKey;
      if (modifier && event.key.toLowerCase() === "g") {
        event.preventDefault();
        setGoToOpen(true);
        setGoToError(null);
        return;
      }
      if (!modifier && !typing && event.key.toLowerCase() === "g") {
        event.preventDefault();
        setGoToOpen(true);
        setGoToError(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const runGoTo = async () => {
    const parsed = parseGoTo(goToText, size);
    if (parsed.kind === "error") {
      setGoToError(parsed.message);
      return;
    }
    if (parsed.kind === "offset") {
      setGoToError(null);
      setGoToOpen(false);
      jumpTo(parsed.offset);
      return;
    }
    try {
      const location = await binary.locate({ address: `0x${parsed.address.toString(16)}` });
      if (location.offset === null) {
        setGoToError(`Address 0x${parsed.address.toString(16)} is not backed by any byte of the file.`);
        return;
      }
      setGoToError(null);
      setGoToOpen(false);
      jumpTo(location.offset);
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause);
      setGoToError(
        /unmapped/i.test(message)
          ? `Address 0x${parsed.address.toString(16)} is not backed by any byte of the file.`
          : message,
      );
    }
  };

  const openMenuFor = async (offset: number, x: number, y: number) => {
    setMenu({ x, y, offset, location: null, error: null });
    try {
      const location = await binary.locate({ offset });
      setMenu((current) => (current && current.offset === offset ? { ...current, location } : current));
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : String(cause);
      setMenu((current) => (current && current.offset === offset ? { ...current, error: message } : current));
    }
  };

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) return;

      if (!overwrite) {
        if (event.key.toLowerCase() === "e" && !event.ctrlKey && !event.metaKey && !event.altKey && selectionStart !== null) {
          event.preventDefault();
          setOverwrite({ offset: selectionStart, hex: "", error: null, saving: false });
        }
        return;
      }

      if (event.key === "Escape") {
        event.preventDefault();
        setOverwrite(null);
        return;
      }
      if (event.key === "Enter") {
        event.preventDefault();
        void submitOverwrite();
        return;
      }
      if (/^[0-9a-fA-F]$/.test(event.key)) {
        event.preventDefault();
        setOverwrite((current) => (current ? { ...current, hex: `${current.hex}${event.key.toLowerCase()}` } : current));
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [overwrite, selectionStart, submitOverwrite]);

  const selectionEnd = selection ? Math.max(selection.anchor, selection.end) : null;
  const selectedBytes =
    selectionStart !== null ? bytesAt(selectionStart, (selectionEnd ?? 0) - selectionStart + 1) : null;
  /**
   * Les valeurs u16/u32/u64 se lisent à partir du premier octet sélectionné et
   * peuvent dépasser la sélection : on lit jusqu'à huit octets dans la page.
   */
  const valueBytes = selectionStart !== null ? bytesAt(selectionStart, 8) : null;
  const selectedLength = selectionStart !== null ? (selectionEnd ?? 0) - selectionStart + 1 : 0;
  const currentSection = info ? sectionAt(info.sections, Math.floor(scrollTop / ROW_HEIGHT) * ROW_BYTES) : null;

  const rows = [];
  for (let row = firstRow; row < lastRow; row += 1) {
    const offset = row * ROW_BYTES;
    const bytes = bytesAt(offset, ROW_BYTES);
    const address = info ? addressOfRow(info, offset) : null;
    rows.push(
      <div
        key={offset}
        style={{ top: row * ROW_HEIGHT, height: ROW_HEIGHT }}
        className="absolute inset-x-0 flex items-center gap-2 whitespace-pre px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[18px]"
      >
        <span className="w-[68px] shrink-0 text-dim-fog">{formatOffset(offset)}</span>
        <span className="w-[78px] shrink-0 text-ash-lilac/70">{formatAddress(address)}</span>
        <span className="flex gap-[3px]">
          {Array.from({ length: ROW_BYTES }, (_, index) => {
            const position = offset + index;
            const byte = bytes ? bytes[index] : null;
            const selected =
              selectionStart !== null && position >= selectionStart && position <= (selectionEnd ?? 0);
            const tinted = inRanges(ranges, position);
            // un octet patché : la plage du patch, jamais la ligne entière
            const patchedByte = patchAtOffset(patches, position);
            return (
              <span
                key={position}
                data-byte={position}
                data-uv-patched={patchedByte ? "true" : undefined}
                title={patchedByte ? `patched: ${patchedByte.original} → ${patchedByte.patched}` : undefined}
                onMouseDown={(event) => {
                  if (event.button !== 0) return;
                  if (event.shiftKey && selection) {
                    setSelection({ anchor: selection.anchor, end: position });
                  } else {
                    setSelection({ anchor: position, end: position });
                  }
                }}
                onMouseEnter={(event) => {
                  if (event.buttons === 1) setSelection((current) => (current ? { ...current, end: position } : current));
                }}
                onContextMenu={(event) => {
                  event.preventDefault();
                  void openMenuFor(position, event.clientX, event.clientY);
                }}
                className={[
                  "cursor-text rounded-[2px] px-[1px]",
                  selected
                    ? "bg-horizon-glow/50 text-soft-quartz"
                    : tinted
                      ? "bg-lilac-beam/15 text-soft-quartz"
                      : byte === null
                        ? "text-transparent"
                        : byte === 0
                          ? "text-dim-fog"
                          : "text-soft-quartz",
                  patchedByte ? "uv-patched" : "",
                ]
                  .filter(Boolean)
                  .join(" ")}
              >
                {byte === null ? "··" : toHex(byte, 2)}
              </span>
            );
          })}
        </span>
        <span className="ml-3 flex gap-[1px] text-ash-lilac">
          {Array.from({ length: ROW_BYTES }, (_, index) => {
            const position = offset + index;
            const byte = bytes ? bytes[index] : null;
            const selected =
              selectionStart !== null && position >= selectionStart && position <= (selectionEnd ?? 0);
            if (position >= size) return <span key={position}> </span>;
            return (
              <span
                key={position}
                data-ascii={position}
                onMouseDown={(event) => {
                  if (event.button !== 0) return;
                  if (event.shiftKey && selection) {
                    setSelection({ anchor: selection.anchor, end: position });
                  } else {
                    setSelection({ anchor: position, end: position });
                  }
                }}
                onMouseEnter={(event) => {
                  if (event.buttons === 1) setSelection((current) => (current ? { ...current, end: position } : current));
                }}
                onContextMenu={(event) => {
                  event.preventDefault();
                  void openMenuFor(position, event.clientX, event.clientY);
                }}
                className={[
                  "cursor-text rounded-[2px]",
                  selected ? "bg-horizon-glow/50 text-soft-quartz" : "hover:text-soft-quartz",
                ].join(" ")}
              >
                {byte === null ? "·" : printable(byte)}
              </span>
            );
          })}
        </span>
      </div>,
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col overflow-hidden">
      <div data-hex-header className="flex h-8 shrink-0 items-center gap-3 border-b border-glass-white-10 px-3 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
        <span className="text-ash-lilac">{info?.format ?? "…"}</span>
        {info ? <span className="truncate">{info.name}</span> : null}
        <span>{size.toLocaleString("en-US")} bytes</span>
        {currentSection ? <span className="text-lilac-beam">{currentSection.name}</span> : null}
        <div className="ml-auto flex items-center gap-2">
          {goToOpen ? (
            <span className="flex items-center gap-1">
              <input
                autoComplete="off"
                spellCheck={false}
                autoFocus
                value={goToText}
                aria-label="Go to address or offset"
                placeholder="0x401000 or 1234 or +64"
                onChange={(event) => setGoToText(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    event.preventDefault();
                    void runGoTo();
                  } else if (event.key === "Escape") {
                    event.preventDefault();
                    setGoToOpen(false);
                    setGoToError(null);
                  }
                }}
                className="w-56 rounded-full border border-glass-white-10 bg-glass-white-04 px-2 py-[2px] font-mono text-[calc(11px*var(--uv-ui-scale))] text-soft-quartz placeholder:text-dim-fog focus:border-horizon-glow focus:outline-none"
              />
              <button type="button" onClick={() => void runGoTo()} className="text-lilac-beam">
                Go
              </button>
            </span>
          ) : (
            <button
              type="button"
              onClick={() => {
                setGoToOpen(true);
                setGoToError(null);
              }}
              className="rounded-full border border-glass-white-10 px-2 py-[1px] hover:text-soft-quartz"
            >
              Go to… (Ctrl+G)
            </button>
          )}
        </div>
      </div>

      {overwrite ? (
        <div
          data-hex-overwrite=""
          className="flex shrink-0 items-center gap-2 border-b border-horizon-glow/50 bg-night-violet px-3 py-1 font-mono text-[calc(11px*var(--uv-ui-scale))]"
        >
          <span className="text-dim-fog">overwrite @{info ? addressOfRow(info, overwrite.offset) ?? "—" : "—"}</span>
          <span className="text-lilac-beam">{overwrite.hex.replace(/(.{2})/g, "$1 ").trim() || "—"}</span>
          <span className="ml-auto text-dim-fog">Enter to patch · Esc to cancel</span>
          {overwrite.error ? (
            <span role="alert" className="text-danger">
              {overwrite.error}
            </span>
          ) : null}
        </div>
      ) : null}

      {goToError ? (
        <p role="alert" className="shrink-0 border-b border-glass-white-10 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-danger">
          {goToError}
        </p>
      ) : null}
      {infoError ? (
        <p role="alert" className="p-3 text-[calc(12px*var(--uv-ui-scale))] text-danger">
          {infoError}
        </p>
      ) : null}

      <div className="flex min-h-0 flex-1">
        <div
          ref={scroller}
          onScroll={(event) => setScrollTop(event.currentTarget.scrollTop)}
          className="relative min-h-0 flex-1 overflow-auto"
          aria-label="Hex dump"
          tabIndex={0}
        >
          {info ? (
            <div style={{ height: rowCount * ROW_HEIGHT }} className="relative">
              {rows}
            </div>
          ) : null}
        </div>

        <aside className="flex w-[190px] shrink-0 flex-col border-l border-glass-white-10">
          <p className="px-2 py-1 text-[calc(10px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog">Sections</p>
          <div className="min-h-0 flex-1 overflow-y-auto">
            {(info?.sections ?? []).map((section) => (
              <button
                key={`${section.name}-${section.fileOffset}`}
                type="button"
                onClick={() => jumpTo(section.fileOffset)}
                title={`${section.name} — offset ${section.fileOffset}, ${section.fileSize} bytes`}
                className={[
                  "flex w-full items-center gap-1 px-2 py-[2px] text-left font-mono text-[calc(11px*var(--uv-ui-scale))]",
                  currentSection?.fileOffset === section.fileOffset
                    ? "bg-glass-white-04 text-soft-quartz"
                    : "text-ash-lilac hover:bg-glass-white-02",
                ].join(" ")}
              >
                <span className="truncate">{section.name}</span>
                <span className="ml-auto shrink-0 text-dim-fog">{section.flags}</span>
              </button>
            ))}
            {info && info.sections.length === 0 ? (
              <p className="px-2 py-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">No section information.</p>
            ) : null}
          </div>
        </aside>
      </div>

      <footer className="flex h-7 shrink-0 items-center gap-3 overflow-hidden whitespace-nowrap border-t border-glass-white-10 px-3 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
        {selectionStart !== null ? (
          <>
            <span>
              offset <span className="font-mono text-soft-quartz">{formatOffset(selectionStart)}</span>({selectionStart})
            </span>
            <span>
              address{" "}
              <span className="font-mono text-soft-quartz">
                {info ? formatAddress(addressOfRow(info, selectionStart)) : "—"}
              </span>
            </span>
            <span>
              length <span className="font-mono text-soft-quartz">{selectedLength}</span>
            </span>
            <span className="font-mono">
              u8 {formatValue(readLittleEndian(valueBytes ?? new Uint8Array(), 0, 1))} · u16{" "}
              {formatValue(readLittleEndian(valueBytes ?? new Uint8Array(), 0, 2))} · u32{" "}
              {formatValue(readLittleEndian(valueBytes ?? new Uint8Array(), 0, 4))} · u64{" "}
              {formatValue(readLittleEndian(valueBytes ?? new Uint8Array(), 0, 8))}
            </span>
            <span className="ml-auto flex items-center gap-2">
              <button
                type="button"
                onClick={() => void navigator.clipboard.writeText([...selectedBytes ?? []].map((b) => toHex(b, 2)).join(" "))}
                className="rounded-full border border-glass-white-10 px-2 py-[1px] hover:text-soft-quartz"
              >
                Copy hex
              </button>
              <button
                type="button"
                onClick={() =>
                  void navigator.clipboard.writeText(
                    [...selectedBytes ?? []].map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".")).join(""),
                  )
                }
                className="rounded-full border border-glass-white-10 px-2 py-[1px] hover:text-soft-quartz"
              >
                Copy text
              </button>
            </span>
          </>
        ) : (
          <span>Click a byte to select. Shift+click or drag to extend. Ctrl+G to go to an address.</span>
        )}
      </footer>

      {menu ? (
        <div
          data-hex-menu
          role="menu"
          style={{ left: menu.x, top: menu.y }}
          className="fixed z-40 min-w-[220px] rounded-lg border border-glass-white-10 bg-night-violet py-1 shadow-xl"
        >
          {menu.location === null && menu.error === null ? (
            <p className="px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">Resolving…</p>
          ) : menu.error ? (
            <p className="px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-danger">{menu.error}</p>
          ) : (
            <>
              <p className="px-3 py-1 font-mono text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">offset {formatOffset(menu.offset)}</p>
              {menu.location?.function ? (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    const target = menu.location?.function;
                    setMenu(null);
                    if (target) onOpenFunction(target.id);
                  }}
                  className="block w-full px-3 py-1 text-left text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac hover:bg-glass-white-04 hover:text-soft-quartz"
                >
                  Open function {menu.location.function.name}
                </button>
              ) : null}
              {menu.location?.string ? (
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    const target = menu.location?.string;
                    setMenu(null);
                    if (target) onShowStringUses(`/string/${target.address}`, target.value);
                  }}
                  className="block w-full px-3 py-1 text-left text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac hover:bg-glass-white-04 hover:text-soft-quartz"
                >
                  Show string uses
                </button>
              ) : null}
              {!menu.location?.function && !menu.location?.string ? (
                <p className="px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">No function or string at this offset.</p>
              ) : null}
            </>
          )}
        </div>
      ) : null}
    </div>
  );
}

/** Adresse virtuelle d'un offset, d'après les segments (calcul local). */
function addressOfRow(info: BinaryInfo, offset: number): string | null {
  for (const segment of info.segments) {
    if (offset >= segment.fileOffset && offset < segment.fileOffset + segment.fileSize) {
      const base = Number.parseInt(segment.address, 16);
      if (!Number.isFinite(base)) return null;
      return `0x${(base + (offset - segment.fileOffset)).toString(16)}`;
    }
  }
  return null;
}

/** Le binaire peut être affiché même sans octets (test de structure). */
export const __test__ = { ROW_HEIGHT: 18 };
