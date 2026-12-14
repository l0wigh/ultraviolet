/**
 * Popover d'aperçu d'une référence en ligne de l'ASM (`; "pass"`, `; __bss_start`).
 *
 * Un clic sur la référence l'ouvre, ancré dessous (dessus s'il manque de la place) :
 * badge de genre, nom ou texte, adresse et section, type d'une globale, références
 * croisées cliquables, puis Open in Listing / Show in Hex / Copy. Échap ou un clic
 * à l'extérieur le ferme ; Ctrl/⌘+clic ou clic molette sur la référence ouvrent le
 * Listing directement (géré par `AsmComment`).
 *
 * Gabarit carte v3 de `InlineEditor` ; aucune couleur en dur, aucun nouveau token.
 * Une donnée absente est masquée, jamais remplacée par une valeur inventée.
 */
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type CSSProperties } from "react";
import { createPortal } from "react-dom";
import type { AsmRef } from "./AsmComment";
import { CARD_CLASS, CARD_HEAD_CLASS, SAVE_CLASS } from "./InlineEditor";
import { functionAddress, type RefDetails, type RefDisplayKind, type RefXref } from "../lib/ref-details";

/** Ce que le popover demande à son hôte : données, navigation, actions. */
export interface InlineRefInspector {
  load: (ref: AsmRef) => Promise<RefDetails>;
  /** Nom lisible d'une fonction d'après son identifiant ; `null` si inconnue. */
  functionName: (functionId: string) => string | null;
  onOpenListing: (address: string) => void;
  /** Absent : le bouton « Show in Hex » n'existe pas. */
  onShowHex?: (fileOffset: number) => void;
  onNavigateXref?: (xref: RefXref) => void;
}

interface Props {
  inlineRef: AsmRef;
  /** `null` tant que le chargement n'est pas fini : on affiche déjà ce que la ref porte. */
  details: RefDetails | null;
  anchor: HTMLElement | null;
  inspector: InlineRefInspector;
  onClose: () => void;
}

const BADGE_COLOR: Record<RefDisplayKind, string> = {
  string: "text-token-literal",
  global: "text-token-type",
  data: "text-token-constant",
  import: "text-mint",
  function: "text-iris-soft",
};

export const SECONDARY_CLASS =
  "h-[26px] rounded-md border border-border bg-elevated px-2.5 text-[calc(11.5px*var(--uv-ui-scale))] font-medium text-t2 hover:border-border-top hover:text-t1 disabled:opacity-50";

const WIDTH = 356;
const GAP = 6;
const MARGIN = 8;

/** Genre provisoire, avant la réponse de l'index. */
function provisionalKind(ref: AsmRef): RefDisplayKind {
  return ref.kind === "string" ? "string" : ref.kind === "function" ? "function" : "data";
}

export function InlineRefPopover({ inlineRef, details, anchor, inspector, onClose }: Props) {
  const root = useRef<HTMLDivElement | null>(null);
  const [position, setPosition] = useState<CSSProperties>({ top: 0, left: 0, visibility: "hidden" });
  const [copied, setCopied] = useState(false);
  const kind = details?.kind ?? provisionalKind(inlineRef);
  const isString = kind === "string";
  const shown = isString ? `"${inlineRef.text}"` : (details?.name ?? inlineRef.text);
  const xrefs = details?.xrefs ?? null;

  // ancrage : sous la ref, aligné à gauche ; au-dessus s'il n'y a pas la place ; borné à la fenêtre
  const place = useCallback(() => {
    if (!anchor || !root.current) return;
    const box = anchor.getBoundingClientRect();
    const height = root.current.offsetHeight;
    const below = box.bottom + GAP;
    const top = below + height + MARGIN > window.innerHeight && box.top - GAP - height >= MARGIN ? box.top - GAP - height : below;
    const left = Math.max(MARGIN, Math.min(box.left, window.innerWidth - WIDTH - MARGIN));
    setPosition({ top, left, visibility: "visible" });
    // la ref est sortie de l'écran (défilement) : le popover n'a plus de point d'ancrage
    if (box.bottom < 0 || box.top > window.innerHeight) onClose();
  }, [anchor, onClose]);

  useLayoutEffect(() => {
    place();
  }, [place, details, copied]);

  useEffect(() => {
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
  }, [place]);

  // Échap et clic extérieur (capture : aucune vue n'arrête l'événement)
  useEffect(() => {
    const onPointerDown = (event: MouseEvent) => {
      const target = event.target as Node;
      if (root.current?.contains(target) || anchor?.contains(target)) return;
      onClose();
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      // Échap ferme le popover, pas la vue (ni le suivi de saut) derrière
      event.preventDefault();
      event.stopPropagation();
      onClose();
      anchor?.focus({ preventScroll: true });
    };
    window.addEventListener("mousedown", onPointerDown, true);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("mousedown", onPointerDown, true);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [anchor, onClose]);

  // le focus entre dans le popover : Tab parcourt ses boutons
  useEffect(() => {
    root.current?.focus({ preventScroll: true });
  }, []);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1200);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const copy = () => {
    const text = isString ? inlineRef.text : shown;
    const done = () => setCopied(true);
    if (navigator.clipboard?.writeText) navigator.clipboard.writeText(text).then(done, () => undefined);
  };

  const listing = () => {
    onClose();
    inspector.onOpenListing(inlineRef.address);
  };

  return createPortal(
    <div
      ref={root}
      role="dialog"
      aria-label="Reference preview"
      data-inline-ref-popover={kind}
      tabIndex={-1}
      style={{ ...position, width: WIDTH }}
      // Le popover est dans un portail, mais React fait remonter ses événements à la
      // ligne ASM qui le porte (sélection au clic, bulle de cible au survol, menu
      // contextuel…) : on les arrête ici. Les touches ne pilotent pas non plus la
      // vue derrière (Entrée suit un saut…).
      onKeyDown={(event) => {
        if (event.key !== "Escape") event.stopPropagation();
      }}
      onClick={(event) => event.stopPropagation()}
      onDoubleClick={(event) => event.stopPropagation()}
      onContextMenu={(event) => event.stopPropagation()}
      onMouseOver={(event) => event.stopPropagation()}
      className={`${CARD_CLASS} fixed z-50 max-w-[calc(100vw-16px)] font-sans text-[calc(12px*var(--uv-ui-scale))] focus:outline-none`}
    >
      <div className={CARD_HEAD_CLASS}>
        <span
          data-ref-kind={kind}
          className={`inline-flex items-center rounded-sm border border-border bg-elevated px-1.5 py-px font-mono text-[calc(10.5px*var(--uv-ui-scale))] font-semibold lowercase ${BADGE_COLOR[kind]}`}
        >
          {kind}
        </span>
        <span className="inline-flex items-center gap-1.5 font-mono text-[calc(11px*var(--uv-ui-scale))] text-t2">
          <span data-ref-address>{inlineRef.address}</span>
          {details?.section ? (
            <span
              data-ref-section
              className="rounded-sm border border-border bg-well px-1.5 text-[calc(10px*var(--uv-ui-scale))] text-t3"
            >
              {details.section}
            </span>
          ) : null}
        </span>
      </div>

      <div className="flex flex-col gap-2.5 px-3 pt-2.5 pb-3">
        <div
          data-ref-value
          className={`max-h-[92px] overflow-y-auto whitespace-pre-wrap break-words rounded-md border border-border bg-well px-2 py-1.5 font-mono text-[calc(11.5px*var(--uv-ui-scale))] leading-4 ${
            isString ? "text-token-literal" : "text-t1"
          }`}
        >
          {shown}
        </div>

        {details?.type || details?.value ? (
          <div className="flex flex-col gap-0.5" data-ref-meta>
            {details.type ? (
              <div className="grid grid-cols-[64px_1fr] items-baseline gap-1.5 text-[calc(11.5px*var(--uv-ui-scale))]">
                <span className="text-t3">Type</span>
                <span data-ref-type className="font-mono text-token-type">
                  {details.type}
                </span>
              </div>
            ) : null}
            {details.value ? (
              <div className="grid grid-cols-[64px_1fr] items-baseline gap-1.5 text-[calc(11.5px*var(--uv-ui-scale))]">
                <span className="text-t3">Value</span>
                <span data-ref-value-read className="font-mono text-t1">
                  {details.value}
                </span>
              </div>
            ) : null}
          </div>
        ) : null}

        <div data-ref-xrefs>
          <div className="mb-1 flex items-center justify-between text-[calc(11px*var(--uv-ui-scale))] text-t3">
            <span>Cross-references</span>
            {xrefs ? <span>{xrefs.length}</span> : null}
          </div>
          {details === null ? (
            <p className="px-0.5 py-1 text-[calc(11px*var(--uv-ui-scale))] italic text-t3">Loading…</p>
          ) : xrefs === null ? (
            <p className="px-0.5 py-1 text-[calc(11px*var(--uv-ui-scale))] italic text-t3">Cross-references unavailable</p>
          ) : xrefs.length === 0 ? (
            <p data-ref-xrefs-empty className="px-0.5 py-1 text-[calc(11px*var(--uv-ui-scale))] italic text-t3">
              No cross-references indexed
            </p>
          ) : (
            <ul aria-label="Cross-references" className="max-h-24 overflow-y-auto rounded-md border border-border bg-well p-[3px]">
              {xrefs.map((xref, index) => {
                const entry = xref.function ? functionAddress(xref.function) : null;
                const name = (xref.function ? inspector.functionName(xref.function) : null) ?? entry ?? xref.address;
                return (
                  <li key={`${xref.address}-${index}`}>
                    <button
                      type="button"
                      data-ref-xref={xref.address}
                      onClick={() => {
                        onClose();
                        inspector.onNavigateXref?.(xref);
                      }}
                      className="flex w-full items-center gap-2 rounded-sm px-1.5 py-[3px] text-left font-mono text-[calc(11px*var(--uv-ui-scale))] text-t2 hover:bg-elevated hover:text-t1"
                    >
                      <span className="truncate text-iris-soft">{name}</span>
                      <span className="ml-auto shrink-0 text-t3">{xref.address}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <div className="flex items-center gap-1.5 pt-0.5">
          <button type="button" onClick={listing} className={SAVE_CLASS}>
            Open in Listing
          </button>
          {inspector.onShowHex && !(details && details.fileOffset === null) ? (
            <button
              type="button"
              disabled={details === null}
              onClick={() => {
                if (details?.fileOffset == null) return;
                onClose();
                inspector.onShowHex?.(details.fileOffset);
              }}
              className={SECONDARY_CLASS}
            >
              Show in Hex
            </button>
          ) : null}
          <button
            type="button"
            data-ref-copy
            onClick={copy}
            className={`${SECONDARY_CLASS} ${copied ? "border-success text-success" : ""}`}
          >
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
      </div>

      <div className="flex items-center justify-between border-t border-glass-white-10 bg-glass-white-02 px-3 py-1.5 text-[calc(10.5px*var(--uv-ui-scale))] text-t3">
        <span>
          <kbd className="rounded-sm border border-border bg-elevated px-1 font-mono text-t2">Esc</kbd> close
        </span>
        <span>
          <kbd className="rounded-sm border border-border bg-elevated px-1 font-mono text-t2">Ctrl+click</kbd> open Listing
        </span>
      </div>
    </div>,
    document.body,
  );
}
