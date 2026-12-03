/**
 * Une ligne de désassemblage, telle que la rend `DisasmView`.
 *
 * Nommé `DisasmLineRow` et non `DisasmLine` : `DisasmLine` est déjà le type
 * d'une ligne de `/api/uv/disasm/lines` dans `api/types.ts`.
 *
 * Extrait sans changement de balisage : barre de sélection, adresse façon IDA,
 * octets optionnels, texte PTML déjà assaini, commentaire et son éditeur. Le
 * listing linéaire (`LinearListing`) réutilise exactement le même rendu.
 */
import type { MouseEvent } from "react";
import { formatBytes, formatIdaAddress, type DisasmRow } from "../lib/disasm";

export interface DisasmLineRowProps {
  row: DisasmRow;
  /** Ligne sélectionnée (fond + barre). */
  selected?: boolean;
  /** Ligne mise en évidence par la synchronisation C ↔ désassemblage. */
  highlighted?: boolean;
  /** Alternance de fond, comme dans la vue de fonction. */
  striped?: boolean;
  showBytes?: boolean;
  /** Largeur réservée à la colonne des mnémoniques. */
  column?: number;
  /** Ouvre une donnée référencée (chaîne, symbole) à son adresse. */
  onOpenData?: (address: string) => void;
  /** Éditeur de commentaire ouvert sur **cette** ligne. */
  editingComment?: boolean;
  commentValue?: string;
  commentError?: string | null;
  onCommentChange?: (value: string) => void;
  onCommentSubmit?: () => void;
  onCommentCancel?: () => void;
  /** Clic sur la ligne (sélection, suivi de référence). */
  onClick?: (event: MouseEvent<HTMLElement>) => void;
  /** Enregistre l'élément (défilement vers la ligne, mesures). */
  onElement?: (element: HTMLDivElement | null) => void;
  /** Patch qui couvre cette instruction : classe `uv-patched` + title. */
  patched?: { original: string; patched: string } | null;
}

export function DisasmLineRow({
  row,
  selected = false,
  highlighted = false,
  striped = false,
  showBytes = false,
  column = 0,
  editingComment = false,
  onOpenData,
  commentValue = "",
  commentError = null,
  onCommentChange,
  onCommentSubmit,
  onCommentCancel,
  onClick,
  onElement,
  patched = null,
}: DisasmLineRowProps) {
  return (
    <div
      data-row={row.address}
      data-selected={selected ? "true" : "false"}
      data-sync={highlighted ? "true" : undefined}
      data-location-references={row.reference ?? undefined}
      data-uv-patched={patched ? "true" : undefined}
      title={patched ? `patched: ${patched.original} → ${patched.patched}` : undefined}
      ref={onElement}
      onClick={onClick}
      className={[
        "flex w-max min-w-full items-baseline whitespace-pre",
        selected ? "bg-ultraviolet-core/30" : highlighted ? "bg-lilac-beam/15" : striped ? "bg-glass-white-02" : "",
        patched ? "uv-patched" : "",
      ]
        .filter(Boolean)
        .join(" ")}
    >
      <span
        aria-hidden="true"
        data-selection-bar={selected ? "true" : "false"}
        className={["mr-2 inline-block w-[3px] shrink-0 self-stretch", selected ? "bg-lilac-beam" : "bg-transparent"].join(
          " ",
        )}
      />
      <span className="shrink-0 text-dim-fog">{formatIdaAddress(row.section, row.address)}</span>
      {showBytes ? <span className="ml-2 w-[180px] shrink-0 text-ash-lilac/70">{formatBytes(row.bytes)}</span> : null}
      {patched ? (
        <span
          aria-hidden="true"
          data-patched-glyph=""
          title="patched byte"
          className="ml-2 shrink-0"
        >
          ●
        </span>
      ) : null}
      <span
        data-asm-body
        className="ml-2 shrink-0 whitespace-pre"
        style={{ minWidth: `${column}ch` }}
        dangerouslySetInnerHTML={{ __html: row.html }}
      />
      {editingComment ? (
        <input
          autoFocus
          aria-label="Line comment"
          value={commentValue}
          onChange={(event) => onCommentChange?.(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault();
              onCommentSubmit?.();
            } else if (event.key === "Escape") {
              event.preventDefault();
              onCommentCancel?.();
            }
          }}
          className="ml-2 w-[220px] rounded border border-glass-white-10 bg-glass-white-04 px-1 text-[12px] text-soft-quartz focus:border-horizon-glow focus:outline-none"
        />
      ) : row.comment ? (
        <span className="ml-2 text-dim-fog">{`; ${row.comment}`}</span>
      ) : row.ref ? (
        // référence en ligne (V5) : le commentaire utilisateur prime
        <button
          type="button"
          data-inline-ref={row.ref.kind}
          data-inline-ref-address={row.ref.address}
          title={`${row.ref.kind} at ${row.ref.address}`}
          onClick={() => onOpenData?.(row.ref!.address)}
          className="ml-2 max-w-[280px] truncate text-token-literal hover:underline"
        >
          {row.ref.kind === "string" ? `; "${row.ref.text}"` : `; ${row.ref.text}`}
        </button>
      ) : null}
      {commentError && editingComment ? (
        <span role="alert" className="ml-2 text-[11px] text-danger">
          {commentError}
        </span>
      ) : null}
    </div>
  );
}
