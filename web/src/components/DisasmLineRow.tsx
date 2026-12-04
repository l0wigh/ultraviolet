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
import { AsmComment } from "./AsmComment";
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
  /** Explication du mnémonique en commentaire (interrupteur `Explain`). */
  explain?: boolean;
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
  /** Ligne courante de l'émulation (mode Debug). */
  emuPc?: boolean;
  /** Cette adresse porte un point d'arrêt. */
  emuBp?: boolean;
  /** Clic droit sur la pastille : édition condition / action. */
  onBreakpointMenu?: (address: string) => void;
  /** Bloc déjà exécuté (couverture) : liseré `--uv-emu-cov` dans la gouttière. */
  emuCovered?: boolean;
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
  explain = false,
  commentValue = "",
  commentError = null,
  onCommentChange,
  onCommentSubmit,
  onCommentCancel,
  onClick,
  onElement,
  patched = null,
  emuPc = false,
  emuBp = false,
  onBreakpointMenu,
  emuCovered = false,
}: DisasmLineRowProps) {
  return (
    <div
      data-row={row.address}
      data-selected={selected ? "true" : "false"}
      data-sync={highlighted ? "true" : undefined}
      data-location-references={row.reference ?? undefined}
      data-uv-patched={patched ? "true" : undefined}
      data-emu-pc={emuPc ? "true" : undefined}
      data-emu-bp={emuBp ? "true" : undefined}
      data-emu-covered={emuCovered ? "true" : undefined}
      title={patched ? `patched: ${patched.original} → ${patched.patched}` : undefined}
      ref={onElement}
      onClick={onClick}
      className={[
        "flex w-max min-w-full items-baseline whitespace-pre",
        emuPc ? "bg-emu-pc/20" : selected ? "bg-ultraviolet-core/30" : highlighted ? "bg-lilac-beam/15" : striped ? "bg-glass-white-02" : "",
        patched ? "uv-patched" : "",
      ]
        .filter(Boolean)
        .join(" ")}
    >
      {emuCovered ? (
        <span aria-hidden="true" data-emu-cov="" title="Covered (basic block executed)" className="mr-1 inline-block w-[3px] self-stretch bg-emu-cov" />
      ) : null}
      <span
        aria-hidden="true"
        data-selection-bar={selected ? "true" : "false"}
        className={["mr-2 inline-block w-[3px] shrink-0 self-stretch", selected ? "bg-lilac-beam" : "bg-transparent"].join(
          " ",
        )}
      />
      {emuBp ? (
        <button
          type="button"
          aria-label={`Breakpoint at ${row.address}`}
          data-emu-bp-pip=""
          title="Breakpoint — right click for condition / action"
          className="mr-1 shrink-0 text-emu-bp"
          onContextMenu={(event) => {
            event.preventDefault();
            onBreakpointMenu?.(row.address);
          }}
        >
          ●
        </button>
      ) : null}
      {emuPc ? (
        <span aria-label="Current instruction" data-emu-pc-marker="" title="Current instruction" className="mr-1 shrink-0 text-emu-pc">
          ▶
        </span>
      ) : null}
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
          className="ml-2 w-[220px] rounded border border-glass-white-10 bg-glass-white-04 px-1 text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none"
        />
      ) : (
        <AsmComment
          comment={row.comment ?? null}
          ref={row.ref ?? null}
          mnemonicText={row.text}
          explain={explain}
          onOpenData={onOpenData}
        />
      )}
      {commentError && editingComment ? (
        <span role="alert" className="ml-2 text-[calc(11px*var(--uv-ui-scale))] text-danger">
          {commentError}
        </span>
      ) : null}
    </div>
  );
}
