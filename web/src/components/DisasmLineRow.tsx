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
import type { BookmarkType, LineComments, RepeatedFrom } from "../api/ghidra-symbols";
import { AsmComment, AsmCommentLine, commentLines } from "./AsmComment";
import { BookmarkGutter } from "./BookmarkGutter";
import { EmuBranchBadge, EmuGutter } from "./EmuGutter";
import { formatBytes, formatIdaAddress, type DisasmRow } from "../lib/disasm";

export interface DisasmLineRowProps {
  row: DisasmRow;
  /** G9 : les cinq commentaires de la ligne (`plate`/`pre`/`post` ont leurs propres lignes). */
  comments?: LineComments | null;
  /** G9 : commentaires repeatable des adresses référencées par la ligne. */
  repeatedFrom?: RepeatedFrom[] | null;
  /** G9 : type du signet de la ligne (gouttière de 18 px, toujours réservée). */
  bookmarkType?: BookmarkType;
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
  /** Vue graphe : adresse courte (huit chiffres, sans section). */
  compactAddress?: boolean;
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
  /** Issue d'un saut conditionnel sur la ligne `pc` (badge, jamais sur les autres). */
  emuBranch?: "taken" | "not-taken" | null;
}

export function DisasmLineRow({
  compactAddress = false,
  row,
  comments = null,
  repeatedFrom = null,
  bookmarkType,
  selected = false,
  highlighted = false,
  striped = false,
  showBytes = false,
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
  emuBranch = null,
}: DisasmLineRowProps) {
  const line = (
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
        emuPc ? "bg-emu-pc/20" : selected ? "bg-elevated" : highlighted ? "bg-lilac-beam/15" : striped ? "bg-glass-white-02" : "",
        patched ? "uv-patched" : "",
      ]
        .filter(Boolean)
        .join(" ")}
    >
      <EmuGutter
        address={row.address}
        pc={emuPc}
        bp={emuBp}
        covered={emuCovered}
        onBreakpointMenu={onBreakpointMenu}
      />
      <BookmarkGutter type={bookmarkType} />
      <span className="uv-asm-addr ml-2">
        {formatIdaAddress(row.section, row.address, compactAddress)}
      </span>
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
        dangerouslySetInnerHTML={{ __html: row.html }}
      />
      {emuPc && emuBranch ? <EmuBranchBadge branch={emuBranch} /> : null}
      {editingComment ? (
        <input
          autoComplete="off"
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
          className="ml-2 w-[220px] rounded-md border border-glass-white-10 bg-glass-white-04 px-1 text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none"
        />
      ) : (
        <AsmComment
          comment={row.comment ?? null}
          comments={comments}
          repeatedFrom={repeatedFrom}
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
  // G9 : `plate` / `pre` au-dessus et `post` au-dessous ont leurs propres lignes, sans boîte (SPEC § 1.3)
  const above = [
    ...(comments?.plate ? commentLines(comments.plate).map((text, at, all) => ({ kind: "plate" as const, text, first: at === 0, last: at === all.length - 1 })) : []),
    ...(comments?.pre ? commentLines(comments.pre).map((text) => ({ kind: "pre" as const, text, first: true, last: true })) : []),
  ];
  const below = comments?.post ? commentLines(comments.post) : [];
  if (above.length === 0 && below.length === 0) return line;
  return (
    <>
      {above.map((entry, at) => (
        <AsmCommentLine key={`above-${at}`} {...entry} />
      ))}
      {line}
      {below.map((text, at) => (
        <AsmCommentLine key={`below-${at}`} kind="post" text={text} />
      ))}
    </>
  );
}
