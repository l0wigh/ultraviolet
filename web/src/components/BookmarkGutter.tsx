/**
 * Gouttière de signets de l'ASM (G9, SPEC § 1.4) : colonne `w-[18px]` **toujours réservée** devant l'adresse
 * (aucun décalage quand un signet est posé) ; icône `10×10` selon le type. **Interface figée** : C écrit le rendu
 * final, D monte `<BookmarkGutter type={…} />` dans chaque ligne.
 */
import type { BookmarkType } from "../api/ghidra-symbols";

export interface BookmarkGutterProps {
  /** Type du signet de la ligne ; `undefined` : colonne vide (largeur conservée). */
  type?: BookmarkType;
  /** Texte de l'info-bulle (catégorie, note). */
  title?: string;
}

export function BookmarkGutter({ type, title }: BookmarkGutterProps) {
  return (
    <span aria-hidden={type ? undefined : true} data-bookmark-gutter={type ?? ""} title={title} className="inline-flex w-[18px] shrink-0 items-center justify-center">
      {type ? <span className="text-[9px] text-t3">{type[0]}</span> : null}
    </span>
  );
}
