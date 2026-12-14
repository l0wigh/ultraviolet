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

/** Couleur (jeton existant) et tracé de chaque type : signet, point, triangle, disque. */
const ICONS: Record<BookmarkType, { color: string; shape: React.ReactNode }> = {
  Note: { color: "text-iris-bright", shape: <path d="M2.5 1h5a.5.5 0 0 1 .5.5V9L5 6.8 2 9V1.5a.5.5 0 0 1 .5-.5Z" fill="currentColor" /> },
  Analysis: { color: "text-mint", shape: <circle cx="5" cy="5" r="2.5" fill="currentColor" /> },
  Warning: { color: "text-amber", shape: <path d="M5 1.2 9.3 8.8H.7Z" fill="currentColor" stroke="currentColor" strokeWidth=".6" strokeLinejoin="round" /> },
  Error: { color: "text-danger", shape: <circle cx="5" cy="5" r="4" fill="currentColor" /> },
  // Info (posé par Ghidra) : même signet que Note, en teinte neutre
  Info: { color: "text-t3", shape: <path d="M2.5 1h5a.5.5 0 0 1 .5.5V9L5 6.8 2 9V1.5a.5.5 0 0 1 .5-.5Z" fill="currentColor" /> },
};

export function BookmarkGutter({ type, title }: BookmarkGutterProps) {
  const icon = type ? ICONS[type] : undefined;
  return (
    <span
      aria-hidden={type ? undefined : true}
      data-bookmark-gutter={type ?? ""}
      title={title}
      className="inline-flex w-[18px] shrink-0 items-center justify-center"
    >
      {icon ? (
        <svg width="10" height="10" viewBox="0 0 10 10" role="img" aria-label={`${type} bookmark`} className={icon.color}>
          {icon.shape}
        </svg>
      ) : null}
    </span>
  );
}
