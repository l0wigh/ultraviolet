/**
 * Modal centrée pour la card `InlineEditor` (rename / retype / commentaire).
 * Remplace les bandeaux pleine largeur insérés dans le flux : la card est
 * affichée telle quelle, au centre de l'écran, sur un fond assombri.
 *
 * - clic sur le fond : annule (un glisser-sélectionner qui finit hors de la
 *   card n'annule pas : mousedown ET click doivent viser le fond) ;
 * - Échap : annule, y compris quand le focus n'est plus dans le champ ;
 * - les attributs `data-*` passés par l'appelant sont posés sur le conteneur.
 */
import { useEffect, useRef, type ReactNode } from "react";

type DataAttributes = { [key: `data-${string}`]: string | undefined };

interface Props extends DataAttributes {
  /** Nom accessible de la boîte de dialogue. */
  label: string;
  onCancel: () => void;
  children: ReactNode;
}

export function EditorModal({ label, onCancel, children, ...dataAttributes }: Props) {
  const cancelRef = useRef(onCancel);
  cancelRef.current = onCancel;
  // null : pas de mousedown observé (clic synthétique, clavier) ; false : appui commencé dans la card.
  const pressedOnBackdrop = useRef<boolean | null>(null);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      // Le champ de la card gère déjà Échap (preventDefault) : pas de double annulation.
      if (event.key !== "Escape" || event.defaultPrevented) return;
      event.preventDefault();
      cancelRef.current();
    }
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, []);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      data-editor-modal
      {...dataAttributes}
      onMouseDown={(event) => {
        pressedOnBackdrop.current = event.target === event.currentTarget;
      }}
      onClick={(event) => {
        const onBackdrop = pressedOnBackdrop.current !== false && event.target === event.currentTarget;
        pressedOnBackdrop.current = null;
        if (onBackdrop) onCancel();
      }}
    >
      <div role="dialog" aria-modal="true" aria-label={label} className="flex w-full max-w-[440px] justify-center">
        {children}
      </div>
    </div>
  );
}
