/**
 * Échap ferme un menu contextuel ouvert (reliquat G7 : les menus du C / de l'ASM / du listing ne se
 * fermaient qu'au clic, et Échap remontait jusqu'au raccourci « retour » de la vue).
 *
 * L'écouteur est posé sur `window` en phase de capture et coupe la propagation : le gestionnaire de la
 * vue ne voit pas cet Échap. `restoreFocus` rend le focus à la vue qui portait le menu.
 */
import { useEffect, useRef } from "react";

export function useMenuEscape(open: boolean, onClose: () => void, restoreFocus?: () => void): void {
  const close = useRef(onClose);
  const restore = useRef(restoreFocus);
  close.current = onClose;
  restore.current = restoreFocus;

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopImmediatePropagation();
      close.current();
      restore.current?.();
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open]);
}
