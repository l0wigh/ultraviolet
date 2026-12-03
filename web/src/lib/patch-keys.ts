/**
 * Touches de patching : **Shift + lettre**, interceptées **avant**
 * `commandForKey`, qui met la touche en minuscule (Shift+A déclenchait donc
 * `a <addr>`, c'est-à-dire define-string).
 *
 * Table unique, partagée par le désassemblage et le listing linéaire.
 */
export type PatchKeyAction = "assemble" | "nop" | "invert" | "revert";

export interface KeyEventLike {
  key: string;
  shiftKey: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
}

/** Action de patch pour cet événement, ou `null` si ce n'est pas une des nôtres. */
export function patchActionForKey(event: KeyEventLike): PatchKeyAction | null {
  if (!event.shiftKey || event.ctrlKey || event.metaKey || event.altKey) return null;
  // `event.key` porte la majuscule quand Shift est enfoncé (« A ») ; on accepte
  // aussi la minuscule pour les événements synthétiques des tests
  switch (event.key.toUpperCase()) {
    case "A":
      return "assemble";
    case "N":
      return "nop";
    case "J":
      return "invert";
    case "R":
      return "revert";
    default:
      return null;
  }
}

/** Ligne de commande envoyée pour une action de patch directe. */
export function patchCommand(action: PatchKeyAction, address: string): string | null {
  switch (action) {
    case "nop":
      return `nop ${address}`;
    case "invert":
      return `invert ${address}`;
    case "revert":
      return `unpatch ${address}`;
    default:
      return null; // `assemble` ouvre l'éditeur
  }
}
