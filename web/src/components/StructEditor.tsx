import type { ReactElement } from "react";

/**
 * Éditeur de struct (G6, SPEC § 1.2). Emplacement réservé : le contrat de composant est fixé ici pour que l'onglet
 * Types (`TypesPanel`) l'héberge sans attendre l'implémentation (sous-agent D).
 */
export interface StructEditorDialogProps {
  /** Chemin du type à éditer (`/auto/ctx_t`) ; `null` : nouvelle struct. */
  path: string | null;
  onClose(): void;
  /** Appelé après chaque écriture réussie (en plus de `notifyTypesChanged`). */
  onChanged?(): void;
}

export function StructEditorDialog(_props: StructEditorDialogProps): ReactElement | null {
  return null;
}
