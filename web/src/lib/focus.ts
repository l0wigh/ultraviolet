/**
 * Vrai quand le focus est dans un champ de saisie : les vues ignorent alors
 * leurs raccourcis clavier.
 *
 * Extrait de `PtmlView`, supprimé avec le moteur retiré, car les autres vues
 * (désassemblage, appels) en dépendent aussi.
 */
export function focusIsEditable(): boolean {
  const element = document.activeElement as HTMLElement | null;
  if (!element) return false;
  const tag = element.tagName.toLowerCase();
  return tag === "input" || tag === "textarea" || tag === "select" || element.isContentEditable;
}
