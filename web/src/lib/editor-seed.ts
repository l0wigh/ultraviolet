/**
 * Valeur de départ d'un éditeur en ligne.
 *
 * Le **texte du jeton cliqué** fait foi : pour une globale ghidra, la cible est
 * `/global/0x427288` et le service peut ne connaître aucun nom, alors que le C
 * affiche `stdout`. On ne retombe sur le nom courant du service que si le jeton
 * n'a pas de texte (pas de span sous le curseur), puis sur le dernier segment de
 * la cible.
 */
import type { CurrentValue } from "../api/types";
import type { InlineEditorAction } from "../components/InlineEditor";

export interface EditorSeedInput {
  action: InlineEditorAction;
  target: string;
  /** Texte affiché du jeton cliqué (espaces ignorés). */
  tokenText?: string | null;
  /** Valeur courante renvoyée par `GET /api/uv/edits/current`. */
  current?: CurrentValue | { name?: string; type?: string; comment?: string };
}

export function editorSeed({ action, target, tokenText, current }: EditorSeedInput): string {
  // un type et un commentaire ne se préremplissent jamais avec un nom
  if (action === "retype") return current?.type ?? "";
  if (action === "comment") return current?.comment ?? "";
  const text = (tokenText ?? "").trim();
  if (text.length > 0) return text;
  const name = (current as { name?: string } | undefined)?.name ?? "";
  if (name.length > 0) return name;
  return target.split("/").filter(Boolean).pop() ?? "";
}
