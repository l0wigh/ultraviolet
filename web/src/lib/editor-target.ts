/**
 * Cible d'une card d'édition : genre court (`var`, `fn`, `global`…) pour le
 * badge de l'en-tête, déduit de la cible du service (`/function/…`, `/global/…`).
 */
export type EditorTargetKind = "var" | "fn" | "global" | "flag" | "type" | "field" | "addr";

export function editorTargetKind(target: string): EditorTargetKind {
  // Locale ou paramètre d'une fonction : une variable, pas la fonction elle-même.
  if (/^\/function\/[^/]+\/(local|param)\//.test(target)) return "var";
  if (target.startsWith("/function/") || target.startsWith("/dynamic-function/")) return "fn";
  if (target.startsWith("/global/")) return "global";
  if (target.startsWith("/struct-field/")) return "field";
  if (target.startsWith("/type/")) return "type";
  if (target.startsWith("/address/")) return "addr";
  return "var";
}

/** Titre de l'en-tête selon l'action et le genre de la cible. */
export function editorTitle(action: "rename" | "retype" | "comment" | "signature", kind?: string): string {
  if (action === "retype") return "New type";
  if (action === "comment") return "Comment";
  if (action === "signature") return "Signature";
  switch (kind) {
    case "fn":
      return "Rename function";
    case "global":
      return "Rename global";
    case "flag":
      return "Rename flag";
    case "field":
      return "Rename field";
    case "var":
      return "Rename variable";
    default:
      return "Rename";
  }
}
