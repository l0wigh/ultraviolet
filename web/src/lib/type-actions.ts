/**
 * Cibles des actions de type du C (G6) : touche `T`, glisser-déposer d'un type, « Auto create structure ».
 * Fonctions pures, sans état : la logique d'écran vit dans `RizinWorkspace`.
 */

/** Cible sur laquelle `POST /types/apply` sait poser un type (CONTRACT-types § 5). */
export function isApplyTypeTarget(target: string | null | undefined): target is string {
  if (!target) return false;
  return (
    /^\/function\/[^/]+\/(param|local)\/[^/]+$/.test(target) ||
    /^\/function\/[^/]+\/return$/.test(target) ||
    /^\/global\/0x[0-9a-f]+$/i.test(target) ||
    /^\/address\/0x[0-9a-f]+$/i.test(target)
  );
}

/** Adresse d'entrée de la fonction d'une cible `/function/0x…/…` (sans l'éventuel espace d'adresses). */
export function functionAddressOfTarget(target: string): string | null {
  return /^\/function\/(0x[0-9a-f]+)/i.exec(target)?.[1]?.toLowerCase() ?? null;
}

/** Variable du décompileur (paramètre ou locale) : seule cible d'« Auto create structure ». */
export function isVariableTarget(target: string | null | undefined): target is string {
  return !!target && /^\/function\/[^/]+\/(param|local)\/[^/]+$/.test(target);
}

/** Nom de la variable pour `auto-struct` : le texte affiché dans le C, à défaut le segment `local/<nom>`. */
export function variableNameOfTarget(target: string, shownText: string | null | undefined): string | null {
  const shown = shownText?.trim();
  if (shown && /^[A-Za-z_][A-Za-z0-9_]*$/.test(shown)) return shown;
  const local = /\/local\/([^/]+)$/.exec(target)?.[1];
  return local ?? null;
}

/** Libellé court d'une cible pour l'en-tête du popover (`param_1`, `0x406920`…). */
export function targetLabel(target: string, shownText: string | null | undefined): string {
  const shown = shownText?.trim();
  if (shown) return shown;
  return target.replace(/^\/[a-z-]+\//, "");
}

/** Message d'erreur affichable d'un échec d'« Auto create structure ». */
export function describeAutoStructError(cause: unknown): string {
  const code = (cause as { code?: unknown } | null)?.code;
  if (code === "auto-struct-empty") return "No field accesses found for this variable — nothing to create";
  return cause instanceof Error ? cause.message : "Auto create structure failed";
}
