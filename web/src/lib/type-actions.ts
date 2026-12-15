/**
 * Cibles des actions de type du C (G6) : touche `T`, glisser-déposer d'un type, « Auto create structure ».
 * Fonctions pures, sans état : la logique d'écran vit dans `CodeWorkspace`.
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

/** Cible et nom de la variable qu'un jeton de **type** déclare (`int` de `int iVar1;`, `char` de `char *param_3`). */
export interface DeclaredVariable {
  target: string;
  name: string;
}

/**
 * La variable que le type `spans[index]` introduit : le premier jeton significatif **après** lui (hors `*`,
 * `const`, `volatile` et autres mots de type) doit être une variable ou un paramètre cliquable. Un cast
 * (`(char *)param_3`) ou un `sizeof(int)` n'a pas de variable juste après : aucun résultat.
 */
export function declaredVariable(
  spans: ReadonlyArray<{ start: number; end: number; token?: string; target?: string }>,
  index: number,
  text: string,
): DeclaredVariable | null {
  let cursor = spans[index]!.end;
  for (let next = index + 1; next < spans.length; next += 1) {
    const span = spans[next]!;
    // seuls des blancs (ou un `*`) peuvent séparer le type de sa variable : `)` ou `,` coupent la chaîne
    if (!/^[\s*]*$/.test(text.slice(cursor, span.start))) return null;
    const shown = text.slice(span.start, span.end);
    cursor = span.end;
    if (shown.trim() === "" || /^[*]+$/.test(shown) || /^(const|volatile|struct|union|enum)$/.test(shown)) continue;
    if (span.token === "c.type") continue;
    if ((span.token === "c.variable" || span.token === "c.function_parameter") && isVariableTarget(span.target)) {
      return { target: span.target, name: shown };
    }
    return null;
  }
  return null;
}

/**
 * Nom lisible d'une cible pour l'en-tête de l'éditeur quand aucun jeton n'a été cliqué (opérande d'asm) :
 * `local_30`, `param_1`, `0x402013`. Une cible inconnue garde son chemin sans le premier segment.
 */
export function friendlyTargetName(target: string): string {
  const local = /\/local\/([^/]+)$/.exec(target)?.[1];
  if (local) return local;
  const param = /\/param\/(\d+)$/.exec(target)?.[1];
  if (param) return `param_${Number.parseInt(param, 10) + 1}`;
  const global = /^\/global\/(0x[0-9a-f]+)$/i.exec(target)?.[1];
  if (global) return global;
  return target.replace(/^\/[a-z-]+\//, "");
}
