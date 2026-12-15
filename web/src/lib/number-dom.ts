/**
 * Rendu des littéraux du C : le texte du moteur ne change pas, l'interface
 * réaffiche les jetons `c.constant` selon le format choisi.
 *
 * Chaque jeton reçoit sa **clé stable** (`c:<fonction>:<instruction>:<valeur>`,
 * voir `lib/number.ts`) et son texte d'origine ; le format appliqué est recalculé
 * à chaque rendu à partir de cette origine, jamais accumulé.
 */
import {
  cNumberKey,
  formatFor,
  literalTooltip,
  parseLiteral,
  renderLiteral,
} from "./number";

/** Dernière adresse `/instruction/…/<0x…>` qui entoure l'élément. */
export function instructionAddressOf(element: HTMLElement): string | null {
  const holder = element.closest<HTMLElement>("[data-action-context-location]");
  const location = holder?.getAttribute("data-action-context-location") ?? "";
  if (!location.startsWith("/instruction/")) return null;
  const matches = [...location.matchAll(/0x[0-9a-f]+(?=:)/gi)];
  const last = matches[matches.length - 1];
  return last ? last[0].toLowerCase() : null;
}

export interface AppliedToken {
  key: string;
  text: string;
  rendered: string;
  format: string | null;
}

/**
 * Applique les formats stockés aux jetons `c.constant` du conteneur, et pose
 * l'infobulle des littéraux suffixés. Rend la liste des jetons traités (utile
 * aux tests et au diagnostic).
 */
export function applyNumberFormats(
  host: HTMLElement,
  functionId: string,
  operands: Record<string, string> | null | undefined,
): AppliedToken[] {
  // Aucun format choisi : rien à faire au rendu. Sur un C de 1,5 Mo (des
  // milliers de jetons) un parcours complet coûtait plus que le rendu lui-même,
  // et l'infobulle des suffixes est posée au survol (voir `tooltipForToken`).
  const hasStored = operands !== null && operands !== undefined && Object.keys(operands).length > 0;
  if (!hasStored) return [];
  const tokens = [...host.querySelectorAll<HTMLElement>('[data-token="c.constant"]')];
  if (tokens.length === 0) return [];

  const occurrences = new Map<string, number>();
  const applied: AppliedToken[] = [];
  for (const token of tokens) {
    const original = token.getAttribute("data-number-text") ?? token.textContent ?? "";
    token.setAttribute("data-number-text", original);
    const literal = parseLiteral(original);
    if (!literal) continue;
    const occurrence = (occurrences.get(original) ?? 0) + 1;
    occurrences.set(original, occurrence);
    const key = cNumberKey({
      functionId,
      value: original,
      instruction: instructionAddressOf(token),
      occurrence,
    });
    token.setAttribute("data-number-key", key);
    const format = formatFor(operands, key);
    token.textContent = renderLiteral(literal, format);
    const tooltip = literalTooltip(literal);
    if (tooltip) token.setAttribute("title", tooltip);
    else token.removeAttribute("title");
    applied.push({ key, text: original, rendered: token.textContent, format });
  }
  return applied;
}

/**
 * Pour le C du décompilateur, rendu en nœuds React : même règle, à partir de l'adresse
 * d'instruction liée à la ligne (`lines[].addresses`).
 */
export function renderCLiteral(
  text: string,
  options: {
    functionId: string;
    instruction?: string | null;
    occurrence: number;
    operands: Record<string, string> | null | undefined;
  },
): { rendered: string; key: string; tooltip: string | null; format: string | null } {
  const literal = parseLiteral(text);
  if (!literal) {
    return { rendered: text, key: "", tooltip: null, format: null };
  }
  const key = cNumberKey({
    functionId: options.functionId,
    value: text,
    instruction: options.instruction ?? null,
    occurrence: options.occurrence,
  });
  const format = formatFor(options.operands, key);
  return {
    rendered: renderLiteral(literal, format),
    key,
    tooltip: literalTooltip(literal),
    format,
  };
}

/**
 * Clé d'un jeton au moment du clic droit : le littéral est identifié par son
 * adresse d'instruction, à défaut par son rang parmi les littéraux identiques
 * du document. Calculée à la demande, pour ne rien payer au rendu.
 */
export function numberKeyAt(host: HTMLElement, token: HTMLElement, functionId: string): string {
  const existing = token.getAttribute("data-number-key");
  if (existing) return existing;
  const text = token.getAttribute("data-number-text") ?? token.textContent ?? "";
  const tokens = [...host.querySelectorAll<HTMLElement>('[data-token="c.constant"]')];
  let occurrence = 0;
  for (const candidate of tokens) {
    if ((candidate.getAttribute("data-number-text") ?? candidate.textContent ?? "") === text) occurrence += 1;
    if (candidate === token) break;
  }
  return cNumberKey({
    functionId,
    value: text,
    instruction: instructionAddressOf(token),
    occurrence: Math.max(1, occurrence),
  });
}

/**
 * Infobulle d'un littéral suffixé, posée au survol : `33UL = 33, unsigned long
 * (64-bit)`. Calculée à la demande plutôt qu'à chaque rendu.
 */
export function tooltipForToken(target: EventTarget | null): { element: HTMLElement; tooltip: string } | null {
  if (!(target instanceof HTMLElement)) return null;
  const token = target.closest<HTMLElement>('[data-token="c.constant"]');
  if (!token) return null;
  const text = token.getAttribute("data-number-text") ?? token.textContent ?? "";
  const literal = parseLiteral(text);
  const tooltip = literal ? literalTooltip(literal) : null;
  return tooltip ? { element: token, tooltip } : null;
}
