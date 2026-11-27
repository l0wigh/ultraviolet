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
  const tokens = [...host.querySelectorAll<HTMLElement>('[data-token="c.constant"]')];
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
 * Pour le C Rizin, rendu en nœuds React : même règle, à partir de l'adresse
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
