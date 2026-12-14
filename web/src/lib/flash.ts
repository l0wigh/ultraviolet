/**
 * Flash de confirmation (G9, SPEC § 3) : la ligne cible d'un commentaire, d'un signet ou d'un label est
 * teintée 400 ms puis s'efface en 450 ms. La règle CSS vit dans `index.css` (classe `uv-flash`).
 */
export const FLASH_CLASS = "uv-flash";
export const FLASH_MS = 850;

/** Rejoue le flash sur l'élément ; retire la classe à la fin pour pouvoir le rejouer. */
export function flashElement(element: Element | null | undefined): void {
  if (!element) return;
  element.classList.remove(FLASH_CLASS);
  // relecture forcée : sans elle, retirer puis reposer la classe dans le même tick ne relance pas l'animation
  void (element as HTMLElement).offsetWidth;
  element.classList.add(FLASH_CLASS);
  window.setTimeout(() => element.classList.remove(FLASH_CLASS), FLASH_MS);
}

/** Flash de la ligne ASM / listing d'une adresse (`[data-row]` ou `[data-linear-row]`), si elle est affichée. */
export function flashAddress(address: string, root: ParentNode = document): void {
  const escaped = typeof CSS !== "undefined" && CSS.escape ? CSS.escape(address) : address;
  flashElement(root.querySelector(`[data-row="${escaped}"], [data-linear-row="${escaped}"]`));
}
