/**
 * Correspondance C ↔ instructions, tirée du PTML existant (aucune route
 * nouvelle côté service).
 *
 * Dans le C, chaque expression porte `data-action-context-location=
 * "/instruction/<fn>/<bloc>/<adresse>"` : une ligne C correspond donc à
 * l'ensemble des adresses de ses expressions. Dans le désassemblage, chaque
 * `asm.instruction` porte son adresse. Rien n'est deviné : une ligne ou une
 * instruction sans correspondance n'est simplement pas surlignée.
 */

/** Numéro de ligne (1 = première) de chaque nœud texte, dans l'ordre du document. */
function lineIndex(html: string): { host: HTMLElement; lineOf: Map<Node, number> } {
  const host = document.createElement("div");
  host.innerHTML = html;
  const lineOf = new Map<Node, number>();
  const walker = document.createTreeWalker(host, NodeFilter.SHOW_TEXT);
  let line = 1;
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    lineOf.set(node, line);
    const text = node.textContent ?? "";
    for (const char of text) if (char === "\n") line += 1;
  }
  return { host, lineOf };
}

/** Première ligne d'un élément : celle du premier nœud texte qu'il contient. */
function firstLine(element: Element, lineOf: Map<Node, number>): number | null {
  const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const line = lineOf.get(node);
    if (line !== undefined) return line;
  }
  return null;
}

/** Dernière adresse d'une location `/instruction/<fn>/<bloc>/<instr>`. */
export function instructionAddress(location: string): string | null {
  // seules les locations d'instruction portent une adresse d'instruction
  if (!location.startsWith("/instruction/")) return null;
  const matches = [...location.matchAll(/0x[0-9a-f]+(?=:)/gi)];
  const last = matches[matches.length - 1];
  return last ? last[0].toLowerCase() : null;
}

export interface SyncMap {
  /** Adresse d'instruction → lignes C qui la contiennent (triées). */
  linesByAddress: Map<string, number[]>;
  /** Ligne C → adresses d'instruction qu'elle contient (triées). */
  addressesByLine: Map<number, string[]>;
  /** Nombre total de lignes du document C. */
  cLines: number;
  /** Adresses d'instruction dans l'ordre du désassemblage. */
  instructionOrder: string[];
  stats: {
    /** Instructions du désassemblage ayant au moins une ligne C. */
    instructionsWithLines: number;
    instructionsTotal: number;
    /** Lignes C portant au moins une adresse d'instruction. */
    linesWithInstructions: number;
  };
}

/**
 * Ligne C d'une instruction : celle de ses expressions, sinon celle de
 * l'instruction **précédente la plus proche** qui en a une (le PTML de l'ancien moteur
 * n'attache pas d'expression à toutes les instructions : prologue, dépilage,
 * sauts…). `null` si aucune instruction en amont n'a de ligne C.
 */
export function nearestCLine(map: SyncMap, address: string): { line: number | null; exact: boolean } {
  const own = map.linesByAddress.get(address);
  if (own && own.length > 0) return { line: own[0], exact: true };
  const index = map.instructionOrder.indexOf(address);
  if (index < 0) return { line: null, exact: false };
  for (let cursor = index - 1; cursor >= 0; cursor -= 1) {
    const previous = map.linesByAddress.get(map.instructionOrder[cursor]);
    if (previous && previous.length > 0) return { line: previous[0], exact: false };
  }
  return { line: null, exact: false };
}

/**
 * Construit la correspondance à partir des deux PTML déjà nettoyés.
 *
 * `asmHtml` sert à connaître les instructions existantes : les adresses du C
 * qui n'y figurent pas sont ignorées (elles appartiennent à d'autres fonctions).
 */
export function buildSyncMap(cHtml: string, asmHtml: string): SyncMap {
  const linesByAddress = new Map<string, number[]>();
  const addressesByLine = new Map<number, string[]>();

  const { host, lineOf } = lineIndex(cHtml);
  let cLines = 1;
  for (const line of lineOf.values()) cLines = Math.max(cLines, line);

  for (const element of host.querySelectorAll<HTMLElement>('[data-action-context-location^="/instruction/"]')) {
    const address = instructionAddress(element.getAttribute("data-action-context-location") ?? "");
    if (!address) continue;
    const line = firstLine(element, lineOf);
    if (line === null) continue;

    const lines = linesByAddress.get(address) ?? [];
    if (!lines.includes(line)) lines.push(line);
    linesByAddress.set(address, lines.sort((a, b) => a - b));

    const addresses = addressesByLine.get(line) ?? [];
    if (!addresses.includes(address)) addresses.push(address);
    addressesByLine.set(line, addresses.sort());
  }

  // instructions réellement présentes dans le désassemblage
  const { host: asmHost } = lineIndex(asmHtml);
  const instructions = new Set<string>();
  const instructionOrder: string[] = [];
  for (const element of asmHost.querySelectorAll<HTMLElement>('[data-scope="asm.instruction"]')) {
    const address = instructionAddress(element.getAttribute("data-action-context-location") ?? "");
    if (address && !instructions.has(address)) {
      instructions.add(address);
      instructionOrder.push(address);
    }
  }

  let instructionsWithLines = 0;
  for (const address of instructions) {
    if (linesByAddress.has(address)) instructionsWithLines += 1;
  }

  return {
    linesByAddress,
    addressesByLine,
    cLines,
    instructionOrder,
    stats: {
      instructionsWithLines,
      instructionsTotal: instructions.size,
      linesWithInstructions: addressesByLine.size,
    },
  };
}
