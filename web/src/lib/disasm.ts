/**
 * Aides du désassembleur : extraction des instructions du PTML rev.ng,
 * colonne d'adresse façon IDA, octets, et calcul de la colonne des commentaires.
 *
 * Le PTML reste la source du rendu (couleurs, actions) : on en retire seulement
 * l'adresse inline (elle passe dans sa propre colonne) et le commentaire natif
 * de rev.ng, pour ne pas l'afficher en double.
 */
import type { DisasmLine, OperandFormat } from "../api/types";
import { formatFor, literalTooltip, parseLiteral, renderLiteral } from "./number";

/** Largeur minimale de la colonne des commentaires, en caractères. */
export const COMMENT_COLUMN_MIN = 48;
/** Marge après l'instruction la plus longue. */
export const COMMENT_COLUMN_PAD = 4;
/** Octets affichés au maximum avant `…`. */
export const MAX_BYTES_SHOWN = 8;

export interface DisasmToken {
  /** Texte affiché du jeton. */
  text: string;
  /** `data-token`, par exemple `asm.register`. */
  kind: string;
  /** Index du jeton dans l'instruction (pour `H`/`R`). */
  index: number;
}

export interface DisasmRow {
  /** Location PTML de l'instruction. */
  location: string;
  /** "0x404870" */
  address: string;
  /** Section ou segment fourni par le service. */
  section: string;
  /** Octets de l'instruction, telle que le service les donne. */
  bytes: string;
  /** Commentaire utilisateur courant, s'il y en a un. */
  comment: string | null;
  /** HTML de l'instruction, sans adresse inline ni commentaire natif. */
  html: string;
  /** Texte de l'instruction (sans colonne d'adresse) : base du calcul de colonne. */
  text: string;
  tokens: DisasmToken[];
  /** Opérandes immédiats, dans l'ordre (`<adresse>#<index>`). */
  operands: { key: string; text: string; value: number | null }[];
  /** Cible de saut ou d'appel déclarée par le PTML sur l'instruction. */
  reference: string | null;
  /** Référence en ligne fournie par le service (V5), si disponible. */
  ref?: { kind: "string" | "data" | "function"; address: string; text: string };
}

/** "0x404870" attendu ; accepte aussi une location `/instruction/…`. */
export function normalizeAddress(value: string | undefined | null): string | null {
  if (!value) return null;
  const text = value.trim();
  const direct = /^0x([0-9a-f]+)$/i.exec(text);
  if (direct) return `0x${Number.parseInt(direct[1], 16).toString(16)}`;
  if (/^[0-9a-f]+$/i.test(text)) return `0x${Number.parseInt(text, 16).toString(16)}`;
  // Location `/instruction/<fn>/<bloc>/<instruction>` : c'est la DERNIÈRE
  // adresse de la chaîne qui désigne l'instruction, pas celle de la fonction.
  const inLocation = [...text.matchAll(/(0x[0-9a-f]+):/gi)];
  const last = inLocation[inLocation.length - 1];
  if (last) return `0x${Number.parseInt(last[1].slice(2), 16).toString(16)}`;
  return null;
}

/**
 * Dernière adresse d'une location PTML quelconque : `/basic-block/0x1000/0x1010`
 * → `0x1010`. Sert aux sauts internes (libellés, blocs).
 */
export function lastAddressIn(location: string): string | null {
  const matches = location.match(/0x[0-9a-f]+/gi);
  if (!matches || matches.length === 0) return null;
  return normalizeAddress(matches[matches.length - 1]);
}

/** `.text:0000000000404870`, format IDA. */
export function formatIdaAddress(section: string, address: string, compact = false): string {
  const value = Number.parseInt(address.replace(/^0x/i, ""), 16);
  const digits = Number.isFinite(value) ? value.toString(16).padStart(16, "0") : address;
  // adresse courte (vue graphe) : huit chiffres, sans préfixe de section
  if (compact) return digits.slice(-8);
  return `${section || "—"}:${digits}`;
}

/** `4889e5` → `48 89 e5`, huit octets au plus puis `…`. */
export function formatBytes(bytes: string): string {
  const clean = bytes.replace(/[^0-9a-f]/gi, "");
  const pairs: string[] = [];
  for (let index = 0; index < clean.length && pairs.length < MAX_BYTES_SHOWN; index += 2) {
    pairs.push(clean.slice(index, index + 2).toLowerCase());
  }
  const truncated = clean.length > MAX_BYTES_SHOWN * 2;
  return truncated ? `${pairs.join(" ")} …` : pairs.join(" ");
}

/** Colonne de départ des commentaires : instruction la plus longue + 4, min 48. */
export function commentColumn(rows: { text: string }[]): number {
  const longest = rows.reduce((max, row) => Math.max(max, row.text.length), 0);
  return Math.max(COMMENT_COLUMN_MIN, longest + COMMENT_COLUMN_PAD);
}

/** Valeur numérique d'un opérande immédiat PTML (`0x10`, `16`, `-1`). */
export function operandValue(text: string): number | null {
  const trimmed = text.trim();
  if (/^-?0x[0-9a-f]+$/i.test(trimmed)) {
    const negative = trimmed.startsWith("-");
    const value = Number.parseInt(trimmed.replace(/^-?0x/i, ""), 16);
    return Number.isFinite(value) ? (negative ? -value : value) : null;
  }
  if (/^-?\d+$/.test(trimmed)) return Number.parseInt(trimmed, 10);
  return null;
}

/**
 * Rend un opérande selon le format choisi : `hex`, `dec`, `char`, plus
 * `binary` et `signed` pour les immédiats (menu contextuel).
 */
export function renderOperand(text: string, format: OperandFormat | string, value: number | null): string {
  const literal = parseLiteral(text);
  if (literal && (format === "binary" || format === "signed" || format === "dec")) {
    return renderLiteral(literal, format);
  }
  if (format === "hex") return text;
  const numeric = value ?? operandValue(text);
  if (numeric === null) return text;
  if (format === "dec") return String(numeric);
  // caractère : autant d'octets imprimables que possible, sinon le texte d'origine
  const size = text.trim().replace(/^-?0x/i, "").length > 2 ? 4 : 2;
  const bytes: number[] = [];
  let rest = Math.abs(numeric);
  for (let index = 0; index < size / 2 && rest > 0; index += 1) {
    bytes.push(rest & 0xff);
    rest = Math.floor(rest / 256);
  }
  const printable = bytes.filter((byte) => byte >= 0x20 && byte <= 0x7e);
  if (printable.length === 0) return text;
  return `'${printable.map((byte) => String.fromCharCode(byte)).join("")}'`;
}

/**
 * Extrait les instructions du PTML nettoyé.
 *
 * `lines` fournit adresse, section, octets et commentaire ; l'appariement se fait
 * sur l'adresse de la location PTML (`/instruction/<fn>/<bb>/<instr>`, où
 * `<instr>` vaut `0x404874:Code_x86_64`).
 */
/**
 * Référence de l'instruction : la dernière portée par un descendant (opérande),
 * sinon celle de l'élément lui-même. C'est elle qui désigne la cible d'un saut.
 */
export function instructionReference(element: HTMLElement): string | null {
  const carried = [...element.querySelectorAll("[data-location-references]")]
    .map((node) => node.getAttribute("data-location-references") ?? "")
    .filter((value) => value.length > 0);
  if (carried.length > 0) return carried[carried.length - 1];
  return element.getAttribute("data-location-references");
}

/**
 * Design v3 § 3 : sépare le mnémonique des opérandes pour que le CSS les pose
 * dans des colonnes fixes (42 px / 168 px). Les opérandes restent UN bloc
 * contigu : le texte du moteur n'est pas retouché (`cmp rsi, 8` reste tel quel).
 * Sans mnémonique de tête (étiquette avant, par exemple), le balisage est
 * laissé tel quel.
 */
function splitColumns(outer: HTMLElement): void {
  // après `flatten`, l'instruction tient parfois dans un <div> unique sans jeton
  const only = outer.children.length === 1 ? (outer.children[0] as HTMLElement) : null;
  const root = only && only.tagName === "DIV" && !only.hasAttribute("data-token") ? only : outer;
  const isMnemonic = (node: ChildNode) =>
    node.nodeType === Node.ELEMENT_NODE &&
    (node as HTMLElement).getAttribute("data-token")?.startsWith("asm.mnemonic") === true;
  const isPad = (node: ChildNode) =>
    node.nodeType === Node.ELEMENT_NODE && (node as HTMLElement).getAttribute("data-token") === "indentation";
  // l'indentation de tête (jetons « indentation ») n'a pas sa place dans une colonne
  for (const node of [...root.childNodes]) {
    if (isPad(node)) node.remove();
    else if (!(node.nodeType === Node.TEXT_NODE && !(node.textContent ?? "").trim())) break;
  }
  const children = [...root.childNodes];
  const first = children.findIndex((node) => !(node.nodeType === Node.TEXT_NODE && !(node.textContent ?? "").trim()));
  if (first === -1 || !isMnemonic(children[first]!)) return;
  let end = first;
  while (end < children.length && isMnemonic(children[end]!)) end += 1;
  const mnemonic = document.createElement("span");
  mnemonic.setAttribute("data-asm-mnemonic", "");
  for (const node of children.slice(first, end)) mnemonic.append(node);
  const operands = document.createElement("span");
  operands.setAttribute("data-asm-operands", "");
  const rest = children.slice(end);
  while (rest.length > 0 && rest[0]!.nodeType === Node.TEXT_NODE && !(rest[0]!.textContent ?? "").trim()) rest.shift()!.remove();
  const head = rest[0];
  if (head && head.nodeType === Node.TEXT_NODE) head.textContent = (head.textContent ?? "").replace(/^\s+/, "");
  for (const node of rest) operands.append(node);
  // l'espace d'origine reste dans le texte (copier-coller, lecteurs d'écran)
  if (operands.childNodes.length > 0) mnemonic.append(" ");
  root.textContent = "";
  root.append(mnemonic, operands);
}

export function parseDisasmRows(
  html: string,
  lines: DisasmLine[],
  display: Record<string, string> = {},
  highlight: { text: string; kind: string } | null = null,
  functionId?: string | null,
): DisasmRow[] {
  if (typeof document === "undefined") return [];
  const host = document.createElement("div");
  host.innerHTML = html;

  const byAddress = new Map<string, DisasmLine>();
  for (const line of lines) {
    const address = normalizeAddress(line.address);
    if (address) byAddress.set(address, line);
  }

  // Défense en profondeur : sans aucun jeton `asm.`, ce n'est pas du
  // désassemblage (le PTML de `emit-c` référence aussi `/instruction/…`, une
  // expression C par instruction) — on n'affiche rien plutôt que du C.
  if (!/data-token="asm\./.test(html)) return [];
  // Défense en profondeur : le PTML doit être celui de la fonction attendue.
  if (functionId) {
    const wanted = functionId.toLowerCase();
    const locations = [...html.matchAll(/data-action-context-location="(\/instruction\/[^"/]+[^"]*)"/gi)].map((match) =>
      (match[1] ?? "").toLowerCase(),
    );
    const owners = new Set(locations.map((location) => location.split("/")[2] ?? ""));
    if (owners.size > 0 && !owners.has(wanted.replace("/function/", ""))) return [];
  }

  const elements = [
    ...host.querySelectorAll<HTMLElement>(
      '[data-scope="asm.instruction"], [data-action-context-location^="/instruction/"]',
    ),
  ].filter((element) =>
    // seuls les éléments qui portent réellement des jetons d'assembleur
    [...element.querySelectorAll("[data-token]")].some((token) =>
      (token.getAttribute("data-token") ?? "").startsWith("asm."),
    ),
  );

  const rows: DisasmRow[] = [];

  /** Remplace toute suite d'espaces (retours à la ligne compris) par une espace. */
  const flatten = (root: HTMLElement) => {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node as Text;
      text.data = text.data.replace(/\s+/g, " ");
    }
    // les blancs en bordure ne doivent pas décaler l'instruction
    while (root.firstChild && root.firstChild.nodeType === Node.TEXT_NODE && !(root.firstChild.textContent ?? "").trim())
      root.firstChild.remove();
    while (root.lastChild && root.lastChild.nodeType === Node.TEXT_NODE && !(root.lastChild.textContent ?? "").trim())
      root.lastChild.remove();
  };

  for (const element of elements) {
    const location = element.getAttribute("data-action-context-location") ?? "";
    const address = normalizeAddress(location);
    if (!address) continue;
    const line = byAddress.get(address);

    // Commentaire natif de rev.ng : une ligne à part dans l'instruction, avec
    // les jetons `comment`. On retire le bloc entier et on garde son texte en
    // secours, tant que le service ne fournit pas `lines[].comment`.
    let nativeComment: string | null = null;
    for (const token of [...element.querySelectorAll<HTMLElement>('[data-token="comment"]')]) {
      const block = token.closest("div") ?? token;
      const text = (block.textContent ?? "").replace(/^\s*#\s*/, "").replace(/\s+/g, " ").trim();
      if (text.length > 0 && nativeComment === null) nativeComment = text;
      if (block === element) {
        token.remove();
      } else {
        block.remove();
      }
    }

    const tokens: DisasmToken[] = [];
    let operandIndex = 0;
    const operands: DisasmRow["operands"] = [];
    for (const token of element.querySelectorAll<HTMLElement>("[data-token]")) {
      const kind = token.getAttribute("data-token") ?? "";
      const text = token.textContent ?? "";
      tokens.push({ text, kind, index: tokens.length });
      // Surbrillance des occurrences : même texte, même nature de jeton.
      if (highlight && highlight.kind === kind && text === highlight.text && text.trim().length > 0) {
        token.setAttribute("data-hl", "1");
      }
      if (kind === "asm.immediate-value") {
        const key = `${address}#${operandIndex}`;
        const value = operandValue(text);
        operands.push({ key, text, value });
        token.setAttribute("data-operand-key", key);
        // texte d'origine : le menu et le retour au défaut en ont besoin
        token.setAttribute("data-operand-text", text);
        // Format choisi : la clé peut porter le format (`<clé>~binary`), car le
        // service n'accepte que hex|dec|char dans le champ `format`.
        const format = formatFor(display, key) ?? display[key] ?? null;
        if (format) token.textContent = renderOperand(text, format, value);
        const literal = parseLiteral(text);
        const tooltip = literal ? literalTooltip(literal) : null;
        if (tooltip) token.setAttribute("title", tooltip);
        operandIndex += 1;
      }
    }

    // L'adresse inline (`404870` puis `:`) est remplacée par la colonne dédiée.
    for (const addressToken of element.querySelectorAll('[data-token="asm.instruction-address"]')) {
      addressToken.remove();
    }
    // Indentation de tête inutile : la colonne d'instruction commence au mnémonique.
    const leading = element.querySelector('[data-token="indentation"]');
    if (leading) leading.remove();

    flatten(element);
    // le texte « lisible » (mnémonique + opérandes) se lit AVANT la mise en colonnes
    const text = (element.textContent ?? "").replace(/\s+/g, " ").trim();
    splitColumns(element);

    rows.push({
      location,
      address,
      section: line?.section ?? "",
      bytes: line?.bytes ?? "",
      comment: line?.comment ?? nativeComment,
      html: element.innerHTML,
      text,
      tokens,
      operands,
      // Cible de saut/appel : rev.ng porte souvent la référence sur l'opérande
      // et pas sur l'élément d'instruction. La **dernière** référence de
      // l'instruction est celle de l'opérande (la première peut être la
      // fonction courante) ; à défaut, celle de l'instruction.
      reference: instructionReference(element),
    });
  }

  return rows;
}

const HTML_ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" };

/** Le listing vient de rizin : il est échappé avant `dangerouslySetInnerHTML`. */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"]/g, (character) => HTML_ESCAPES[character]);
}
