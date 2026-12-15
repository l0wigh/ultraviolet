/**
 * Préférence de casse de l'assembleur (L3).
 *
 * **Minuscules par défaut** (c'est ce que sert le service : `mov rsi,0x4030e0`). L'option
 * « Uppercase » affiche le **mnémonique** et les **registres** en majuscules (`MOV RSI,0x4030e0`,
 * comme Ghidra). Elle ne touche que ces deux familles de jetons : noms de symboles, labels,
 * littéraux, qualificatifs de taille et **commentaires** gardent leur casse. C'est un réglage
 * d'affichage — le texte du modèle, la recherche, l'assembleur de patch et les copies restent en
 * minuscules. Mémorisée dans `localStorage` sous `uv.asm.case`, partagée par toutes les vues.
 */
import { useSyncExternalStore } from "react";

export const ASM_CASE_KEY = "uv.asm.case";

export type AsmCase = "lower" | "upper";

const listeners = new Set<() => void>();

function read(): AsmCase {
  try {
    return window.localStorage.getItem(ASM_CASE_KEY) === "upper" ? "upper" : "lower";
  } catch {
    return "lower";
  }
}

let current: AsmCase = typeof window === "undefined" ? "lower" : read();

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function readAsmCase(): AsmCase {
  return current;
}

/** Écrit la préférence et prévient toutes les vues montées. */
export function setAsmCase(value: AsmCase): void {
  current = value;
  try {
    window.localStorage.setItem(ASM_CASE_KEY, value);
  } catch {
    // stockage bloqué : la préférence vaut pour la session
  }
  for (const listener of listeners) listener();
}

/** Relit `localStorage` (tests : après un `localStorage.clear()`). */
export function resetAsmCase(): void {
  current = read();
  for (const listener of listeners) listener();
}

export function useAsmCase(): AsmCase {
  return useSyncExternalStore(subscribe, readAsmCase, () => "lower" as AsmCase);
}

/** Noms de registres x86/x64/ARM courants : seuls ces mots changent dans un opérande mémoire. */
const REGISTER =
  /\b(?:[re]?(?:[abcd]x|[sd]i|[sb]p|ip)|[abcd][lh]|[sd]il|[sb]pl|r(?:\d{1,2}[dwb]?|[0-9]{1,2})|[cdefgs]s|[xyz]mm\d{1,2}|st\d?|[wx]\d{1,2}|sp|lr|pc|fp)\b/g;

/**
 * Texte à afficher pour un jeton selon la préférence : le mnémonique et les registres passent en
 * majuscules ; dans un opérande mémoire `[esp + 0x20]` seuls les registres (`[ESP + 0x20]`), les
 * littéraux, symboles et tailles (`dword ptr`) restent tels quels.
 */
export function displayAsmText(text: string, token: string | undefined, value: AsmCase): string {
  if (value !== "upper") return text;
  if (token === "asm.register" || (token ?? "").startsWith("asm.mnemonic")) return text.toUpperCase();
  if (token === "asm.memory-operand") return text.replace(REGISTER, (word) => word.toUpperCase());
  return text;
}
