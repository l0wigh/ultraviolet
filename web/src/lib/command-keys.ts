/**
 * Touches de correction d'analyse (façon IDA) sur une ligne de listing ou de
 * désassemblage. Une seule table, utilisée par les deux vues, pour que les
 * commandes envoyées ne divergent pas.
 *
 * `D` n'est pas ici : il ouvre l'éditeur de type, puis envoie `d <addr> <type>`.
 */
export interface LineCommandContext {
  /** Adresse de la ligne sélectionnée, ex. `0x10017c0`. */
  address: string;
  /** Vrai quand la ligne est le **début** d'une fonction connue. */
  functionStart?: boolean;
}

export type LineCommandKey = "p" | "u" | "c" | "a";

/** Commande envoyée pour cette touche, ou `null` si elle n'en produit pas. */
export function commandForKey(key: string, context: LineCommandContext): string | null {
  const lowered = key.toLowerCase();
  switch (lowered) {
    case "p":
      return `p ${context.address}`;
    // sur le début d'une fonction, `u` supprimerait la fonction : on veut
    // `delfunc`, qui est explicite dans l'historique
    case "u":
      return context.functionStart ? `delfunc ${context.address}` : `u ${context.address}`;
    case "c":
      return `c ${context.address}`;
    case "a":
      return `a ${context.address}`;
    default:
      return null;
  }
}

/** Commande `d` construite depuis l'éditeur de type. */
export function dataCommand(address: string, type: string): string | null {
  const trimmed = type.trim();
  if (trimmed.length === 0) return null;
  return `d ${address} ${trimmed}`;
}
