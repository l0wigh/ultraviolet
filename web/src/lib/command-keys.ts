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

/**
 * Capacité qu'exige la touche (`docs/CONTRACT-capabilities.md`) : une touche dont l'action n'existe pas
 * pour le moteur du projet (`C` sur rizin) ne fait rien, au lieu d'envoyer une commande refusée.
 */
export function capabilityForKey(key: string, context: LineCommandContext): { family: string; action: string } | null {
  switch (key.toLowerCase()) {
    case "p":
      return { family: "function", action: "create-function" };
    case "u":
      return context.functionStart ? { family: "function", action: "delete-function" } : { family: "address", action: "undefine" };
    case "c":
      return { family: "address", action: "disassemble" };
    case "a":
      return { family: "address", action: "define-string" };
    case "d":
      return { family: "address", action: "define-data" };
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
