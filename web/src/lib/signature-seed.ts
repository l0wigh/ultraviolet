/**
 * Découpage UNIQUE d'une signature à l'ouverture de « Edit signature… » (rizin).
 * Ensuite l'éditeur manipule `returnType` et `rest` séparément : le texte tapé
 * n'est jamais re-découpé.
 */
export interface SignatureSeed {
  /** Type de retour affiché (verrouillé en rizin) ; vide si inconnu. */
  returnType: string;
  /** Nom + paramètres, tel que montré dans le champ. */
  rest: string;
}

const PROTO = /^(.*?)\s*([A-Za-z_][A-Za-z0-9_.]*)\s*(\(.*\))$/;

function split(text: string): { returnType: string; name: string; params: string } | null {
  const cleaned = text.trim().replace(/;\s*$/, "").trim();
  const match = PROTO.exec(cleaned);
  if (!match) return null;
  return { returnType: match[1]!.trim(), name: match[2]!, params: match[3]! };
}

export function signatureSeed(input: { serviceSignature?: string | null; cLine?: string | null }): SignatureSeed {
  const fromC = input.cLine ? split(input.cLine) : null;
  const cReturn = fromC && !fromC.name.includes(".") ? fromC.returnType : "";
  // afij (service) fait foi pour nom + paramètres ; il n'a pas de type de retour :
  // on reprend alors celui du C affiché, jamais un `int` inventé
  const fromService = input.serviceSignature ? split(input.serviceSignature) : null;
  if (fromService) {
    const name = fromService.name.replace(/^sym\./, "");
    return { returnType: fromService.returnType || cReturn, rest: `${name}${fromService.params}` };
  }
  if (fromC) return { returnType: cReturn, rest: `${fromC.name}${fromC.params}` };
  return { returnType: "", rest: (input.cLine ?? "").trim() };
}

/** Recompose le prototype envoyé au service (à l'envoi seulement). */
export function composeSignature(returnType: string, rest: string): string {
  return `${returnType} ${rest}`.trim();
}
