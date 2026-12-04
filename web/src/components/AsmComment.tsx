/**
 * Commentaire d'une ligne ASM : **utilisateur, puis référence en ligne, puis
 * explication du mnémonique**, séparés par ` · `. Aucun n'en remplace un autre.
 *
 * Un seul `;` en tête de colonne, quel que soit le nombre de parties :
 * `; "password: " · Load effective address`.
 *
 * Aucune couleur en dur : `--color-dim-fog` pour l'utilisateur et l'explication,
 * `--color-token-literal` pour la référence (qui est une donnée du binaire).
 */
import { explainMnemonic } from "../lib/mnemonic-help";

export interface AsmRef {
  kind: "string" | "data" | "function";
  address: string;
  text: string;
}

interface Props {
  /** Commentaire saisi par l'utilisateur (prime sur tout le reste). */
  comment?: string | null;
  /** Référence en ligne fournie par le service (`ref?`). */
  ref?: AsmRef | null;
  /** Texte de l'instruction : `mov rax, 0`, `fn_0x…  jne 0x…`. */
  mnemonicText: string;
  /** Afficher l'explication (interrupteur `Explain`). */
  explain: boolean;
  /** Ouvre la donnée référencée à son adresse. */
  onOpenData?: (address: string) => void;
}

export function AsmComment({ comment, ref, mnemonicText, explain, onOpenData }: Props) {
  const explanation = explain ? explainMnemonic(mnemonicText) : null;
  const parts = [
    comment ? { kind: "user" as const } : null,
    ref ? { kind: "ref" as const } : null,
    explanation ? { kind: "help" as const } : null,
  ].filter((part): part is { kind: "user" | "ref" | "help" } => part !== null);

  if (parts.length === 0) return null;

  return (
    <span data-asm-comment className="uv-code ml-2 text-dim-fog">
      <span aria-hidden="true">; </span>
      {parts.map((part, index) => (
        <span key={part.kind}>
          {index > 0 ? <span aria-hidden="true"> · </span> : null}
          {part.kind === "user" ? <span>{comment}</span> : null}
          {part.kind === "ref" && ref ? (
            <button
              type="button"
              data-inline-ref={ref.kind}
              data-inline-ref-address={ref.address}
              title={`${ref.kind} at ${ref.address}`}
              onClick={() => onOpenData?.(ref.address)}
              className="max-w-[280px] truncate text-token-literal hover:underline"
            >
              {ref.kind === "string" ? `"${ref.text}"` : ref.text}
            </button>
          ) : null}
          {part.kind === "help" && explanation ? (
            <span
              data-mnemonic-help={explanation.mnemonic}
              data-mnemonic-help-short={explanation.short}
              title={explanation.long ?? undefined}
              className="italic"
            >
              {explanation.short}
            </span>
          ) : null}
        </span>
      ))}
    </span>
  );
}
