/**
 * Commentaire d'une ligne ASM : **utilisateur, puis référence en ligne, puis
 * explication du mnémonique**, séparés par ` · `. Aucun n'en remplace un autre.
 *
 * Un seul `;` en tête de colonne, quel que soit le nombre de parties :
 * `; "password: " · Load effective address`.
 *
 * Aucune couleur en dur : `--color-dim-fog` pour l'utilisateur et l'explication,
 * `--color-token-literal` pour la référence (qui est une donnée du binaire).
 *
 * La référence est un bouton : un clic ouvre le popover d'aperçu
 * (`InlineRefPopover`) **sans changer de vue** ; Ctrl/⌘+clic ou clic molette
 * ouvrent directement le Listing (`onOpenData`). Sans `inspect` (hôte qui ne sait
 * pas charger d'aperçu), le clic garde l'ancien comportement : `onOpenData`.
 */
import { useCallback, useRef, useState, type CSSProperties, type MouseEvent } from "react";
import type { LineComments, RepeatedFrom } from "../api/ghidra-symbols";
import { explainMnemonic } from "../lib/mnemonic-help";
import type { RefDetails } from "../lib/ref-details";
import { InlineRefPopover, type InlineRefInspector } from "./InlineRefPopover";

export interface AsmRef {
  kind: "string" | "data" | "function";
  address: string;
  text: string;
}

/** Les lignes d'un commentaire multiligne (`\r\n` compris) ; une chaîne vide donne une ligne vide. */
export function commentLines(text: string): string[] {
  return text.split(/\r?\n/);
}

/** Texte sur une seule ligne, pour la fin de ligne d'instruction. */
const oneLine = (text: string): string => commentLines(text).join(" ");

/** Les commentaires qui ont une ligne à eux (G9) : au-dessus (plate, pre) ou au-dessous (post). */
export type BlockCommentKind = "plate" | "pre" | "post";

interface BlockProps {
  kind: BlockCommentKind;
  /** Une ligne du commentaire. */
  text: string;
  /** Première / dernière ligne du commentaire : la première ouvre et la dernière ferme le bloc `plate`. */
  first?: boolean;
  last?: boolean;
  /** Hauteur de ligne imposée (vue ASM : une ligne visuelle = une hauteur fixe). */
  height?: number;
}

/**
 * Une ligne de commentaire `plate` / `pre` / `post`, sans boîte ni étiquette (SPEC § 1.3) :
 * `plate` = bloc de style C posé contre un filet gauche minimal ; `pre` et `post` = `; texte`.
 */
export function AsmCommentLine({ kind, text, first = true, last = true, height }: BlockProps) {
  const style: CSSProperties | undefined = height ? { height } : undefined;
  if (kind === "plate") {
    return (
      <div
        data-asm-comment-line="plate"
        style={style}
        className="uv-code ml-[22px] whitespace-pre border-l-2 border-border-top pl-2.5 text-dim-fog"
      >
        {`${first ? "/* " : " * "}${text}${last ? " */" : ""}`}
      </div>
    );
  }
  return (
    <div data-asm-comment-line={kind} style={style} className="uv-code ml-[26px] whitespace-pre text-dim-fog">
      {`; ${text}`}
    </div>
  );
}

interface Props {
  /** Commentaire saisi par l'utilisateur (prime sur tout le reste). */
  comment?: string | null;
  /** G9 : les cinq commentaires distincts ; `eol` et `repeatable` finissent la ligne. */
  comments?: LineComments | null;
  /** G9 : commentaires repeatable des adresses référencées (propagés dans les xrefs), discrets. */
  repeatedFrom?: RepeatedFrom[] | null;
  /** Référence en ligne fournie par le service (`ref?`). */
  ref?: AsmRef | null;
  /** Texte de l'instruction : `mov rax, 0`, `fn_0x…  jne 0x…`. */
  mnemonicText: string;
  /** Afficher l'explication (interrupteur `Explain`). */
  explain: boolean;
  /** Ouvre la donnée référencée à son adresse (Ctrl/⌘+clic, clic molette). */
  onOpenData?: (address: string) => void;
  /** Aperçu : données, navigation et actions du popover. Absent : un clic ouvre directement. */
  inspect?: InlineRefInspector;
}

export function AsmComment({ comment, comments, repeatedFrom, ref, mnemonicText, explain, onOpenData, inspect }: Props) {
  const eol = comments?.eol ?? comment ?? null;
  const repeatable = comments?.repeatable ?? null;
  const propagated = repeatedFrom ?? [];
  const explanation = explain ? explainMnemonic(mnemonicText) : null;
  const trigger = useRef<HTMLButtonElement | null>(null);
  const [open, setOpen] = useState(false);
  const [details, setDetails] = useState<RefDetails | null>(null);
  const requested = useRef(0);
  const close = useCallback(() => setOpen(false), []);

  const toggle = () => {
    if (!ref || !inspect) return;
    if (open) {
      setOpen(false);
      return;
    }
    const ticket = ++requested.current;
    setDetails(null);
    setOpen(true);
    inspect
      .load(ref)
      .then((loaded) => {
        if (requested.current === ticket) setDetails(loaded);
      })
      .catch(() => undefined);
  };

  const onClick = (event: MouseEvent<HTMLButtonElement>) => {
    if (!ref) return;
    // Ctrl/⌘+clic : ouverture directe, sans aperçu
    if (event.ctrlKey || event.metaKey || !inspect) {
      setOpen(false);
      onOpenData?.(ref.address);
      return;
    }
    toggle();
  };
  const parts = [
    eol ? { kind: "user" as const } : null,
    repeatable ? { kind: "repeatable" as const } : null,
    propagated.length > 0 ? { kind: "repeated" as const } : null,
    ref ? { kind: "ref" as const } : null,
    explanation ? { kind: "help" as const } : null,
  ].filter((part): part is { kind: "user" | "repeatable" | "repeated" | "ref" | "help" } => part !== null);

  if (parts.length === 0) return null;

  return (
    <span data-asm-comment className="uv-code ml-3.5 text-dim-fog">
      <span aria-hidden="true">; </span>
      {parts.map((part, index) => (
        <span key={part.kind}>
          {index > 0 ? <span aria-hidden="true"> · </span> : null}
          {part.kind === "user" && eol ? <span data-comment-kind="eol">{oneLine(eol)}</span> : null}
          {part.kind === "repeatable" && repeatable ? (
            <span data-comment-kind="repeatable">
              {oneLine(repeatable)} <span className="text-t3">(repeatable)</span>
            </span>
          ) : null}
          {part.kind === "repeated" ? (
            <span data-comment-kind="repeated">
              {propagated.map((entry, at) => (
                <span key={entry.address} data-repeated-from={entry.address} title={`Repeatable comment at ${entry.address}`} className="text-t3">
                  {at > 0 ? " · " : ""}
                  {oneLine(entry.text)}
                </span>
              ))}
            </span>
          ) : null}
          {part.kind === "ref" && ref ? (
            <>
              <button
                ref={trigger}
                type="button"
                data-inline-ref={ref.kind}
                data-inline-ref-address={ref.address}
                title={`${ref.kind} at ${ref.address}`}
                aria-haspopup={inspect ? "dialog" : undefined}
                aria-expanded={inspect ? open : undefined}
                onClick={onClick}
                // clic molette : ouverture directe du Listing (et pas le défilement automatique)
                onMouseDown={(event) => {
                  if (event.button === 1) event.preventDefault();
                }}
                onAuxClick={(event) => {
                  if (event.button !== 1) return;
                  event.preventDefault();
                  setOpen(false);
                  onOpenData?.(ref.address);
                }}
                className={`max-w-[280px] truncate rounded-[4px] border border-transparent px-[3px] text-token-literal underline decoration-ash-lilac/45 decoration-dotted underline-offset-[3px] hover:bg-glass-white-04 hover:decoration-token-literal hover:decoration-solid ${
                  open ? "border-border bg-elevated decoration-token-literal decoration-solid" : ""
                }`}
              >
                {ref.kind === "string" ? `"${ref.text}"` : ref.text}
              </button>
              {open && inspect ? (
                <InlineRefPopover
                  inlineRef={ref}
                  details={details}
                  anchor={trigger.current}
                  inspector={inspect}
                  onClose={close}
                />
              ) : null}
            </>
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
