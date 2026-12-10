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
import { useCallback, useRef, useState, type MouseEvent } from "react";
import { explainMnemonic } from "../lib/mnemonic-help";
import type { RefDetails } from "../lib/ref-details";
import { InlineRefPopover, type InlineRefInspector } from "./InlineRefPopover";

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
  /** Ouvre la donnée référencée à son adresse (Ctrl/⌘+clic, clic molette). */
  onOpenData?: (address: string) => void;
  /** Aperçu : données, navigation et actions du popover. Absent : un clic ouvre directement. */
  inspect?: InlineRefInspector;
}

export function AsmComment({ comment, ref, mnemonicText, explain, onOpenData, inspect }: Props) {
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
