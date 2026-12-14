/**
 * Popover « References » (G9, SPEC § 1.5) : les références de l'instruction et l'ajout d'une référence manuelle.
 *
 * - `auto` (`text-mint`) : posée par l'analyse, jamais supprimable ;
 * - `manual` (`text-iris-soft`, bordure `border-uv-solid`) : posée par l'utilisateur, bouton `×` de suppression ;
 * - ajout : type `data | call | jump`, adresse ou symbole, opérande `op #N`, bouton `Add`.
 *
 * Les écritures passent par `ghidraSymbols.addReference` / `removeReference` puis `notifySymbolsChanged()` (arbre,
 * xrefs et listing se rechargent) ; `add` / `remove` les remplacent dans les hôtes de test. Le service ne sait
 * pas lister les références *sortantes* d'une adresse : l'hôte donne la liste de départ (`references`).
 */
import { useState, type KeyboardEvent as ReactKeyboardEvent, type ReactElement } from "react";
import {
  ghidraSymbols,
  notifySymbolsChanged,
  REFERENCE_TYPES,
  type Reference,
  type ReferenceType,
} from "../api/ghidra-symbols";
import { serviceDisasmSource } from "../api/disasm";
import { useMenuEscape } from "../lib/use-menu-escape";
import { CARD_BODY_CLASS, CARD_CLASS, CARD_HEAD_CLASS, CARD_TITLE_CLASS, fieldBorder, KeyCap } from "./InlineEditor";
import { SAVE_CLASS } from "./InlineEditor";
import { MenuSelect } from "./MenuSelect";

export interface ReferencePopoverProps {
  /** Adresse (service) de l'instruction qui porte les références. */
  address: string;
  /** Références de départ de l'instruction (l'ajout et la suppression tiennent la liste à jour). */
  references?: Reference[];
  /** Opérande proposé par défaut (`op #N`). */
  operandIndex?: number;
  anchor?: { x: number; y: number } | null;
  /** Remplacent les appels au service (hôtes de test). */
  add?: (reference: Pick<Reference, "from" | "to" | "type" | "operandIndex">) => Promise<Reference | void>;
  remove?: (reference: Pick<Reference, "from" | "to" | "operandIndex">) => Promise<unknown>;
  /** Résolution d'un symbole en adresse ; défaut : `GET /api/uv/resolve`. */
  resolve?: (symbol: string) => Promise<string | null>;
  onClose: () => void;
  /** Une référence a été ajoutée ou supprimée : l'hôte fait clignoter la ligne. */
  onChanged?: (change: { kind: "added" | "removed"; reference: Reference }) => void;
}

const OPERANDS = ["op #0", "op #1", "op #2", "op #3"] as const;
const FIELD_CLASS =
  "h-[26px] min-w-0 flex-1 rounded-md border bg-well px-2.5 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:outline-none";
const HEX_ADDRESS = /^0x[0-9a-f]+$/i;

export function invalidAddressMessage(text: string): string {
  return `Invalid address "${text}": expected hex address or known symbol.`;
}

async function defaultResolve(symbol: string): Promise<string | null> {
  const result = await serviceDisasmSource.resolve(symbol);
  return result.kind === "none" || !result.address ? null : result.address;
}

/** Type d'une référence d'`xrefs/address` (`call`, `jump`, `cjump`, `data`…) ramené à ceux de l'ajout. */
export function referenceTypeOf(kind: string): ReferenceType {
  if (kind === "call") return "call";
  if (kind === "jump" || kind === "cjump" || kind === "code") return "jump";
  return "data";
}

/** Étiquette `auto` / `manual` d'une référence : mêmes classes dans le popover et dans le panneau Xrefs. */
export function ReferenceSource({ source }: { source: "auto" | "manual" }): ReactElement {
  return (
    <span data-reference-source={source} className={source === "manual" ? "text-iris-soft" : "text-mint"}>
      {source}
    </span>
  );
}

export function ReferencePopover({
  address,
  references = [],
  operandIndex = 0,
  anchor = null,
  add = async (reference) => (await ghidraSymbols.addReference(reference)).reference,
  remove = async (reference) => ghidraSymbols.removeReference(reference),
  resolve = defaultResolve,
  onClose,
  onChanged,
}: ReferencePopoverProps): ReactElement {
  useMenuEscape(true, onClose);
  const [list, setList] = useState<Reference[]>(references);
  const [type, setType] = useState<ReferenceType>("data");
  const [operand, setOperand] = useState<string>(OPERANDS[Math.max(0, Math.min(OPERANDS.length - 1, operandIndex))] ?? OPERANDS[0]);
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const operandNumber = Number(operand.replace("op #", ""));
  const hasManual = list.some((reference) => reference.source === "manual");

  async function submit() {
    const text = target.trim();
    if (busy || text === "") return;
    setBusy(true);
    setError(null);
    try {
      const to = HEX_ADDRESS.test(text) ? text : await resolve(text);
      if (!to) {
        setError(invalidAddressMessage(text));
        setBusy(false);
        return;
      }
      const wanted = { from: address, to, type, operandIndex: operandNumber };
      const created = (await add(wanted)) ?? { ...wanted, source: "manual" as const };
      setList((current) => [...current, created]);
      setTarget("");
      notifySymbolsChanged();
      onChanged?.({ kind: "added", reference: created });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    }
    setBusy(false);
  }

  async function drop(reference: Reference) {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await remove(reference);
      setList((current) => current.filter((entry) => entry !== reference));
      notifySymbolsChanged();
      onChanged?.({ kind: "removed", reference });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    }
    setBusy(false);
  }

  /** Les touches du popover ne remontent pas aux raccourcis de la vue. */
  function onKeyDown(event: ReactKeyboardEvent<HTMLElement>) {
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    } else if (event.key === "Enter" && event.target instanceof HTMLInputElement) {
      event.preventDefault();
      void submit();
    }
  }

  const style = anchor
    ? { left: Math.max(8, Math.min(anchor.x, window.innerWidth - 408)), top: Math.max(8, Math.min(anchor.y, window.innerHeight - 320)) }
    : { left: "50%", top: "20%", transform: "translateX(-50%)" };

  return (
    <div
      className="fixed inset-0 z-50"
      data-reference-popover={address}
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-label="References"
        onKeyDown={onKeyDown}
        style={style}
        className={`${CARD_CLASS} absolute w-[400px] max-w-full ${busy ? "opacity-50" : ""}`}
      >
        <div className={CARD_HEAD_CLASS}>
          <span className={`${CARD_TITLE_CLASS} min-w-0 truncate`}>
            References · <span className="font-mono text-iris-soft">{address}</span>
          </span>
          <KeyCap>Esc</KeyCap>
        </div>
        <div className={CARD_BODY_CLASS}>
          <ul aria-label="References list" className="flex flex-col gap-1">
            {list.map((reference) => (
              <li
                key={`${reference.from}>${reference.to}#${reference.operandIndex}:${reference.type}`}
                data-reference={reference.source}
                className={`flex items-center gap-2 rounded-md border bg-well px-2 py-1 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t1 ${
                  reference.source === "manual" ? "border-uv-solid" : "border-border"
                }`}
              >
                <ReferenceSource source={reference.source} />
                <span className="min-w-0 flex-1 truncate">
                  {reference.type} → {reference.to}
                </span>
                {reference.operandIndex >= 0 ? <span className="shrink-0 text-t3">op #{reference.operandIndex}</span> : null}
                {reference.source === "manual" ? (
                  <button
                    type="button"
                    aria-label={`Remove reference to ${reference.to}`}
                    title="Remove"
                    disabled={busy}
                    onClick={() => void drop(reference)}
                    className="h-[18px] w-[18px] shrink-0 rounded-sm border border-border text-danger hover:border-danger-line disabled:opacity-50"
                  >
                    ×
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
          {!hasManual ? (
            <p
              data-reference-empty
              className="rounded-md border border-dashed border-border px-2 py-3 text-center text-[calc(11.5px*var(--uv-ui-scale))] text-t3"
            >
              No manual references on this operand.
            </p>
          ) : null}
          <div className="flex items-center gap-1.5">
            <MenuSelect label="Reference type" value={type} options={REFERENCE_TYPES} disabled={busy} onChange={(next) => setType(next as ReferenceType)} />
            <MenuSelect label="Operand" value={operand} options={OPERANDS} disabled={busy} onChange={setOperand} />
            <input
              aria-label="Target address or symbol"
              aria-invalid={error ? true : undefined}
              autoFocus
              autoComplete="off"
              spellCheck={false}
              placeholder="0x…"
              value={target}
              disabled={busy}
              onChange={(event) => setTarget(event.target.value)}
              className={`${FIELD_CLASS} ${fieldBorder(error)}`}
            />
            <button type="button" className={SAVE_CLASS} disabled={busy || target.trim() === ""} onClick={() => void submit()}>
              Add
            </button>
          </div>
          {error ? (
            <p
              role="alert"
              className="rounded-md border border-danger-line bg-danger-tint/15 px-2 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] leading-[1.35] text-danger"
            >
              {error}
            </p>
          ) : null}
        </div>
      </div>
    </div>
  );
}
