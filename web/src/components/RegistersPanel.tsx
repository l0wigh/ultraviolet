/**
 * Registres généraux, `rip` et `eflags` décodé.
 *
 * - les valeurs modifiées par la dernière commande passent en accent
 *   (`--uv-emu-changed`) ;
 * - double-clic pour éditer en hexadécimal (`POST /registers`) ;
 * - clic sur un drapeau pour l'inverser ;
 * - clic sur une valeur : l'appelant décide (`g` si c'est du code, vue Mémoire
 *   si c'est de la mémoire).
 */
import { useState } from "react";
import type { EmuState } from "../lib/emu-api";

interface Props {
  state: EmuState;
  onSetRegister: (name: string, value: string) => void;
  onFollow: (address: string) => void;
}

const FLAGS = ["CF", "PF", "AF", "ZF", "SF", "TF", "IF", "DF", "OF"];

/** Registres qui n'ont pas de colonne décimale (pointeur d'instruction, drapeaux). */
const NO_DECIMAL = new Set(["rip", "eip", "ip", "eflags", "rflags", "flags"]);

/**
 * Valeur décimale **non signée** d'un registre, plus la valeur signée quand le
 * bit de poids fort est à 1 (affichée en infobulle). Les registres 32 bits sont
 * lus sur 32 bits, les autres sur 64.
 */
function decimalOf(value: string, name: string): { unsigned: string; signed: string | null } | null {
  let raw: bigint;
  try {
    raw = BigInt(value);
  } catch {
    return null;
  }
  const bits = /^(e[a-z]{2}|eip|esp|ebp)$/i.test(name) ? 32n : 64n;
  const mask = (1n << bits) - 1n;
  const unsigned = raw & mask;
  const signed = unsigned >= 1n << (bits - 1n) ? unsigned - (1n << bits) : null;
  return { unsigned: unsigned.toString(10), signed: signed === null ? null : signed.toString(10) };
}

export function RegistersPanel({ state, onSetRegister, onFollow }: Props) {
  const [editing, setEditing] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const changed = new Set(state.changed.map((name) => name.toLowerCase()));

  const commit = (name: string) => {
    const value = draft.trim();
    setEditing(null);
    if (value.length === 0) return;
    onSetRegister(name, value.startsWith("0x") ? value : `0x${value}`);
  };

  return (
    <div data-registers className="h-full overflow-auto p-2 text-[calc(11px*var(--uv-ui-scale))]">
      <div data-eflags="" className="mb-2 flex flex-wrap items-center gap-1">
        <span className="text-dim-fog">eflags</span>
        {FLAGS.map((flag) => (
          <button
            key={flag}
            type="button"
            aria-label={`Toggle flag ${flag}`}
            aria-pressed={state.flags[flag] === 1}
            className={`uv-code shrink-0 whitespace-nowrap rounded-full border px-2 py-[1px] ${
              state.flags[flag] === 1
                ? "border-emu-bp text-emu-bp"
                : "border-glass-white-10 text-dim-fog"
            }`}
            // le service n'accepte un drapeau que sous la forme "0"/"1"
            onClick={() => onSetRegister(flag, state.flags[flag] === 1 ? "0" : "1")}
          >
            {flag}
          </button>
        ))}
      </div>
      {/* la table prend la largeur de son contenu : sinon la colonne décimale est
          rejetée au bord droit du tiroir, à 1 400 px de l'hexadécimal */}
      <table className="w-auto text-left">
        <tbody>
          {Object.entries(state.regs).map(([name, value]) => (
            <tr key={name} data-register={name}>
              <th scope="row" className="w-16 shrink-0 text-dim-fog">
                {name}
              </th>
              <td className="uv-code shrink-0 whitespace-nowrap text-left" style={{ minWidth: "18ch" }}>
                {editing === name ? (
                  <input
                    autoComplete="off"
                    spellCheck={false}
                    aria-label={`Value of ${name}`}
                    autoFocus
                    className="w-full rounded-md border border-horizon-glow bg-glass-white-04 px-1"
                    value={draft}
                    onChange={(event) => setDraft(event.target.value)}
                    onBlur={() => commit(name)}
                    onKeyDown={(event) => {
                      if (event.key === "Enter") commit(name);
                      if (event.key === "Escape") setEditing(null);
                    }}
                  />
                ) : (
                  <button
                    type="button"
                    data-register-value={name}
                    className={`block w-full truncate text-left ${changed.has(name) ? "text-emu-changed" : "text-soft-quartz"}`}
                    onClick={() => onFollow(value)}
                    onDoubleClick={() => {
                      setEditing(name);
                      setDraft(value);
                    }}
                  >
                    {value}
                  </button>
                )}
              </td>
              <td
                className="uv-code shrink-0 pl-4 text-right tabular-nums text-dim-fog"
                data-register-decimal={name}
                style={{ minWidth: "20ch" }}
                title={
                  decimalOf(value, name)?.signed ? `signed: ${decimalOf(value, name)!.signed}` : undefined
                }
              >
                {NO_DECIMAL.has(name.toLowerCase()) || !decimalOf(value, name)
                  ? ""
                  : decimalOf(value, name)!.unsigned}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
