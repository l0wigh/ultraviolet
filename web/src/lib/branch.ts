/**
 * Modèle de ligne ASM commun aux trois moteurs : type de saut et cible.
 *
 * rizin et ghidra fournissent `kind`/`target` (`RzInstruction`) ; le PTML ne
 * donne que le texte et la référence PTML, d'où la dérivation par mnémonique.
 * Les bibliothèques des blocs V2 (flèches) et V3 (blocs) travaillent sur ce
 * modèle, jamais sur les deux formats natifs.
 */
import type { RzInstruction } from "../api/types";
import { lastAddressIn, normalizeAddress } from "./disasm";

export type BranchKind = "call" | "jump" | "cjump" | "ret" | "other";

export interface AsmLine {
  address: string;
  /** Mnémonique de la ligne (minuscules), pour décider d'un saut conditionnel. */
  mnemonic: string;
  kind: BranchKind;
  /** Adresse visée (`0x…` minuscules), `null` si aucune. */
  target: string | null;
  /** Id de fonction si la cible est le début d'une fonction connue. */
  targetFunction: string | null;
}

/** Mnémoniques de saut conditionnel x86 (`j…`), `jmp` exclu (inconditionnel). */
export function branchKindOf(mnemonic: string): BranchKind {
  const value = mnemonic.trim().toLowerCase();
  if (value === "call") return "call";
  if (value === "ret" || value === "retn" || value === "retf") return "ret";
  if (value === "jmp") return "jump";
  if (/^j[a-z]+$/.test(value)) return "cjump";
  return "other";
}

/** Ce que l'adaptateur lit d'une instruction rizin/ghidra (le reste est ignoré). */
interface RzLineInput {
  address: string;
  mnemonic?: string;
  kind?: RzInstruction["kind"];
  target?: string | null;
  targetFunction?: string | null;
}

/** Adaptateur rizin / ghidra : `kind` et `target` sont déjà fournis par le service. */
export function fromRzInstruction<T extends RzLineInput>(instruction: T): AsmLine {
  return {
    address: instruction.address.toLowerCase(),
    mnemonic: (instruction.mnemonic ?? "").toLowerCase(),
    kind: instruction.kind ?? branchKindOf(instruction.mnemonic ?? ""),
    target: normalizeAddress(instruction.target ?? null),
    targetFunction: instruction.targetFunction ?? null,
  };
}

/** Adaptateur PTML : type déduit du premier mot du texte, cible de `reference`. */
export function fromDisasmRow(row: { address: string; text: string; reference: string | null }): AsmLine {
  // le PTML préfixe le texte par le helper (`fn_…  jne 0x…`) : on cherche le
  // mnémonique de branchement dans la ligne au lieu de prendre le premier mot.
  const words = row.text.trim().split(/\s+/);
  const mnemonic = words.find((word) => /^(call|jmp|j[a-z]+|retn?|retf)$/i.test(word)) ?? words[0] ?? "";
  const kind = branchKindOf(mnemonic);
  const reference = row.reference ?? "";
  const isFunction = /^\/(?:dynamic-)?function\//.test(reference);
  const target = !reference
    ? null
    : isFunction
      ? // `/function/0x1001030:ram` → `0x1001030` (l'espace suffixe est celui du langage)
        normalizeAddress(reference.replace(/^\/(?:dynamic-)?function\//, "").split(":")[0])
      : lastAddressIn(reference);
  return {
    address: row.address.toLowerCase(),
    mnemonic: mnemonic.toLowerCase(),
    kind,
    // un `jmp`/`jnz` sans cible connue ne doit pas produire de flèche fantôme
    target: kind === "other" ? null : target,
    targetFunction: isFunction ? reference : null,
  };
}
