/**
 * Formats de nombres choisis par l'utilisateur, partagés par le C (l'ancien moteur et
 * le décompilateur) et le désassemblage.
 *
 * La carte `operands` vient de `/api/uv/display` (stockée par projet, hors
 * undo). Le service n'accepte que `hex`, `dec`, `char` et `null` : les formats
 * `binary` et `signed` voyagent donc dans la clé (voir `lib/number.ts`).
 */
import { useCallback, useEffect, useMemo, useState } from "react";
import { ghidraDecompiler, notifyDecompilerChanged, operandTarget } from "../api/ghidra-decompiler";
import { ghidraTypes } from "../api/ghidra-types";
import type { PersistentConstantActions } from "./NumberFormatMenu";
import {
  formatFor,
  parseLiteral,
  storeNumberFormat,
  type NumberFormat,
  type NumericLiteral,
} from "../lib/number";

export interface DisplayStore {
  display(signal?: AbortSignal): Promise<{ operands: Record<string, string> }>;
  setDisplay(key: string, format: "hex" | "dec" | "char" | null): Promise<{ operands: Record<string, string> }>;
}

export interface NumberMenuState {
  literal: NumericLiteral;
  current: NumberFormat | null;
  baseKey: string;
  /** Adresse (service) de l'instruction qui porte la constante, quand le rendu la connaît (G8). */
  address: string | null;
  /** Texte du littéral tel qu'affiché par le moteur (`16`, `0x10`, `'a'`). */
  text: string;
  x: number;
  y: number;
}

export interface NumberFormats {
  operands: Record<string, string>;
  formatOf: (baseKey: string) => NumberFormat | null;
  /** Ouvre le menu pour un littéral ; sans effet si le texte n'est pas un nombre. */
  open: (baseKey: string, text: string, x: number, y: number, address?: string | null) => void;
  menu: NumberMenuState | null;
  close: () => void;
  pick: (format: NumberFormat | null) => Promise<void>;
  /** Applique un format à une clé sans passer par le menu (raccourcis H/R). */
  setFormat: (baseKey: string, format: NumberFormat | null) => Promise<void>;
}

/**
 * Actions du menu « Convert constant » d'un projet Ghidra (G8) : une édition journalisée
 * (`POST /edits`, undo/redo) sur l'opérande qui porte `constant` à `address` (`operandIndex` -1), puis
 * les vues rechargent le C. Les erreurs du service remontent telles quelles au menu.
 */
export function persistentConstantActions(address: string, constant: string): PersistentConstantActions {
  const edit = async (action: "convert" | "equate", value: string) => {
    await ghidraDecompiler.edit({ action, target: operandTarget(address, -1), value, constant });
    notifyDecompilerChanged();
  };
  return {
    convert: (format) => edit("convert", format),
    equate: (name) => edit("equate", name),
    loadEnumTypes: async () => {
      const { types } = await ghidraTypes.list({ kind: "enum" });
      return [...new Set(types.map((type) => type.name))].sort((a, b) => a.localeCompare(b));
    },
  };
}

export function useNumberFormats(store: DisplayStore | null | undefined): NumberFormats {
  const [operands, setOperands] = useState<Record<string, string>>({});
  const [menu, setMenu] = useState<NumberMenuState | null>(null);

  useEffect(() => {
    if (!store) return;
    const controller = new AbortController();
    store
      .display(controller.signal)
      .then((state) => {
        if (!controller.signal.aborted) setOperands(state.operands ?? {});
      })
      .catch(() => {});
    return () => controller.abort();
  }, [store]);

  const formatOf = useCallback((baseKey: string) => formatFor(operands, baseKey), [operands]);

  const open = useCallback(
    (baseKey: string, text: string, x: number, y: number, address: string | null = null) => {
      const literal = parseLiteral(text);
      if (!literal) return;
      setMenu({ literal, current: formatFor(operands, baseKey), baseKey, address, text, x, y });
    },
    [operands],
  );

  const close = useCallback(() => setMenu(null), []);

  const setFormat = useCallback(
    async (baseKey: string, format: NumberFormat | null) => {
      if (!store) return;
      const stored = storeNumberFormat(baseKey, format);
      const previous = operands;
      // Optimiste : le littéral change tout de suite, puis on adopte l'état du service.
      const next = { ...operands };
      if (stored.format === null) {
        for (const key of Object.keys(next)) {
          if (key === stored.key || key.startsWith(`${stored.key}~`)) delete next[key];
        }
      } else {
        next[stored.key] = stored.format;
      }
      setOperands(next);
      try {
        const state = await store.setDisplay(stored.key, stored.format);
        const fromService = state.operands ?? {};
        // Le service peut normaliser la clé et ne pas la renvoyer : le choix de
        // l'utilisateur reste affiché, sinon le menu semble sans effet.
        const kept = Object.keys(fromService).some((key) => key === stored.key || key.startsWith(`${stored.key}~`));
        setOperands(stored.format !== null && !kept ? { ...fromService, ...next } : fromService);
      } catch {
        setOperands(previous);
      }
    },
    [operands, store],
  );

  const pick = useCallback(
    async (format: NumberFormat | null) => {
      if (!menu) return;
      await setFormat(menu.baseKey, format);
    },
    [menu, setFormat],
  );

  return useMemo(
    () => ({ operands, formatOf, open, menu, close, pick, setFormat }),
    [operands, formatOf, open, menu, close, pick],
  );
}
