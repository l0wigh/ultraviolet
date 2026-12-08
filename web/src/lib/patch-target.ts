/**
 * Instruction ciblée dans une vue ASM ou le Listing, publiée vers le pied du
 * workspace (barre de patch). La vue garde la logique (éditeur d'assembleur,
 * commandes) : elle publie les données et une fonction `run` qui appelle la
 * même action que le menu clic droit.
 */
import { useEffect, useRef } from "react";
import type { PatchKeyAction } from "./patch-keys";

export interface PatchTarget {
  address: string;
  mnemonic: string;
  conditional: boolean;
  patched: boolean;
  /** `false` : l'éditeur d'assembleur n'existe pas (démo) ; « Patch… » est absent. */
  canAssemble: boolean;
  run: (action: PatchKeyAction) => void;
}

export interface PatchTargetInfo {
  address: string;
  mnemonic: string;
  conditional: boolean;
  patched: boolean;
  canAssemble: boolean;
}

/**
 * Publie `info` (ou `null`) à chaque changement de ses champs ; `run` passe par
 * une référence, donc une fonction recréée à chaque rendu ne relance rien.
 * La cible est retirée au démontage de la vue.
 */
export function usePatchTarget(
  publish: ((target: PatchTarget | null) => void) | undefined,
  info: PatchTargetInfo | null,
  run: (action: PatchKeyAction, address: string) => void,
): void {
  const runRef = useRef(run);
  runRef.current = run;
  const publishRef = useRef(publish);
  publishRef.current = publish;
  const address = info?.address ?? null;
  const mnemonic = info?.mnemonic ?? "";
  const conditional = info?.conditional ?? false;
  const patched = info?.patched ?? false;
  const canAssemble = info?.canAssemble ?? false;
  useEffect(() => {
    const emit = publishRef.current;
    if (!emit) return;
    if (address === null) {
      emit(null);
      return;
    }
    emit({ address, mnemonic, conditional, patched, canAssemble, run: (action) => runRef.current(action, address) });
  }, [address, mnemonic, conditional, patched, canAssemble]);
  useEffect(() => () => publishRef.current?.(null), []);
}
