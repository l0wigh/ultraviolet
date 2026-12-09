/**
 * Survol d'une cible → bulle d'aperçu, après un délai.
 *
 * Le délai évite d'afficher une bulle quand la souris traverse la vue ; la
 * cible interne ne déclenche aucun appel réseau (elle est déjà chargée).
 */
import { useCallback, useEffect, useRef, useState } from "react";
import type { AsmLine } from "./branch";
import { PREVIEW_DELAY_MS, previewFromLines, type PreviewLine } from "./preview";

export interface PreviewState {
  address: string;
  title: string;
  lines: PreviewLine[];
  loading: boolean;
  x: number;
  y: number;
}

interface Options {
  lines: AsmLine[];
  /** Texte d'une ligne déjà chargée. */
  textOf: (line: AsmLine) => string;
  /** Charge une cible hors de la vue (listing linéaire). */
  loadExternal?: (address: string) => Promise<PreviewLine[]>;
  delayMs?: number;
}

/** Hauteur maximale de la bulle (`max-h-64`) : elle ne doit jamais dépasser le bas de la fenêtre. */
const PREVIEW_MAX_HEIGHT = 256;

export function useTargetPreview({ lines, textOf, loadExternal, delayMs = PREVIEW_DELAY_MS }: Options) {
  const [state, setState] = useState<PreviewState | null>(null);
  const timer = useRef<number | null>(null);
  /** Cache par adresse (invalidé quand les lignes changent). */
  const cache = useRef(new Map<string, PreviewLine[]>());

  useEffect(() => {
    cache.current.clear();
  }, [lines]);

  const cancel = useCallback(() => {
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = null;
  }, []);

  const close = useCallback(() => {
    cancel();
    setState(null);
  }, [cancel]);

  const enter = useCallback(
    (address: string, title: string, cursor: { x: number; y: number }) => {
      cancel();
      const point = { x: cursor.x, y: Math.max(0, Math.min(cursor.y, window.innerHeight - PREVIEW_MAX_HEIGHT)) };
      timer.current = window.setTimeout(() => {
        const internal = previewFromLines(address, lines, textOf);
        if (internal) {
          setState({ address, title, lines: internal, loading: false, ...point });
          return;
        }
        const cached = cache.current.get(address);
        if (cached) {
          setState({ address, title, lines: cached, loading: false, ...point });
          return;
        }
        setState({ address, title, lines: [], loading: true, ...point });
        if (!loadExternal) {
          setState(null);
          return;
        }
        void loadExternal(address)
          .then((result) => {
            cache.current.set(address, result);
            setState((current) => (current?.address === address ? { ...current, lines: result, loading: false } : current));
          })
          .catch(() => setState((current) => (current?.address === address ? null : current)));
      }, delayMs);
    },
    [cancel, delayMs, lines, loadExternal, textOf],
  );

  useEffect(() => cancel, [cancel]);

  return { preview: state, enter, close };
}
