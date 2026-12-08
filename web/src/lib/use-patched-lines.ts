/**
 * Lignes patchées (Listing linéaire) pour chaque patch du projet, rechargées
 * quand la liste des patchs change. Clé de cache : `adresse:octets patchés`.
 */
import { useEffect, useMemo, useState } from "react";
import { service } from "../api/service";
import type { LinearLine, Patch } from "../api/types";
import { patchSpans } from "./patch-overlay";

export function usePatchedLines(patches: readonly Patch[]): { spans: ReturnType<typeof patchSpans>; lines: LinearLine[] } {
  const key = patches.map((patch) => `${patch.address}:${patch.patched}`).sort().join("|");
  /** Octets patchés par plage : sert à ne retenir que les lignes réellement patchées. */
  const patchedBytes = useMemo(
    () => new Map(patches.map((patch) => [patch.address.toLowerCase(), patch.patched.toLowerCase()])),
    [key], // eslint-disable-line react-hooks/exhaustive-deps
  );
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const spans = useMemo(() => patchSpans(patches), [key]);
  const [lines, setLines] = useState<LinearLine[]>([]);
  useEffect(() => {
    if (spans.length === 0) {
      setLines([]);
      return;
    }
    const controller = new AbortController();
    Promise.all(
      spans.map((span) =>
        service
          .linearDisasm(`0x${span.start.toString(16)}`, { before: 0, after: span.end - span.start, signal: controller.signal })
          .then((page) =>
            page.lines.filter((line) => {
              const v = Number.parseInt(line.address.replace(/^0x/, ""), 16);
              if (v < span.start || v >= span.end) return false;
              // une ligne n'est retenue que si le service sert bien les octets
              // patchés : sinon (réponse d'un autre état) on garde l'ancien code.
              // Un patch couvre souvent plusieurs instructions (NOP de remplissage) :
              // on compare les octets de la ligne à **leur tranche** du patch, pas
              // au patch entier (sinon la ligne patchée est écartée et l'ancienne
              // instruction reste affichée).
              const expected = patchedBytes.get(`0x${span.start.toString(16)}`);
              if (!expected) return true;
              const bytes = line.bytes.toLowerCase().replace(/\s+/g, "");
              const from = (v - span.start) * 2;
              return expected.slice(from, from + bytes.length) === bytes;
            }),
          )
          .catch(() => [] as LinearLine[]), // échec : on garde l'ancien code, jamais de trou
      ),
    ).then((pages) => {
      if (!controller.signal.aborted) setLines(pages.flat());
    });
    return () => controller.abort();
  }, [patchedBytes, spans]);
  // identité stable : sinon `instructions`, `lines` et `rows` des vues changent à
  // chaque rendu et leurs effets de suivi relancent un recentrage sur `pc`
  return useMemo(() => ({ spans, lines }), [spans, lines]);
}
