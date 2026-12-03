/**
 * Mise en page par blocs, façon IDA : labels `loc_…`, xrefs entrantes et
 * séparateurs après un `ret` / `jmp` inconditionnel.
 *
 * Tout est calculé **côté client** à partir des sauts de la fonction : aucune
 * information n'est demandée au service (les trois moteurs n'exposent pas de
 * liste de blocs commune).
 */
import type { AsmLine } from "./branch";

export interface BlockXref {
  from: string;
  kind: "jump" | "cjump";
  /** Le saut remonte : c'est une boucle. */
  backward: boolean;
}

export interface BlockInfo {
  /** `loc_100196f` si la ligne est la cible d'au moins un saut interne. */
  label: string | null;
  /** Sauts internes qui mènent ici, triés par adresse. */
  xrefs: BlockXref[];
  /** Vrai après un `ret` ou un `jmp` : séparateur sous la ligne. */
  endsBlock: boolean;
}

const isBranch = (kind: AsmLine["kind"]): kind is "jump" | "cjump" => kind === "jump" || kind === "cjump";

export function blockInfo(lines: AsmLine[]): Map<string, BlockInfo> {
  const position = new Map(lines.map((line, index) => [line.address, index]));
  const info = new Map<string, BlockInfo>(
    lines.map((line) => [line.address, { label: null, xrefs: [], endsBlock: line.kind === "ret" || line.kind === "jump" }]),
  );
  for (const line of lines) {
    if (!isBranch(line.kind) || !line.target) continue;
    const target = info.get(line.target);
    if (!target) continue; // cible hors de la fonction : pas de bloc local
    target.label = `loc_${line.target.replace(/^0x/, "")}`;
    target.xrefs.push({
      from: line.address,
      kind: line.kind,
      backward: (position.get(line.address) ?? 0) > (position.get(line.target) ?? 0),
    });
  }
  for (const value of info.values()) {
    value.xrefs.sort((a, b) => Number.parseInt(a.from, 16) - Number.parseInt(b.from, 16));
  }
  return info;
}

/** `; CODE XREF: 0x1001846 j↓, 0x1001922 j↓` — 3 au plus, puis `… (+N)`. */
export function formatXrefs(xrefs: BlockXref[], max = 3): string {
  const shown = xrefs.slice(0, max).map((xref) => `${xref.from} j${xref.backward ? "↑" : "↓"}`);
  const extra = xrefs.length - shown.length;
  return `CODE XREF: ${shown.join(", ")}${extra > 0 ? `, … (+${extra})` : ""}`;
}
