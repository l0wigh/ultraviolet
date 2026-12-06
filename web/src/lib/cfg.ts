/**
 * Graphe de flot de contrôle d'une fonction, calculé côté client à partir du
 * modèle commun `AsmLine` (mêmes données que les flèches et les blocs IDA).
 * Arêtes : `taken` (saut conditionnel pris), `fallthrough` (non pris),
 * `jump` (inconditionnel), `next` (bloc coupé par une cible, sans saut).
 */
import type { AsmLine } from "./branch";

export type EdgeKind = "taken" | "fallthrough" | "jump" | "next";

export interface CfgBlock {
  start: string;
  lines: string[];
}

export interface CfgEdge {
  from: string;
  to: string;
  kind: EdgeKind;
}

export interface Cfg {
  blocks: CfgBlock[];
  edges: CfgEdge[];
  blockOf: Map<string, string>;
}

/**
 * Découpe les lignes en blocs de base :
 * - une cible **locale** (présente dans la fonction) ouvre un bloc ;
 * - l'instruction qui suit un saut ou un `ret` ouvre un bloc ;
 * - un `call` ne coupe pas le bloc (il revient).
 */
export function buildCfg(lines: readonly AsmLine[]): Cfg {
  const present = new Set(lines.map((line) => line.address));
  const leaders = new Set<string>();
  if (lines[0]) leaders.add(lines[0].address);

  lines.forEach((line, index) => {
    const local = line.target && present.has(line.target) ? line.target : null;
    if ((line.kind === "jump" || line.kind === "cjump") && local) leaders.add(local);
    if (
      (line.kind === "jump" || line.kind === "cjump" || line.kind === "ret") &&
      lines[index + 1]
    ) {
      leaders.add(lines[index + 1].address);
    }
  });

  const blocks: CfgBlock[] = [];
  const blockOf = new Map<string, string>();
  for (const line of lines) {
    if (leaders.has(line.address) || blocks.length === 0) {
      blocks.push({ start: line.address, lines: [] });
    }
    const block = blocks[blocks.length - 1];
    block.lines.push(line.address);
    blockOf.set(line.address, block.start);
  }

  const byAddress = new Map(lines.map((line) => [line.address, line]));
  const edges: CfgEdge[] = [];
  blocks.forEach((block, index) => {
    const last = byAddress.get(block.lines[block.lines.length - 1]);
    if (!last) return;
    const next = blocks[index + 1]?.start ?? null;
    // une cible hors fonction n'est pas une arête interne : le `call`/`jmp`
    // sortant est représenté par la ligne elle-même
    const local = last.target && present.has(last.target) ? last.target : null;

    if (last.kind === "cjump") {
      if (local) edges.push({ from: block.start, to: local, kind: "taken" });
      if (next) edges.push({ from: block.start, to: next, kind: "fallthrough" });
    } else if (last.kind === "jump") {
      if (local) edges.push({ from: block.start, to: local, kind: "jump" });
    } else if (last.kind !== "ret" && next) {
      edges.push({ from: block.start, to: next, kind: "next" });
    }
  });

  return { blocks, edges, blockOf };
}
