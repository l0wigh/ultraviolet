/**
 * Mise en page en couches du graphe ASM, à la manière de Sugiyama, sans
 * dépendance : couches par plus long chemin, ordre par barycentre, coordonnées
 * déterministes. Les arêtes arrière (boucles) sont détectées par DFS, exclues du
 * calcul des couches, et dessinées par un couloir à gauche.
 */
import type { Cfg, CfgBlock, EdgeKind } from "./cfg";

/** Espacement horizontal entre deux blocs d'une même couche. */
export const GAP_X = 48;
/** Espacement vertical entre deux couches. */
export const GAP_Y = 56;

export interface LayoutInput {
  cfg: Cfg;
  size: (block: CfgBlock) => { width: number; height: number };
}

export interface PlacedBlock {
  start: string;
  x: number;
  y: number;
  width: number;
  height: number;
  layer: number;
}

export interface PlacedEdge {
  from: string;
  to: string;
  kind: EdgeKind;
  back: boolean;
  points: [number, number][];
}

export interface GraphLayout {
  blocks: PlacedBlock[];
  edges: PlacedEdge[];
  width: number;
  height: number;
}

/** Arêtes qui remontent vers un bloc de la pile DFS courante. */
function findBackEdges(cfg: Cfg): Set<string> {
  const key = (from: string, to: string) => `${from}->${to}`;
  const back = new Set<string>();
  const state = new Map<string, 0 | 1 | 2>();
  const adjacency = new Map<string, { to: string; key: string }[]>();
  for (const edge of cfg.edges) {
    const list = adjacency.get(edge.from) ?? [];
    list.push({ to: edge.to, key: key(edge.from, edge.to) });
    adjacency.set(edge.from, list);
  }

  const visit = (start: string) => {
    const stack: { node: string; index: number }[] = [{ node: start, index: 0 }];
    state.set(start, 1);
    while (stack.length > 0) {
      const frame = stack[stack.length - 1];
      const neighbours = adjacency.get(frame.node) ?? [];
      if (frame.index >= neighbours.length) {
        state.set(frame.node, 2);
        stack.pop();
        continue;
      }
      const next = neighbours[frame.index];
      frame.index += 1;
      const seen = state.get(next.to) ?? 0;
      if (seen === 1) {
        back.add(next.key);
        continue;
      }
      if (seen === 0) {
        state.set(next.to, 1);
        stack.push({ node: next.to, index: 0 });
      }
    }
  };

  for (const block of cfg.blocks) {
    if (!state.has(block.start)) visit(block.start);
  }
  return back;
}

/** Couches = plus long chemin depuis l'entrée, sur le graphe sans arêtes arrière. */
function assignLayers(cfg: Cfg, back: Set<string>): Map<string, number> {
  const order = cfg.blocks.map((block) => block.start);
  const outgoing = new Map<string, string[]>();
  const incoming = new Map<string, number>();
  for (const start of order) {
    outgoing.set(start, []);
    incoming.set(start, 0);
  }
  for (const edge of cfg.edges) {
    if (back.has(`${edge.from}->${edge.to}`)) continue;
    if (!outgoing.has(edge.from) || !incoming.has(edge.to)) continue;
    outgoing.get(edge.from)!.push(edge.to);
    incoming.set(edge.to, (incoming.get(edge.to) ?? 0) + 1);
  }

  const layer = new Map<string, number>(order.map((start) => [start, 0]));
  const queue = order.filter((start) => (incoming.get(start) ?? 0) === 0);
  // tri topologique (Kahn) : l'ordre initial suit les adresses, donc déterministe
  while (queue.length > 0) {
    const node = queue.shift()!;
    for (const next of outgoing.get(node) ?? []) {
      layer.set(next, Math.max(layer.get(next) ?? 0, (layer.get(node) ?? 0) + 1));
      const restant = (incoming.get(next) ?? 0) - 1;
      incoming.set(next, restant);
      if (restant === 0) queue.push(next);
    }
  }

  // blocs non atteints (cycles purs) : dernière couche, dans l'ordre des adresses
  const reached = new Set<string>();
  const entry = order[0];
  if (entry) {
    const stack = [entry];
    while (stack.length > 0) {
      const node = stack.pop()!;
      if (reached.has(node)) continue;
      reached.add(node);
      for (const edge of cfg.edges) {
        if (edge.from === node) stack.push(edge.to);
      }
    }
  }
  const maxLayer = [...layer.values()].reduce((max, value) => Math.max(max, value), 0);
  for (const start of order) {
    if (!reached.has(start)) layer.set(start, maxLayer + 1);
  }
  return layer;
}

/** Ordre dans chaque couche : adresses, puis 4 passes de barycentre. */
function orderLayers(
  order: string[],
  layer: Map<string, number>,
  cfg: Cfg,
  back: Set<string>,
): string[][] {
  const count = [...layer.values()].reduce((max, value) => Math.max(max, value), 0) + 1;
  const layers: string[][] = Array.from({ length: count }, () => []);
  for (const start of order) layers[layer.get(start) ?? 0].push(start);

  const neighbours = new Map<string, string[]>();
  for (const start of order) neighbours.set(start, []);
  for (const edge of cfg.edges) {
    if (back.has(`${edge.from}->${edge.to}`)) continue;
    neighbours.get(edge.from)?.push(edge.to);
    neighbours.get(edge.to)?.push(edge.from);
  }

  const position = () => {
    const index = new Map<string, number>();
    layers.forEach((list) => list.forEach((start, at) => index.set(start, at)));
    return index;
  };

  for (let pass = 0; pass < 4; pass += 1) {
    const down = pass % 2 === 0;
    const sequence = down ? layers.map((_, at) => at).slice(1) : layers.map((_, at) => at).slice(0, -1).reverse();
    for (const at of sequence) {
      const index = position();
      const referenceLayer = down ? layers[at - 1] : layers[at + 1];
      const barycenter = new Map<string, number>();
      layers[at].forEach((start, seat) => {
        const linked = (neighbours.get(start) ?? []).filter((other) => referenceLayer.includes(other));
        const value =
          linked.length === 0
            ? seat
            : linked.reduce((sum, other) => sum + (index.get(other) ?? 0), 0) / linked.length;
        barycenter.set(start, value);
      });
      layers[at] = [...layers[at]]
        .map((start, seat) => ({ start, seat }))
        .sort((a, b) => {
          const diff = (barycenter.get(a.start) ?? 0) - (barycenter.get(b.start) ?? 0);
          return diff !== 0 ? diff : a.seat - b.seat;
        })
        .map((item) => item.start);
    }
  }
  return layers;
}

/** Mise en page complète (coordonnées en pixels, origine en haut à gauche). */
export function layoutGraph(input: LayoutInput): GraphLayout {
  const { cfg, size } = input;
  const order = cfg.blocks.map((block) => block.start);
  const sizes = new Map<string, { width: number; height: number }>();
  for (const block of cfg.blocks) sizes.set(block.start, size(block));

  if (order.length === 0) return { blocks: [], edges: [], width: 0, height: 0 };

  const back = findBackEdges(cfg);
  const layer = assignLayers(cfg, back);
  const layers = orderLayers(order, layer, cfg, back);

  const layerWidth = layers.map((list) =>
    list.reduce((total, start, seat) => {
      const width = sizes.get(start)?.width ?? 0;
      return total + width + (seat === 0 ? 0 : GAP_X);
    }, 0),
  );
  const widest = layerWidth.reduce((max, value) => Math.max(max, value), 0);

  const placed = new Map<string, PlacedBlock>();
  let y = 0;
  layers.forEach((list, at) => {
    const height = list.reduce((max, start) => Math.max(max, sizes.get(start)?.height ?? 0), 0);
    // chaque couche est centrée sur la plus large
    let x = (widest - (layerWidth[at] ?? 0)) / 2;
    for (const start of list) {
      const box = sizes.get(start) ?? { width: 0, height: 0 };
      placed.set(start, { start, x, y, width: box.width, height: box.height, layer: at });
      x += box.width + GAP_X;
    }
    y += height + GAP_Y;
  });

  const height = layers.reduce((total, list, at) => {
    const tallest = list.reduce((max, start) => Math.max(max, sizes.get(start)?.height ?? 0), 0);
    return total + tallest + (at === layers.length - 1 ? 0 : GAP_Y);
  }, 0);

  const leftmost = [...placed.values()].reduce((min, block) => Math.min(min, block.x), Number.POSITIVE_INFINITY);
  let corridor = 0;
  const edges: PlacedEdge[] = [];
  const sorted = cfg.edges.slice().sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
  for (const edge of sorted) {
    const from = placed.get(edge.from);
    const to = placed.get(edge.to);
    if (!from || !to) continue;
    const isBack = back.has(`${edge.from}->${edge.to}`);
    const half = GAP_Y / 2;
    if (isBack) {
      corridor += 1;
      const lane = (Number.isFinite(leftmost) ? leftmost : 0) - 16 - 8 * corridor;
      const startX = from.x + from.width / 2;
      const startY = from.y + from.height;
      const endX = to.x + to.width / 2;
      const endY = to.y;
      edges.push({
        ...edge,
        back: true,
        points: [
          [startX, startY],
          [startX, startY + half],
          [lane, startY + half],
          [lane, endY - half],
          [endX, endY - half],
          [endX, endY],
        ],
      });
      continue;
    }
    const offset =
      edge.kind === "taken"
        ? from.width * 0.66
        : edge.kind === "fallthrough"
          ? from.width * 0.33
          : from.width / 2;
    const startX = from.x + offset;
    const startY = from.y + from.height;
    const endX = to.x + to.width / 2;
    const endY = to.y;
    const midY = startY + half;
    edges.push({
      ...edge,
      back: false,
      points: [
        [startX, startY],
        [startX, midY],
        [endX, midY],
        [endX, endY],
      ],
    });
  }

  const width = Math.max(widest, ...edges.flatMap((edge) => edge.points.map(([x]) => x)));
  return {
    blocks: [...placed.values()].sort((a, b) => a.layer - b.layer || a.x - b.x),
    edges,
    width: Math.ceil(Math.max(width, 1)),
    height: Math.ceil(Math.max(height, 1)),
  };
}
