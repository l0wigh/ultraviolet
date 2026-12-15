/**
 * Diff par lignes (plus longue sous-suite commune), sans dépendance : sert au C côte à côte du Compare (G14).
 * Retourne les indices des lignes retirées (côté gauche) et ajoutées (côté droit).
 */
export interface LineDiff {
  removed: Set<number>;
  added: Set<number>;
}

/** Au-delà de ce nombre de cases, la partie centrale n'est plus comparée finement (tout est marqué). */
const MAX_CELLS = 6_000_000;

export function diffLines(left: readonly string[], right: readonly string[]): LineDiff {
  const removed = new Set<number>();
  const added = new Set<number>();

  let start = 0;
  while (start < left.length && start < right.length && left[start] === right[start]) start++;
  let endLeft = left.length;
  let endRight = right.length;
  while (endLeft > start && endRight > start && left[endLeft - 1] === right[endRight - 1]) {
    endLeft--;
    endRight--;
  }

  const n = endLeft - start;
  const m = endRight - start;
  if (n === 0 || m === 0 || n * m > MAX_CELLS) {
    for (let i = start; i < endLeft; i++) removed.add(i);
    for (let j = start; j < endRight; j++) added.add(j);
    return { removed, added };
  }

  // table des longueurs de LCS sur les suffixes : lcs[i][j] pour left[start+i..] et right[start+j..]
  const width = m + 1;
  const lcs = new Uint32Array((n + 1) * width);
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      lcs[i * width + j] =
        left[start + i] === right[start + j] ? lcs[(i + 1) * width + j + 1] + 1 : Math.max(lcs[(i + 1) * width + j], lcs[i * width + j + 1]);
    }
  }

  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (left[start + i] === right[start + j]) {
      i++;
      j++;
    } else if (lcs[(i + 1) * width + j] >= lcs[i * width + j + 1]) {
      removed.add(start + i);
      i++;
    } else {
      added.add(start + j);
      j++;
    }
  }
  for (; i < n; i++) removed.add(start + i);
  for (; j < m; j++) added.add(start + j);
  return { removed, added };
}
