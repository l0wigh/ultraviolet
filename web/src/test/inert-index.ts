import type { IndexSource } from "../api/indexSource";

/** Index inerte pour les tests qui ne s'intéressent pas aux listes indexées. */
export const inertIndex: IndexSource = {
  functions: async () => ({ ready: true, epoch: 0, value: [] }),
  imports: async () => ({ ready: true, epoch: 0, value: [] }),
  strings: async () => ({ ready: true, epoch: 0, value: [] }),
  xrefs: async () => ({ ready: true, epoch: 0, value: [] }),
  search: async () => ({ ready: true, epoch: 0, value: { results: [], truncated: false } }),
};
