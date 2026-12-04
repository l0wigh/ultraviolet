import { afterEach } from "vitest";

/** jsdom n'implémente pas ResizeObserver : la liste virtualisée en dépend. */
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}

if (!("ResizeObserver" in globalThis)) {
  Object.defineProperty(globalThis, "ResizeObserver", { value: ResizeObserverStub, writable: true });
}

/**
 * Démontage entre tests : sans `globals: true`, Testing Library n'installe pas
 * son nettoyage automatique et les rendus s'accumulent dans le même document.
 */
if (typeof document !== "undefined") {
  const { cleanup } = await import("@testing-library/react");
  afterEach(cleanup);
  /**
   * Le focus est un état **global** du document : sans ce nettoyage, un champ
   * démoli par `cleanup` pouvait laisser `document.activeElement` sur un
   * `<input>`, et les vues ignorent alors leurs raccourcis (`focusIsEditable`).
   * C'est ce qui rendait `g` inopérant un test sur dix.
   */
  // `body` n'est pas focusable par défaut : on le rend focusable une fois pour
  // pouvoir TOUJOURS y ramener le focus, même si le nœud focalisé a été démonté
  // (cas où `blur()` sur un nœud détaché ne change pas `document.activeElement`).
  document.body?.setAttribute?.("tabindex", "-1");
  afterEach(() => {
    const active = document.activeElement as HTMLElement | null;
    active?.blur?.();
    document.body?.focus?.();
  });
}

/**
 * jsdom n'implémente pas l'API CSS Custom Highlight dont dépend le surlignage
 * de la ligne C suivie. On installe un registre minimal (`CSS.highlights` +
 * `Highlight`) pour que le code réel s'exécute : les tests peuvent alors lire
 * la plage surlignée et vérifier son texte, sans simuler autre chose.
 */
class HighlightStub {
  ranges: Range[];
  constructor(...ranges: Range[]) {
    this.ranges = ranges;
  }
}

if (!(globalThis as { Highlight?: unknown }).Highlight) {
  Object.defineProperty(globalThis, "Highlight", { value: HighlightStub, writable: true });
}

const cssRegistry = (globalThis as { CSS?: Record<string, unknown> }).CSS ?? {};
if (!cssRegistry.highlights) {
  cssRegistry.highlights = new Map<string, HighlightStub>();
  Object.defineProperty(globalThis, "CSS", { value: cssRegistry, writable: true });
}
