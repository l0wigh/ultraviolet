/**
 * Ligne C d'un PTML l'ancien moteur : `Range` construit sur les nœuds de texte, sans
 * toucher au DOM — et suivi du conteneur défilant.
 *
 * La fixture est le PTML **réel** de `ls`, `main` (`0x404d10`), capturé sur
 * l'ancien moteur : 1 327 lignes, jetons imbriqués en `display: contents`, retours à la
 * ligne dans les nœuds de texte — exactement la structure qui rendait inopérant
 * le marqueur sur « le plus petit élément contenant la ligne ».
 *
 * jsdom ne calcule pas la mise en page : les rectangles du `Range` et du
 * conteneur sont simulés, ce qui permet de vérifier *quand* le volet défile.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import { containerText, lineSpan, rangeForLine, textNodes, textOfLine } from "./c-line";
import { followRectIntoView } from "./follow";
import { SYNC_HIGHLIGHT, clearSyncHighlight, setSyncHighlight } from "./highlight";

const C_FIXTURE = readFileSync(resolve(__dirname, "../test/fixtures/ls-0x404d10.c.html"), "utf8");

function mountSurface(html: string): HTMLDivElement {
  const host = document.createElement("div");
  host.className = "ptml";
  host.innerHTML = html;
  document.body.appendChild(host);
  return host;
}

/** Rectangle simulé pour le `Range` comme pour le conteneur. */
function rectangle(top: number, bottom: number): DOMRect {
  return {
    top,
    bottom,
    left: 0,
    right: 600,
    width: 600,
    height: bottom - top,
    x: 0,
    y: top,
    toJSON: () => ({}),
  } as DOMRect;
}

beforeEach(() => {
  clearSyncHighlight();
  document.body.innerHTML = "";
});

describe("rangeForLine sur le PTML réel de ls (l'ancien moteur)", () => {
  it("couvre exactement le texte de la ligne demandée", () => {
    const host = mountSurface(C_FIXTURE);
    const lines = containerText(host).split("\n");
    expect(lines.length).toBeGreaterThan(1000);

    // ligne 40 : plusieurs jetons, donc plusieurs nœuds de texte à cheval
    const expected = lines[39]!;
    expect(expected).toContain("0x8000000000000000UL");
    expect(textOfLine(host, 40)).toBe(expected);
    expect(rangeForLine(host, 40)!.toString()).toBe(expected);

    // et une ligne au hasard plus loin, pour ne pas dépendre d'un cas unique
    for (const line of [1, 2, 3, 60, 100, 500, lines.length]) {
      expect(rangeForLine(host, line)!.toString()).toBe(lines[line - 1] ?? "");
    }
  });

  it("traverse plusieurs nœuds de texte (jetons) pour une même ligne", () => {
    const host = mountSurface(C_FIXTURE);
    const spans = textNodes(host);
    const range = rangeForLine(host, 40)!;
    const touched = spans.filter((span) => {
      const from = Math.max(span.start, 0);
      return range.intersectsNode(span.node) && span.end > from;
    });
    expect(touched.length).toBeGreaterThan(1);
    // aucun nœud ajouté : le nombre de nœuds de texte ne bouge pas
    expect(textNodes(host).length).toBe(spans.length);
  });

  it("rend `null` hors document et pour une ligne invalide", () => {
    const host = mountSurface(C_FIXTURE);
    const total = containerText(host).split("\n").length;
    expect(rangeForLine(host, total + 1)).toBeNull();
    expect(rangeForLine(host, 0)).toBeNull();
    expect(rangeForLine(host, -3)).toBeNull();
    expect(lineSpan(host, total)).not.toBeNull();
  });

  it("ne modifie pas le DOM du PTML (innerHTML identique, aucun marqueur)", () => {
    const host = mountSurface(C_FIXTURE);
    const before = host.innerHTML;
    const range = rangeForLine(host, 40)!;
    setSyncHighlight(range);
    followRectIntoView(host, { top: 120, bottom: 140 });
    expect(host.innerHTML).toBe(before);
    expect(host.querySelector("[data-sync-line]")).toBeNull();
    expect(host.querySelector("[data-sync-line-line]")).toBeNull();
  });
});

describe("surlignage par CSS Custom Highlight", () => {
  it("enregistre la plage de la ligne sous le nom attendu", () => {
    const host = mountSurface(C_FIXTURE);
    expect(setSyncHighlight(rangeForLine(host, 40)!)).toBe(true);
    const highlight = (CSS as unknown as { highlights: Map<string, { ranges: Range[] }> }).highlights.get(
      SYNC_HIGHLIGHT,
    );
    expect(highlight).toBeTruthy();
    expect(highlight!.ranges).toHaveLength(1);
    expect(highlight!.ranges[0]!.toString()).toBe(containerText(host).split("\n")[39]!);
    clearSyncHighlight();
    expect((CSS as unknown as { highlights: Map<string, unknown> }).highlights.has(SYNC_HIGHLIGHT)).toBe(false);
  });
});

describe("followRectIntoView", () => {
  function scroller(scrollTop: number): HTMLDivElement {
    const element = document.createElement("div");
    element.getBoundingClientRect = () => rectangle(100, 500); // volet de 400 px
    element.scrollTop = scrollTop;
    document.body.appendChild(element);
    return element;
  }

  it("ne défile pas quand la ligne est entièrement visible", () => {
    const host = scroller(0);
    expect(followRectIntoView(host, { top: 200, bottom: 220 })).toEqual({
      scrolled: false,
      reason: "already-visible",
    });
    expect(host.scrollTop).toBe(0);
  });

  it("défile et centre une ligne sous la vue", () => {
    const host = scroller(0);
    // ligne à 600 → 620, volet 100 → 500 : elle est 120 px sous le bord bas
    expect(followRectIntoView(host, { top: 600, bottom: 620 })).toEqual({ scrolled: true, reason: "nearest" });
    // centrage : (600 - 100) - (400 - 20) / 2 = 310
    expect(host.scrollTop).toBe(310);
  });

  it("défile vers le haut pour une ligne au-dessus de la vue", () => {
    const host = scroller(800);
    expect(followRectIntoView(host, { top: 60, bottom: 80 })).toEqual({ scrolled: true, reason: "center" });
    // (60 - 100) - (400 - 20) / 2 = -230
    expect(host.scrollTop).toBe(570);
  });

  it("ne touche pas au défilement sans mise en page disponible", () => {
    const host = document.createElement("div");
    host.scrollTop = 42;
    document.body.appendChild(host);
    expect(followRectIntoView(host, { top: 10, bottom: 30 }).scrolled).toBe(false);
    expect(host.scrollTop).toBe(42);
    expect(followRectIntoView(null, { top: 10, bottom: 30 })).toEqual({ scrolled: false, reason: "missing" });
  });
});
