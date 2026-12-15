/**
 * Défilement de suivi du split view.
 *
 * jsdom ne calcule pas la mise en page : `getBoundingClientRect` est simulé et
 * `scrollIntoView` espionné, pour vérifier *quand* la vue opposée défile.
 */
import { describe, expect, it, vi } from "vitest";
import { followIntoView, followRowIntoView } from "./follow";

function makeElement(top: number, bottom: number): HTMLElement {
  const element = document.createElement("div");
  element.getBoundingClientRect = () =>
    ({ top, bottom, left: 0, right: 100, width: 100, height: bottom - top, x: 0, y: top, toJSON: () => ({}) }) as DOMRect;
  document.body.appendChild(element);
  return element;
}

describe("followIntoView", () => {
  it("ne défile pas une ligne déjà entièrement visible", () => {
    const container = makeElement(0, 100);
    const line = makeElement(40, 60);
    const scroll = vi.fn();
    expect(followIntoView(container, line, scroll)).toEqual({ scrolled: false, reason: "already-visible" });
    expect(scroll).not.toHaveBeenCalled();
  });

  it("défile vers la ligne située sous la vue", () => {
    const container = makeElement(0, 100);
    const line = makeElement(140, 160);
    const scroll = vi.fn();
    expect(followIntoView(container, line, scroll).scrolled).toBe(true);
    expect(scroll).toHaveBeenCalledWith({ block: "center", inline: "nearest" });
  });

  it("défile vers la ligne située au-dessus de la vue", () => {
    const container = makeElement(200, 300);
    const line = makeElement(40, 60);
    const scroll = vi.fn();
    expect(followIntoView(container, line, scroll).scrolled).toBe(true);
    expect(scroll).toHaveBeenCalled();
  });

  it("ne fait rien sans ligne liée", () => {
    const scroll = vi.fn();
    expect(followIntoView(makeElement(0, 100), null, scroll)).toEqual({ scrolled: false, reason: "missing" });
    expect(scroll).not.toHaveBeenCalled();
  });
});

describe("followRowIntoView (liste virtualisée, hauteur de ligne fixe)", () => {
  const box = (scrollTop: number, clientHeight = 400) => {
    const el = document.createElement("div");
    Object.defineProperty(el, "clientHeight", { value: clientHeight, configurable: true });
    el.scrollTop = scrollTop;
    return el;
  };
  it("centre une ligne hors de la vue", () => {
    const el = box(0);
    expect(followRowIntoView(el, 100, 20)).toEqual({ scrolled: true, reason: "nearest" });
    expect(el.scrollTop).toBe(2000 - (400 - 20) / 2);
  });
  it("ne bouge pas une ligne entièrement visible", () => {
    const el = box(1900);
    expect(followRowIntoView(el, 100, 20)).toEqual({ scrolled: false, reason: "already-visible" });
    expect(el.scrollTop).toBe(1900);
  });
  it("centre aussi une ligne au-dessus de la vue, sans passer sous 0", () => {
    const el = box(5000);
    expect(followRowIntoView(el, 2, 20).reason).toBe("center");
    expect(el.scrollTop).toBe(0);
  });
  it("ignore un conteneur ou un index absent", () => {
    expect(followRowIntoView(null, 3, 20)).toEqual({ scrolled: false, reason: "missing" });
    expect(followRowIntoView(box(0), -1, 20)).toEqual({ scrolled: false, reason: "missing" });
  });
});
