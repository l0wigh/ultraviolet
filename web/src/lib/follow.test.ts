/**
 * Défilement de suivi du split view.
 *
 * jsdom ne calcule pas la mise en page : `getBoundingClientRect` est simulé et
 * `scrollIntoView` espionné, pour vérifier *quand* la vue opposée défile.
 */
import { describe, expect, it, vi } from "vitest";
import { followIntoView } from "./follow";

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
