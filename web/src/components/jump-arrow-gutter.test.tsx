import { fireEvent, render } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { JumpArrowGutter } from "./JumpArrowGutter";
import type { AsmLine } from "../lib/branch";

const line = (address: string, kind: AsmLine["kind"] = "other", target: string | null = null): AsmLine => ({
  mnemonic: "",
  address,
  kind,
  target,
  targetFunction: null,
});

const LINES = [
  line("0x10"),
  line("0x11", "cjump", "0x15"),
  line("0x12"),
  line("0x13", "jump", "0x14"),
  line("0x14"),
  line("0x15"),
  line("0x16", "cjump", "0x10"),
  line("0x17", "jump", "0x999"),
];

const ROW_HEIGHT = 20;

describe("JumpArrowGutter", () => {
  it("dessine une flèche par saut interne et un talon pour l'externe", () => {
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected={null} rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    expect(container.querySelectorAll("[data-arrow-from]").length).toBe(3);
    expect(container.querySelector('[data-arrow-external="0x999"]')).toBeTruthy();
  });

  it("met en avant les flèches liées à la ligne sélectionnée", () => {
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected="0x15" rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const active = [...container.querySelectorAll('[data-arrow-active="true"]')].map((element) =>
      element.getAttribute("data-arrow-from"),
    );
    // 0x11 → 0x15 arrive sur la sélection ; 0x16 → 0x10 n'en fait pas partie
    expect(active).toEqual(["0x11"]);
  });

  it("suit le saut au clic sur une flèche", () => {
    const onFollow = vi.fn();
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected={null} rowHeight={ROW_HEIGHT} onFollow={onFollow} />,
    );
    const arrow = container.querySelector('[data-arrow-from="0x13"]') as SVGPathElement;
    fireEvent.click(arrow);
    expect(onFollow).toHaveBeenCalledWith("0x14", "0x13");
  });

  it("a exactement la hauteur des lignes (alignement au pixel)", () => {
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected={null} rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const svg = container.querySelector("svg[data-jump-arrows]") as SVGSVGElement;
    expect(Number(svg.getAttribute("height"))).toBe(LINES.length * ROW_HEIGHT);
  });

  it("dessine la flèche active en dernier, au-dessus des autres", () => {
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected="0x15" rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const paths = [...container.querySelectorAll("path[data-arrow-from]")];
    const last = paths[paths.length - 1];
    expect(last.getAttribute("data-arrow-from")).toBe("0x11");
    expect(last.getAttribute("stroke")).toBe("var(--color-arrow-active)");
    expect(last.getAttribute("stroke-width")).toBe("2.5");
  });

  it("rend les flèches non liées plus épaisses et plus visibles avec une ligne sélectionnée", () => {
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected="0x15" rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const inactive = container.querySelector('[data-arrow-from="0x13"]') as SVGPathElement;
    expect(inactive.getAttribute("stroke-width")).toBe("1.5");
    expect(inactive.getAttribute("opacity")).toBe("0.75");
  });

  it("colore par type de saut via les tokens (aucune couleur en dur)", () => {
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected="0x15" rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const strokes = [...container.querySelectorAll("[data-arrow-from]")].map((element) =>
      element.getAttribute("stroke"),
    );
    expect(strokes.every((stroke) => stroke?.startsWith("var(--color-arrow-"))).toBe(true);
    // boucle (saut arrière) : token dédié
    const loop = container.querySelector('[data-arrow-from="0x16"]');
    expect(loop?.getAttribute("stroke")).toBe("var(--color-arrow-loop)");
  });
});
