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
    expect(last.getAttribute("stroke-width")).toBe("2");
  });

  it("garde les flèches non liées à 1.5 px et les estompe à 0.35 quand une ligne est sélectionnée", () => {
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected="0x15" rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const inactive = container.querySelector('[data-arrow-from="0x13"]') as SVGPathElement;
    expect(inactive.getAttribute("stroke-width")).toBe("1.5");
    expect(inactive.getAttribute("opacity")).toBe("0.35");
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

/** Tracé `M a b H c Q d e f g V h Q i j k l H m` → grandeurs géométriques lisibles. */
function parse(d: string) {
  const match = /^M ([\d.]+) ([\d.]+) H ([\d.]+) Q ([\d.]+) ([\d.]+) ([\d.]+) ([\d.]+) V ([\d.]+) Q ([\d.]+) ([\d.]+) ([\d.]+) ([\d.]+) H ([\d.]+)$/.exec(d);
  expect(match, `tracé orthogonal M H Q V Q H : ${d}`).not.toBeNull();
  const [startX, fromY, , laneX, , , cornerEndY, stemEnd, , , toRunStart, toY, endX] = match!.slice(1).map(Number) as number[];
  return {
    startX: startX!,
    fromY: fromY!,
    laneX: laneX!,
    toY: toY!,
    /** Trajet vertical rectiligne, entre les deux coins. */
    stem: Math.abs(stemEnd! - cornerEndY!),
    /** Fin du dernier coin : début du segment horizontal qui mène à la pointe. */
    runStart: toRunStart!,
    endX: endX!,
  };
}

const adjacent = [
  line("0x10"),
  line("0x11", "jump", "0x12"), // vers la ligne suivante
  line("0x12"),
  line("0x13", "cjump", "0x12"), // vers la ligne précédente
  line("0x14"),
];

describe("JumpArrowGutter — direction A", () => {
  const dimension = (container: HTMLElement) => {
    const svg = container.querySelector("svg[data-jump-arrows]")!;
    return { width: Number(svg.getAttribute("width")), height: Number(svg.getAttribute("height")) };
  };

  it("marqueur en userSpaceOnUse, 6×7 px, identique au repos et en sélection active", () => {
    const attributes = (selected: string | null) => {
      const { container, unmount } = render(
        <JumpArrowGutter lines={LINES} selected={selected} rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
      );
      const markers = [...container.querySelectorAll("marker")].map((marker) => ({
        id: marker.getAttribute("id"),
        units: marker.getAttribute("markerUnits"),
        width: marker.getAttribute("markerWidth"),
        height: marker.getAttribute("markerHeight"),
        viewBox: marker.getAttribute("viewBox"),
        refX: marker.getAttribute("refX"),
        refY: marker.getAttribute("refY"),
      }));
      unmount();
      return markers;
    };
    const rest = attributes(null);
    const active = attributes("0x15");
    expect(rest.length).toBe(4);
    for (const marker of rest) {
      expect(marker.units).toBe("userSpaceOnUse");
      expect(marker.width).toBe("6");
      expect(marker.height).toBe("7");
    }
    expect(active).toEqual(rest);
  });

  it("la pointe ne dépend plus de l'épaisseur : trait 1.5 px au repos, 2 px actif", () => {
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected="0x15" rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    expect(container.querySelector('[data-arrow-from="0x11"]')?.getAttribute("stroke-width")).toBe("2");
    expect(container.querySelector('[data-arrow-from="0x13"]')?.getAttribute("stroke-width")).toBe("1.5");
  });

  it("opacité : 1 sans sélection, 0.35 pour les inactives avec une sélection, 1 pour l'active", () => {
    const rest = render(<JumpArrowGutter lines={LINES} selected={null} rowHeight={ROW_HEIGHT} onFollow={() => undefined} />);
    for (const path of rest.container.querySelectorAll("[data-arrow-from]")) expect(path.getAttribute("opacity")).toBe("1");
    rest.unmount();
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected="0x15" rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    expect(container.querySelector('[data-arrow-from="0x11"]')?.getAttribute("opacity")).toBe("1");
    for (const from of ["0x13", "0x16"]) {
      expect(container.querySelector(`[data-arrow-from="${from}"]`)?.getAttribute("opacity")).toBe("0.35");
    }
  });

  it("survol : 2 px et opacité 1, même pour une flèche estompée", () => {
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected="0x15" rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const path = container.querySelector('[data-arrow-from="0x13"]') as SVGPathElement;
    expect(path.getAttribute("opacity")).toBe("0.35");
    fireEvent.mouseEnter(path);
    expect(path.getAttribute("stroke-width")).toBe("2");
    expect(path.getAttribute("opacity")).toBe("1");
    fireEvent.mouseLeave(path);
    expect(path.getAttribute("stroke-width")).toBe("1.5");
    expect(path.getAttribute("opacity")).toBe("0.35");
  });

  it("disque d'origine r=2 (2.5 actif) et halo --color-island sous chaque flèche", () => {
    const { container } = render(
      <JumpArrowGutter lines={LINES} selected="0x15" rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const radii = [...container.querySelectorAll("circle[data-arrow-origin]")].map((circle) => circle.getAttribute("r"));
    expect(radii.length).toBe(3);
    expect(radii.filter((radius) => radius === "2.5").length).toBe(1);
    expect(radii.filter((radius) => radius === "2").length).toBe(2);
    const halos = [...container.querySelectorAll("path[data-arrow-halo]")];
    expect(halos.length).toBe(3);
    for (const halo of halos) expect(halo.getAttribute("stroke")).toBe("var(--color-island)");
    // le halo est un sous-tracé : jamais pris pour une flèche cliquable
    expect(halos.every((halo) => !halo.hasAttribute("data-arrow-from"))).toBe(true);
  });

  it("overflow : tirets 3 2", () => {
    const nested = Array.from({ length: 12 }, (_, i) => line(`0x${(i + 1).toString(16)}`, "jump", `0x${(30 - i).toString(16)}`));
    const tail = Array.from({ length: 20 }, (_, i) => line(`0x${(13 + i).toString(16)}`));
    const { container } = render(
      <JumpArrowGutter lines={[...nested, ...tail]} selected={null} rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const overflow = container.querySelectorAll('[data-arrow-overflow="true"]');
    expect(overflow.length).toBeGreaterThan(0);
    for (const path of overflow) expect(path.getAttribute("stroke-dasharray")).toBe("3 2");
  });

  it("un saut vers la ligne voisine, en avant et en arrière : trajet vertical lisible, pointe à part", () => {
    const { container } = render(
      <JumpArrowGutter lines={adjacent} selected={null} rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const { width } = dimension(container);
    for (const [from, to] of [["0x11", "0x12"], ["0x13", "0x12"]] as const) {
      const path = container.querySelector(`[data-arrow-from="${from}"][data-arrow-to="${to}"]`)!;
      const arrow = parse(path.getAttribute("d")!);
      expect(arrow.stem).toBeGreaterThanOrEqual(MIN_STEM);
      // pointe : 6 px de large, bout à 1 px du bord ; le tracé s'arrête dans la pointe
      const headBase = width - 1 - 6;
      expect(headBase - arrow.runStart).toBeGreaterThanOrEqual(MIN_RUN);
      // la pointe est à droite du trait vertical, jamais posée dessus
      expect(headBase).toBeGreaterThan(arrow.laneX + 1);
      // l'origine (disque) et la pointe sont sur deux lignes, plus loin que leurs rayons réunis
      expect(Math.abs(arrow.toY - arrow.fromY)).toBeGreaterThan(3.5 + 2.5);
    }
  });

  it("un saut sur place est une petite boucle en C, lisible, dans sa ligne", () => {
    const lines = [line("0x10"), line("0x11", "jump", "0x11"), line("0x12")];
    const { container } = render(
      <JumpArrowGutter lines={lines} selected={null} rowHeight={ROW_HEIGHT} onFollow={() => undefined} />,
    );
    const loop = container.querySelector('[data-arrow-loop="true"]')!;
    expect(loop).toBeTruthy();
    expect(loop.getAttribute("data-arrow-from")).toBe("0x11");
    expect(loop.getAttribute("data-arrow-to")).toBe("0x11");
    expect(loop.getAttribute("stroke")).toBe("var(--color-arrow-loop)");
    const { width } = dimension(container);
    const arrow = parse(loop.getAttribute("d")!);
    expect(arrow.stem).toBeGreaterThanOrEqual(MIN_STEM);
    expect(width - 1 - 6 - arrow.runStart).toBeGreaterThanOrEqual(MIN_RUN);
    // la boucle reste dans les limites de sa ligne (y = 1 * 20 + 10)
    const centre = 1 * ROW_HEIGHT + ROW_HEIGHT / 2;
    expect(arrow.fromY).toBeGreaterThanOrEqual(centre - ROW_HEIGHT / 2);
    expect(arrow.toY).toBeLessThanOrEqual(centre + ROW_HEIGHT / 2);
    expect(arrow.toY - arrow.fromY).toBeGreaterThan(3.5 + 2.5);
  });

  it("un saut sur place est actif quand sa ligne est sélectionnée, et suit au clic", () => {
    const onFollow = vi.fn();
    const lines = [line("0x10"), line("0x11", "jump", "0x11")];
    const { container } = render(
      <JumpArrowGutter lines={lines} selected="0x11" rowHeight={ROW_HEIGHT} onFollow={onFollow} />,
    );
    const loop = container.querySelector('[data-arrow-loop="true"]') as SVGPathElement;
    expect(loop.getAttribute("data-arrow-active")).toBe("true");
    expect(loop.getAttribute("stroke")).toBe("var(--color-arrow-active)");
    fireEvent.click(loop);
    expect(onFollow).toHaveBeenCalledWith("0x11", "0x11");
  });

  it("une cible non résolue part en stub externe, jamais en flèche tronquée", () => {
    const lines = [
      line("0x10", "jump", "0x999"), // hors de la fonction, plus loin
      line("0x11", "cjump", "0x05"), // hors de la fonction, avant
      line("0x12", "jump", "0x14"), // dans la fonction mais ligne masquée
      line("0x13"),
      line("0x14"),
    ];
    const rowOf = (address: string) => (address === "0x14" ? -1 : lines.findIndex((entry) => entry.address === address));
    const { container } = render(
      <JumpArrowGutter lines={lines} selected={null} rowHeight={ROW_HEIGHT} rowOf={rowOf} onFollow={() => undefined} />,
    );
    expect(container.querySelectorAll("path[data-arrow-from]").length).toBe(0);
    const stubs = [...container.querySelectorAll("[data-arrow-external]")];
    expect(stubs.map((stub) => [stub.getAttribute("data-arrow-external"), stub.getAttribute("data-arrow-direction")])).toEqual([
      ["0x999", "down"],
      ["0x05", "up"],
      ["0x14", "down"],
    ]);
    // coloré selon le type : indigo pour un cjump, jump sinon
    expect(stubs[0]!.getAttribute("stroke")).toBe("var(--color-arrow-jump)");
    expect(stubs[1]!.getAttribute("stroke")).toBe("var(--color-arrow-cjump)");
  });

  it("une cible dont l'indice dépasse la liste visible est un stub (zone repliée)", () => {
    const lines = [line("0x10", "jump", "0x11"), line("0x11")];
    const { container } = render(
      <JumpArrowGutter lines={lines} selected={null} rowHeight={ROW_HEIGHT} rowCount={1} onFollow={() => undefined} />,
    );
    expect(container.querySelectorAll("path[data-arrow-from]").length).toBe(0);
    expect(container.querySelector('[data-arrow-external="0x11"]')).toBeTruthy();
  });
});

const MIN_STEM = 6;
const MIN_RUN = 3;
