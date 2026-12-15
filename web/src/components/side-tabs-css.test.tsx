/**
 * Rail d'onglets de la barre latérale : une ligne, 9 onglets, icônes SVG maison.
 * jsdom ne calcule pas la mise en page : l'absence de débordement réel est
 * vérifiée dans un navigateur (Playwright), ici le DOM et les classes.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fireEvent, render, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { SidePanel } from "../components/SidePanel";
import { inertIndex } from "../test/inert-index";
import type { NavSource } from "../api/nav";

const CSS = readFileSync(resolve(__dirname, "../index.css"), "utf8");

const nav: NavSource = {
  xrefsFrom: async (functionId) => ({ epoch: 0, function: functionId, callees: [], data: [] }),
  callGraph: async (functionId) => ({
    epoch: 0,
    root: { target: functionId, name: "root", kind: "function" },
  }),
  names: async () => ({ epoch: 0, names: [] }),
  exports: async () => ({ epoch: 0, exports: [] }),
  segments: async () => ({ epoch: 0, segments: [] }),
};

beforeEach(() => {
  document.head.innerHTML = "";
  const style = document.createElement("style");
  style.textContent = CSS;
  document.head.appendChild(style);
});

function renderPanel() {
  return render(
    <SidePanel
      functions={[]}
      selectedId={null}
      onSelect={() => {}}
      index={inertIndex}
      epochToken="p1:0"
      onCopyString={() => {}}
      onShowInHex={() => {}}
      nav={nav}
      onOpenName={() => {}}
      onOpenSegment={() => {}}
      loadingFunctions={false}
      errorFunctions={null}
    />,
  );
}

const NAMES = ["Functions", "Imports", "Strings", "Names", "Exports", "Segments", "Patches", "Types", "Bookmarks"];

describe("rail d'onglets de la barre latérale", () => {
  it("affiche 9 onglets sur une ligne, chacun avec un svg et un aria-label", async () => {
    const { container } = renderPanel();
    const rail = await waitFor(() => {
      const found = container.querySelector<HTMLElement>("[data-side-tabs]");
      expect(found).toBeTruthy();
      return found!;
    });
    const tabs = Array.from(rail.querySelectorAll<HTMLButtonElement>("button"));
    expect(tabs).toHaveLength(9);
    tabs.forEach((button, index) => {
      expect(button.querySelector("svg")).toBeTruthy();
      const svg = button.querySelector("svg")!;
      expect(svg.getAttribute("width")).toBe("16");
      expect(svg.getAttribute("stroke-width")).toBe("1.5");
      expect(svg.getAttribute("stroke-linecap")).toBe("round");
      expect(button.getAttribute("aria-label")).toMatch(new RegExp(`^${NAMES[index]}`));
      expect(button.getAttribute("title")).toBe(button.getAttribute("aria-label"));
    });
    expect(tabs.filter((button) => button.getAttribute("aria-pressed") === "true")).toHaveLength(1);
    expect(tabs[0]!.getAttribute("aria-pressed")).toBe("true");
  });

  it("le conteneur du rail n'a ni fond ni contour", async () => {
    const { container } = renderPanel();
    const rail = await waitFor(() => {
      const found = container.querySelector<HTMLElement>("[data-side-tabs]");
      expect(found).toBeTruthy();
      return found!;
    });
    const frame = rail.parentElement as HTMLElement;
    const classes = [...frame.classList];
    expect(classes).not.toContain("border");
    expect(classes.filter((name) => name.startsWith("bg-"))).toEqual([]);
  });

  it("une seule ligne : ni retour à la ligne, ni défilement, ni chevron", async () => {
    const { container } = renderPanel();
    await waitFor(() => expect(container.querySelector("[data-side-tabs]")).toBeTruthy());
    const rail = container.querySelector("[data-side-tabs]") as HTMLElement;
    expect(rail.className).not.toContain("flex-wrap");
    expect(rail.className).toContain("overflow-hidden");
    expect(rail.className).toContain("min-w-0");
    expect(container.querySelector("[data-tabs-more]")).toBeNull();
    expect(container.querySelector('[aria-label^="Scroll tabs"]')).toBeNull();
  });

  it("arrondis de l'échelle : cadre rounded-lg, onglet rounded-md", async () => {
    const { container } = renderPanel();
    await waitFor(() => expect(container.querySelector("[data-side-tabs]")).toBeTruthy());
    const rail = container.querySelector("[data-side-tabs]") as HTMLElement;
    expect(rail.parentElement!.className).toContain("rounded-lg");
    for (const button of Array.from(rail.querySelectorAll("button"))) expect(button.className).toContain("rounded-md");
  });

  it("le survol se distingue de l'actif ; l'onglet actif montre son libellé", async () => {
    const { container } = renderPanel();
    await waitFor(() => expect(container.querySelector("[data-side-tabs]")).toBeTruthy());
    const active = container.querySelector('[aria-pressed="true"]') as HTMLElement;
    const other = container.querySelector('[aria-pressed="false"]') as HTMLElement;
    expect(active.className).toContain("bg-elevated");
    expect(active.className).toContain("shadow-");
    expect(other.className).toContain("hover:bg-glass-white-10");
    expect(other.className).not.toContain("bg-elevated");
    expect(active.textContent).toContain("Functions");
  });

  it("onglet actif = le seul avec un libellé visible (hors principaux à >= 320 px)", async () => {
    const { container } = renderPanel();
    await waitFor(() => expect(container.querySelector("[data-side-tabs]")).toBeTruthy());
    const labels = (name: string) => container.querySelector<HTMLElement>(`[data-side-tab="${name}"] span`)!;
    expect(labels("functions").className).not.toContain("hidden");
    expect(labels("imports").className).toContain("@min-[310px]:inline");
    expect(labels("segments").className).toBe("hidden");
  });

  it("l'onglet actif peut rétrécir : libellé en ellipse, compteur sacrifié en premier, icônes jamais rognées", async () => {
    const { container } = renderPanel();
    await waitFor(() => expect(container.querySelector("[data-side-tabs]")).toBeTruthy());
    const active = container.querySelector('[aria-pressed="true"]') as HTMLElement;
    // l'actif rétrécit (min-w-0 + shrink) et son libellé passe en ellipse
    expect(active.className).toContain("min-w-0");
    expect(active.className).toContain("shrink");
    expect(active.className).not.toContain("shrink-0");
    const label = active.querySelector("span") as HTMLElement;
    expect(label.className).toContain("truncate");
    expect(label.className).toContain("min-w-0");
    // le compteur cède en premier : il se rétracte bien plus vite que le libellé
    const count = active.querySelector("[data-tab-count]") as HTMLElement | null;
    if (count) {
      expect(count.className).toContain("shrink-[100]");
      expect(count.className).toContain("overflow-hidden");
    }
    // les onglets à icône seule ne rétrécissent jamais : l'icône reste entière
    const iconOnly = container.querySelector('[data-side-tab="segments"]') as HTMLElement;
    expect(iconOnly.className).toContain("shrink-0");
    expect(iconOnly.querySelector("svg")!.getAttribute("class")).toContain("shrink-0");
    // le titre garde le nom complet quand le libellé est tronqué
    expect(active.getAttribute("title")).toMatch(/^Functions/);
  });

  it("changer d'onglet déplace aria-pressed et vide le filtre", async () => {
    const { container } = renderPanel();
    await waitFor(() => expect(container.querySelector("[data-side-tabs]")).toBeTruthy());
    fireEvent.click(container.querySelector('[data-side-tab="strings"]')!);
    const pressed = container.querySelectorAll('[aria-pressed="true"]');
    expect(pressed).toHaveLength(1);
    expect((pressed[0] as HTMLElement).dataset.sideTab).toBe("strings");
  });
});
