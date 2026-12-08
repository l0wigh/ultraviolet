/**
 * Barre d'onglets de la barre latérale, avec le **vrai `index.css`**.
 *
 * Thomas voyait les onglets se chevaucher (Functions / Imports / Strings /
 * Names / Exports / Segments) et « Segments » passer sous le panneau voisin.
 * La règle `.side-tabs` les fait passer à la ligne. jsdom ne calcule pas la
 * mise en page (pas de `scrollWidth` réel) : on vérifie donc le style calculé,
 * et on explique la limite.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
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

describe("barre d'onglets de la barre latérale", () => {
  it("reste sur une seule ligne et défile horizontalement", async () => {
    const { container } = render(
      <SidePanel
        functions={[]}
        selectedId={null}
        onSelect={() => {}}
        index={inertIndex}
        epochToken="p1:0"
        onCallers={() => {}}
        onStringUses={() => {}}
        onCopyString={() => {}}
        onShowInHex={() => {}}
        nav={nav}
        onOpenName={() => {}}
        onOpenSegment={() => {}}
        loadingFunctions={false}
        errorFunctions={null}
      />,
    );

    await waitFor(() => expect(container.querySelector(".side-tabs")).toBeTruthy());
    const bar = container.querySelector(".side-tabs") as HTMLElement;
    const style = getComputedStyle(bar);

    expect(style.display).toBe("flex");
    // une seule ligne : pas de retour à la ligne, défilement horizontal
    expect(style.flexWrap).toBe("nowrap");
    expect(style.overflowX).toBe("auto");
    // les onglets ne peuvent pas dépasser : la barre accepte de rétrécir
    expect(style.minWidth).toBe("0px");
    expect(style.rowGap).not.toBe("");

    // les six onglets sont bien là, l'actif en fond elevated plat (design v3)
    for (const name of ["functions", "imports", "strings", "names", "exports", "segments"]) {
      const button = screen.getByRole("button", { name: new RegExp(`^${name}`) });
      expect(button).toBeTruthy();
    }
    expect(screen.getByRole("button", { name: /^functions/ }).getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByRole("button", { name: /^functions/ }).className).toContain("bg-elevated");

    // à grande taille d'interface, rien ne doit être coupé : la barre porte le
    // repli explicitement (utilitaire) et chaque onglet refuse d'être compressé
    expect(bar.className).toContain("side-tabs-row");
    expect(bar.className).not.toContain("flex-wrap");
    expect(bar.className).toContain("max-w-full");
    for (const name of ["functions", "imports", "strings", "names", "exports", "segments", "patches"]) {
      const button = screen.getByRole("button", { name: new RegExp(`^${name}`) });
      expect(button.className).toContain("shrink-0");
      expect(button.className).toContain("whitespace-nowrap");
    }
  });

  it("ne mesure pas la mise en page en jsdom : limite connue", () => {
    // jsdom renvoie 0 pour scrollWidth/clientWidth : l'absence de débordement
    // réel ne peut être vérifiée que dans un navigateur. On documente la limite
    // et on s'appuie sur le style calculé ci-dessus.
    const probe = document.createElement("div");
    probe.style.width = "10px";
    probe.style.overflow = "hidden";
    document.body.appendChild(probe);
    expect(probe.scrollWidth).toBe(0);
    probe.remove();
  });
});


describe("indice de débordement des onglets", () => {
  function renderPanel() {
    return render(
      <SidePanel
        functions={[]}
        selectedId={null}
        onSelect={() => {}}
        index={inertIndex}
        epochToken="p1:0"
        onCallers={() => {}}
        onStringUses={() => {}}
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

  /** jsdom ne mesure rien : on impose les mesures de la barre d'onglets. */
  function fakeLayout(scrollWidth: number, clientWidth: number) {
    const proto = HTMLElement.prototype;
    const original = {
      scrollWidth: Object.getOwnPropertyDescriptor(proto, "scrollWidth"),
      clientWidth: Object.getOwnPropertyDescriptor(proto, "clientWidth"),
    };
    const define = (name: "scrollWidth" | "clientWidth", value: number) =>
      Object.defineProperty(proto, name, {
        configurable: true,
        get(this: HTMLElement) {
          return this.hasAttribute("data-side-tabs") ? value : 0;
        },
      });
    define("scrollWidth", scrollWidth);
    define("clientWidth", clientWidth);
    return () => {
      for (const name of ["scrollWidth", "clientWidth"] as const) {
        if (original[name]) Object.defineProperty(proto, name, original[name]!);
        else delete (proto as unknown as Record<string, unknown>)[name];
      }
    };
  }

  it("apparaît quand les onglets débordent, des deux côtés selon le défilement", async () => {
    const restore = fakeLayout(440, 300);
    try {
      const { container } = renderPanel();
      await waitFor(() => expect(container.querySelector('[data-tabs-more="right"]')).toBeTruthy());
      expect(container.querySelector('[data-tabs-more="left"]')).toBeNull();

      const bar = container.querySelector("[data-side-tabs]") as HTMLElement;
      bar.scrollLeft = 140;
      fireEvent.scroll(bar);
      await waitFor(() => expect(container.querySelector('[data-tabs-more="right"]')).toBeNull());
      expect(container.querySelector('[data-tabs-more="left"]')).toBeTruthy();
    } finally {
      restore();
    }
  });

  it("n'apparaît pas quand tout tient", async () => {
    const restore = fakeLayout(300, 300);
    try {
      const { container } = renderPanel();
      await waitFor(() => expect(container.querySelector("[data-side-tabs]")).toBeTruthy());
      expect(container.querySelector("[data-tabs-more]")).toBeNull();
    } finally {
      restore();
    }
  });
});
