/**
 * Garde-fou de STRUCTURE pour le défilement du panneau de code.
 *
 * jsdom ne calcule pas la mise en page : ce test ne prouve pas que le panneau
 * défile réellement, il vérifie que la chaîne de classes indispensable est
 * présente (hauteur définie sur le conteneur qui défile, `min-h-0` sur chaque
 * parent flex, en-tête et barre du bas en `shrink-0`). Une régression de classe
 * est attrapée ici ; le rendu, lui, se juge dans un navigateur.
 */
import { render, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { inertIndex } from "../test/inert-index";
import { Workspace } from "./Workspace";
import type { FunctionSummary, ProjectSource } from "../api";

const functions: FunctionSummary[] = [
  { id: "/function/0x1000:Code_x86_64", name: "demo_entry", address: "0x1000", size: 0, kind: "function" },
];

const source: ProjectSource = {
  status: { kind: "daemon", label: "Local engine", detail: "/api/uv/engine", ok: true, binary: "demo", epoch: 1 },
  listFunctions: async () => functions,
  getPtml: async (_id, kind) => ({ kind, html: "<div><span data-token=\"c.type\">int</span> main(void) {}</div>" }),
};

function renderWorkspace() {
  return render(
    <Workspace
      projectId="p1"
      index={inertIndex}
      functions={functions}
      projectName="demo"
      source={source}
      status={source.status}
      loading={false}
      error={null}
      selectedId={functions[0].id}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );
}

function has(element: Element | null, token: string): boolean {
  return element !== null && element.classList.contains(token);
}

describe("défilement du panneau de code", () => {
  it("le conteneur PTML a une hauteur et porte le défilement", async () => {
    const { container } = renderWorkspace();

    const code = await waitFor(() => {
      const element = container.querySelector(".ptml");
      expect(element).toBeTruthy();
      return element as HTMLElement;
    });

    expect(has(code, "h-full"), "hauteur définie sur le conteneur qui défile").toBe(true);
    expect(has(code, "overflow-auto"), "défilement vertical et horizontal").toBe(true);
  });

  it("chaque parent flex autorise le rétrécissement (min-h-0)", async () => {
    const { container } = renderWorkspace();
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());

    const code = container.querySelector(".ptml") as HTMLElement;
    const wrapper = code.parentElement as HTMLElement; // enveloppe de PtmlView (relative)
    const clipper = wrapper.parentElement as HTMLElement; // conteneur du panneau
    const island = clipper.parentElement as HTMLElement; // îlot de travail
    const section = island.parentElement as HTMLElement; // onglets + panneau + barre
    const row = section.parentElement as HTMLElement; // aside + section
    const root = row.parentElement!.parentElement as HTMLElement; // coquille plein écran (rangée du corps, puis coquille)

    expect(has(wrapper, "h-full"), "enveloppe de PtmlView").toBe(true);
    expect(has(wrapper, "min-h-0"), "enveloppe de PtmlView").toBe(true);
    expect(has(clipper, "min-h-0"), "conteneur du panneau").toBe(true);
    expect(has(clipper, "flex-1"), "conteneur du panneau").toBe(true);
    expect(has(section, "min-h-0"), "section onglets/panneau/barre").toBe(true);
    expect(has(section, "flex-col"), "section onglets/panneau/barre").toBe(true);
    expect(has(row, "min-h-0"), "rangée aside + section").toBe(true);
    expect(has(row, "flex-1"), "rangée aside + section").toBe(true);
    expect(has(root, "h-full"), "coquille plein écran").toBe(true);
    expect(has(root, "min-h-0"), "coquille plein écran").toBe(true);
  });

  it("garde l'en-tête des onglets fixe, sans barre d'état permanente en bas", async () => {
    const { container } = renderWorkspace();
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());

    // design v2 : une seule barre de 48 px (navigation + onglets de vue)
    const tabs = container.querySelector("header") as HTMLElement;

    expect(has(tabs, "shrink-0")).toBe(true);
    expect(tabs.hasAttribute("data-topbar")).toBe(true);
    // la barre d'état (epoch, moteur, nombre de fonctions) n'existe plus hors diagnostic
    expect(container.querySelector("footer")).toBeNull();
  });

  it("la liste des fonctions garde son propre défilement", async () => {
    const { container } = renderWorkspace();
    const list = await waitFor(() => {
      const element = container.querySelector('[role="listbox"]');
      expect(element).toBeTruthy();
      return element as HTMLElement;
    });

    expect(has(list, "overflow-y-auto")).toBe(true);
    expect(has(list, "h-full")).toBe(true);
  });
});
