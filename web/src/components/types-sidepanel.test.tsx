/** Onglet `Types` de la barre latérale : visibilité par moteur/capacités, icône, badge, règle `labelMain`. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SidePanel } from "./SidePanel";
import { inertIndex } from "../test/inert-index";
import { CapabilityStore, createCapabilityGate, type Capabilities } from "../lib/capabilities";
import type { NavSource } from "../api/nav";
import type { Engine } from "../api/types";
import { TYPES, mockService } from "./types-fixtures";

const nav: NavSource = {
  xrefsFrom: async (functionId) => ({ epoch: 0, function: functionId, callees: [], data: [] }),
  callGraph: async (functionId) => ({ epoch: 0, root: { target: functionId, name: "root", kind: "function" } }),
  names: async () => ({ epoch: 0, names: [] }),
  exports: async () => ({ epoch: 0, exports: [] }),
  segments: async () => ({ epoch: 0, segments: [] }),
};

const GHIDRA_TABLE: Capabilities = {
  engine: "ghidra",
  actions: { type: ["list", "get", "create-type", "edit-type", "delete-type", "import-header", "archives"] },
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderPanel(options: { engine?: Engine; table?: Capabilities | null; onOpenType?: (path: string | null) => void } = {}) {
  const gate = options.table === undefined ? undefined : createCapabilityGate(options.table, new CapabilityStore());
  return render(
    <SidePanel
      engine={options.engine ?? "ghidra"}
      capabilities={gate}
      functions={[]}
      selectedId={null}
      onSelect={() => {}}
      index={inertIndex}
      epochToken="p1:1:0"
      onCopyString={() => {}}
      onShowInHex={() => {}}
      nav={nav}
      onOpenName={() => {}}
      onOpenSegment={() => {}}
      onOpenType={options.onOpenType}
      loadingFunctions={false}
      errorFunctions={null}
    />,
  );
}

const typesTab = () => document.querySelector<HTMLButtonElement>('[data-side-tab="types"]');

describe("onglet Types de la barre latérale", () => {
  it("absent en Rizin, sans capacité `type`/`list`, ou sans moteur précisé", () => {
    mockService();
    const { unmount } = renderPanel({ engine: "rizin", table: { engine: "rizin", actions: { type: ["list"] } } });
    expect(typesTab()).toBeNull();
    unmount();
    renderPanel({ engine: "ghidra", table: { engine: "ghidra", actions: { type: ["info"] } } });
    expect(typesTab()).toBeNull();
    expect(document.querySelectorAll("[data-side-tab]")).toHaveLength(7);
  });

  it("présent pour Ghidra : 8 onglets, icône 16×16, libellé Types, ouvre le panneau et son badge", async () => {
    mockService();
    renderPanel({ table: GHIDRA_TABLE });
    expect(document.querySelectorAll("[data-side-tab]")).toHaveLength(8);
    const tab = typesTab()!;
    const svg = tab.querySelector("svg")!;
    expect(svg.getAttribute("width")).toBe("16");
    expect(svg.getAttribute("height")).toBe("16");
    expect(tab.getAttribute("aria-label")).toBe("Types");
    expect(tab.textContent).toContain("Types");

    fireEvent.click(tab);
    expect(typesTab()!.getAttribute("aria-pressed")).toBe("true");
    await waitFor(() => expect(document.querySelector("[data-tab-count]")?.textContent).toBe(String(TYPES.length)));
    expect(typesTab()!.getAttribute("aria-label")).toBe(`Types ${TYPES.length}`);
    expect(screen.getByPlaceholderText("Fuzzy filter types… (/)")).toBeTruthy();
    // le filtre partagé des autres onglets n'est pas dupliqué
    expect(screen.queryByPlaceholderText("Filter functions")).toBeNull();
  });

  it("Types actif (hors MAIN_TAB) : les onglets principaux n'affichent que leur icône", async () => {
    mockService();
    renderPanel({ table: GHIDRA_TABLE });
    fireEvent.click(typesTab()!);
    const functions = document.querySelector<HTMLElement>('[data-side-tab="functions"]')!;
    expect(functions.className).toContain("w-[calc(19px*var(--uv-ui-scale))]");
    expect(functions.className).not.toContain("@min-[310px]:w-auto");
    expect(functions.querySelector("span")!.className).toBe("hidden");
  });

  it("retour à Functions : le panneau Types disparaît ; double-clic sur un type appelle onOpenType", async () => {
    mockService();
    const onOpenType = vi.fn();
    renderPanel({ table: GHIDRA_TABLE, onOpenType });
    fireEvent.click(typesTab()!);
    await waitFor(() => expect(document.querySelector('[data-type-path="/auto/ctx_t"]')).toBeTruthy());
    fireEvent.doubleClick(document.querySelector('[data-type-path="/auto/ctx_t"]')!);
    expect(onOpenType).toHaveBeenCalledWith("/auto/ctx_t");
    fireEvent.click(screen.getByRole("button", { name: /^Functions/ }));
    expect(document.querySelector("[data-types-panel]")).toBeNull();
    expect(screen.getByPlaceholderText("Filter functions")).toBeTruthy();
  });

  it("l'onglet actif retombe sur Functions si les capacités Types disparaissent", async () => {
    mockService();
    const view = renderPanel({ table: GHIDRA_TABLE });
    fireEvent.click(typesTab()!);
    view.rerender(
      <SidePanel
        engine="rizin"
        functions={[]}
        selectedId={null}
        onSelect={() => {}}
        index={inertIndex}
        epochToken="p2:0:0"
        onCopyString={() => {}}
        onShowInHex={() => {}}
        nav={nav}
        onOpenName={() => {}}
        onOpenSegment={() => {}}
        loadingFunctions={false}
        errorFunctions={null}
      />,
    );
    expect(typesTab()).toBeNull();
    expect(document.querySelector('[data-side-tab="functions"]')!.getAttribute("aria-pressed")).toBe("true");
  });
});
