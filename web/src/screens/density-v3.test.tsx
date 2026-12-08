/**
 * Densité de l'atelier (maquette v3) : barre à une ligne, éléments déplacés,
 * bandes du bas supprimées, navigateur fermé sans trace.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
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


describe("densité de l'atelier", () => {
  it("la tuile U remplace « ← Projects » et ramène aux projets", async () => {
    const { container } = renderWorkspace();
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    const header = container.querySelector("header")!;
    expect(screen.getByRole("button", { name: "Projects" }).textContent).toBe("U");
    expect(header.textContent).not.toContain("← Projects");
  });

  it("Explain, Copy, thème et compteur ont quitté la barre, la bascule du navigateur y entre", async () => {
    const { container } = renderWorkspace();
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    const header = container.querySelector("header")!;
    expect(header.querySelector('[aria-label="Copy"]')).toBeNull();
    expect(header.querySelector('[aria-label="Explain"]')).toBeNull();
    expect(header.querySelector("select")).toBeNull();
    expect(header.textContent).not.toMatch(/\d+ functions/);
    // la bascule ≡ vit dans le cluster gauche de la barre ; Copy reste dans l'îlot
    const identity = container.querySelector('[data-topbar-block="identity"]')!;
    expect(identity.querySelector('[aria-label="Toggle sidebar"]')).toBeTruthy();
    expect(container.querySelector("[data-code-tools] [aria-label='Copy']")).toBeTruthy();
    expect(container.querySelector("[data-code-tools] [aria-label='Toggle sidebar']")).toBeNull();
    expect(container.querySelectorAll('[aria-label="Toggle sidebar"]')).toHaveLength(1);
  });

  it("le thème et le compteur de fonctions vivent dans les réglages", async () => {
    const { container } = renderWorkspace();
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: /settings/i }));
    expect(await screen.findByText(/1 functions?/)).toBeTruthy();
    expect(document.querySelector("select")).toBeTruthy();
  });

  it("ni panneau Called by, ni bande d'aide clavier dans l'atelier", async () => {
    const { container } = renderWorkspace();
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    expect(container.textContent?.toLowerCase()).not.toContain("called by");
    expect(container.querySelector("[data-island-footer]")).toBeNull();
    expect(container.textContent).not.toContain("Esc/Alt+←");
  });
});
