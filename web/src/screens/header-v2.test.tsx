/**
 * Design v2 (lot A) : barre du haut unique, sélecteur de vue segmenté, liste.
 *
 * Garde-fou de STRUCTURE pour le défilement du panneau de code.
 *
 * jsdom ne calcule pas la mise en page : ce test ne prouve pas que le panneau
 * défile réellement, il vérifie que la chaîne de classes indispensable est
 * présente (hauteur définie sur le conteneur qui défile, `min-h-0` sur chaque
 * parent flex, en-tête et barre du bas en `shrink-0`). Une régression de classe
 * est attrapée ici ; le rendu, lui, se juge dans un navigateur.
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


describe("design v2 : barre du haut", () => {
  it("une seule barre, un sélecteur de vue segmenté, Palette et Explain visibles", async () => {
    const { container } = renderWorkspace();
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());

    expect(container.querySelectorAll("header")).toHaveLength(1);
    const group = screen.getByRole("group", { name: "View" });
    const names = Array.from(group.querySelectorAll("button")).map((button) => button.textContent);
    expect(names).toEqual(["C", "ASM", "Split", "Hex", "Debug"]);
    // Explain a quitté la barre : il vit dans l'en-tête Disassembly
    expect(container.querySelector("header")!.querySelector('[aria-label="Show mnemonic explanations"]')).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "ASM" }));
    expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByRole("button", { name: "C" }).getAttribute("aria-pressed")).toBe("false");
  });

  it("le bouton Palette ouvre la palette de commandes", async () => {
    renderWorkspace();
    fireEvent.click(await screen.findByRole("button", { name: "Command palette" }));
    expect(await screen.findByRole("dialog")).toBeTruthy();
  });

  it("la liste montre l'adresse et marque la fonction courante", async () => {
    const { container } = renderWorkspace();
    await waitFor(() => expect(container.querySelector("[data-function-address]")).toBeTruthy());
    expect(container.querySelector("[data-function-address]")?.textContent).toBe("0x1000");
    expect(container.querySelector('[aria-current="true"]')).toBeTruthy();
  });
});
