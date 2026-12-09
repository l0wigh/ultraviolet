/**
 * Non-régression : un popup ouvert à la souris (aperçu au survol, menu du clic
 * droit) ne doit pas faire apparaître la fine barre entre le code et la barre
 * de commande.
 *
 * Cause : l'îlot du bas de RizinWorkspace est `empty:hidden`. Les popups à
 * position fixe en étaient des enfants : dès qu'un popup s'ouvrait, l'îlot
 * n'était plus « vide », il s'affichait (2 px de bordures) et dessinait la
 * barre. Les popups doivent vivre hors de cet îlot.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

const project = {
  id: "p1",
  name: "revchall",
  size: 4096,
  sha256: "a".repeat(64),
  status: "ready" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

/** Sauts internes de la fonction simulée (comme revchall). */
const JUMPS = [
  { address: "0x1001846", mnemonic: "jnz", kind: "cjump" as const, target: "0x100196f" },
  { address: "0x1001922", mnemonic: "jnz", kind: "cjump" as const, target: "0x100196f" },
  { address: "0x100196f", mnemonic: "nop" },
];

async function openAsm(engine: "rizin" | "ghidra") {
  const service = new FakeService({ projects: [{ ...project, engine }], functionCount: 2, disasmExtra: JUMPS }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  const pane = await waitFor(() => {
    const element = view.container.querySelector('[data-pane="asm"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  return { service, view, user, pane };
}

function row(container: HTMLElement, address: string) {
  return container.querySelector(`[data-row="${address}"]`) as HTMLElement | null;
}

/** L'îlot du bas doit rester vide (donc caché par `empty:hidden`) tant qu'aucune fenêtre du bas n'est ouverte. */
function bottomIsland(container: HTMLElement) {
  return container.querySelector(".uv-island.empty\\:hidden") as HTMLElement | null;
}

for (const engine of ["rizin", "ghidra"] as const) {
  it(`${engine} : l'aperçu au survol ne rend pas l'îlot du bas visible`, async () => {
    const { view } = await openAsm(engine);
    const island = bottomIsland(view.container);
    expect(island).toBeTruthy();
    expect(island!.matches(":empty")).toBe(true);

    fireEvent.mouseOver(row(view.container, "0x1001846")!);
    const bubble = await waitFor(
      () => {
        const element = view.container.querySelector("[data-target-preview]") as HTMLElement | null;
        expect(element).toBeTruthy();
        return element!;
      },
      { timeout: 2000 },
    );
    // l'aperçu n'est pas dans l'îlot du bas, qui reste vide
    expect(island!.contains(bubble)).toBe(false);
    expect(bottomIsland(view.container)!.matches(":empty")).toBe(true);
  });

  it(`${engine} : le menu du clic droit ne rend pas l'îlot du bas visible`, async () => {
    const { view } = await openAsm(engine);
    expect(bottomIsland(view.container)!.matches(":empty")).toBe(true);

    fireEvent.contextMenu(row(view.container, "0x1001846")!.querySelector("[data-asm-mnemonic]") ?? row(view.container, "0x1001846")!);
    await waitFor(() => expect(document.querySelector('[role="menu"]')).toBeTruthy());
    expect(bottomIsland(view.container)!.contains(document.querySelector('[role="menu"]'))).toBe(false);
    expect(bottomIsland(view.container)!.matches(":empty")).toBe(true);
  });
}
