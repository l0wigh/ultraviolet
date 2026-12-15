/**
 * Désassembleur façon IDA : navigation clavier, commentaires en bout de ligne
 * alignés, G/X/H/R/marque-pages, surbrillance et raccourcis inactifs dans un
 * champ.
 *
 * Le faux service simule 40 instructions à partir de 0x5000 (pas de 4), dont
 * une sur sept sans instruction (ligne vide) pour vérifier que le clavier les
 * saute.
 */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { CODE_DISASM_FIXTURE } from "../test/code-fixture";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const project = {
  id: "p1",
  name: "ls",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};


async function openDisasm(options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [project],
    functionCount: 3,
    artifactDelayMs: 0,
    codeInstructions: CODE_DISASM_FIXTURE,
    ...options,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy(), { timeout: 5000 });
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-row="0x5000"]')).toBeTruthy(), { timeout: 5000 });
  return { service: fake, view, user };
}

function selectedAddress(container: HTMLElement): string | null {
  return container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row") ?? null;
}


it("Page↑ / Page↓ déplacent d'une page", async () => {
  const { view, user } = await openDisasm();

  await user.keyboard("{PageDown}");
  const afterPage = selectedAddress(view.container);
  expect(afterPage).not.toBe("0x5000");
  expect(Number.parseInt(afterPage!.slice(2), 16)).toBeGreaterThan(0x5000);

  await user.keyboard("{PageUp}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x5000"));
});







it("les raccourcis Ctrl+M et Alt+M ne font plus rien et ne sont pas interceptés", async () => {
  const { view } = await openDisasm();
  const before = selectedAddress(view.container);

  const ctrlM = new KeyboardEvent("keydown", { key: "m", ctrlKey: true, cancelable: true, bubbles: true });
  window.dispatchEvent(ctrlM);
  const altM = new KeyboardEvent("keydown", { key: "m", altKey: true, cancelable: true, bubbles: true });
  window.dispatchEvent(altM);

  // la touche n'est plus captée par la vue : le navigateur garde son comportement
  expect(ctrlM.defaultPrevented).toBe(false);
  expect(altM.defaultPrevented).toBe(false);
  expect(selectedAddress(view.container)).toBe(before);
});

it("affiche l'option « Show opcode bytes », désactivée par défaut", async () => {
  const { user } = await openDisasm();

  await user.click(screen.getByRole("button", { name: "More disassembly options" }));
  const toggle = screen.getByLabelText("Show opcode bytes") as HTMLInputElement;
  expect(toggle.checked).toBe(false);
  const dump = screen.getByLabelText("Disassembly");
  expect(dump.textContent).not.toContain("e8 00 00 00");

  await user.click(toggle);
  await waitFor(() => expect(screen.getByLabelText("Disassembly").textContent).toContain("e8 00 00 00"));
});

it("n'agit pas quand le focus est dans un champ de saisie", async () => {
  const { view, user } = await openDisasm();

  const filter = screen.getByLabelText("Filter functions") as HTMLInputElement;
  await user.click(filter);
  await user.type(filter, "x");
  await user.keyboard("{ArrowDown}");

  expect(screen.queryByLabelText("Xrefs")).toBeNull();
  expect(selectedAddress(view.container)).toBe("0x5000");
  expect(filter.value).toContain("x");
});


it("Entrée suit la cible d'un appel", async () => {
  const { view, user } = await openDisasm();

  await user.click(view.container.querySelector('[data-row="0x5014"] [data-token="asm.mnemonic"]') as HTMLElement);
  await user.keyboard("{Enter}");
  await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent("/function/0x1010")));
  expect(within(view.container).getByRole("button", { name: "ASM" })).toBeTruthy();
});

it("la croix ferme le panneau Xrefs et rend le focus à la vue", async () => {
  const { view, user } = await openDisasm();

  await user.keyboard("x");
  await screen.findByLabelText("Xrefs");
  const before = selectedAddress(view.container);

  await user.click(screen.getByRole("button", { name: "Close xrefs" }));
  await waitFor(() => expect(screen.queryByLabelText("Xrefs")).toBeNull());

  // le focus est revenu : ↓ déplace la sélection
  expect(document.activeElement).toBe(screen.getByLabelText("Disassembly"));
  await user.keyboard("{ArrowDown}");
  await waitFor(() => expect(selectedAddress(view.container)).not.toBe(before));
});

it("Échap dans un panneau le ferme et rend le focus à la vue", async () => {
  const { view, user } = await openDisasm();
  const before = selectedAddress(view.container);

  await user.keyboard("x");
  const panel = await screen.findByLabelText("Xrefs");
  await user.click(panel); // le focus est dans le panneau
  await user.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByLabelText("Xrefs")).toBeNull());

  expect(document.activeElement).toBe(screen.getByLabelText("Disassembly"));
  await user.keyboard("{ArrowDown}");
  await waitFor(() => expect(selectedAddress(view.container)).not.toBe(before));
});

it("la croix du panneau Xrefs porte le libellé et l'info-bulle attendus", async () => {
  const { user } = await openDisasm();

  await user.keyboard("x");
  await screen.findByLabelText("Xrefs");
  const closeXrefs = screen.getByRole("button", { name: "Close xrefs" });
  expect(closeXrefs.getAttribute("title")).toBe("Close (Esc)");
  expect(closeXrefs.textContent).toBe("×");

  await user.click(closeXrefs);
  await waitFor(() => expect(screen.queryByLabelText("Xrefs")).toBeNull());
});
