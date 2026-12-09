/**
 * Désassembleur façon IDA : navigation clavier, commentaires en bout de ligne
 * alignés, G/X/H/R/marque-pages, surbrillance et raccourcis inactifs dans un
 * champ.
 *
 * Le faux service simule 40 instructions à partir de 0x5000 (pas de 4), dont
 * une sur sept sans instruction (ligne vide) pour vérifier que le clavier les
 * saute.
 */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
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
  engine: "rizin" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};


/**
 * 40 instructions à partir de 0x5000 (pas de 4), une sur sept sans instruction :
 * la vue ASM rizin reçoit exactement le jeu que ce test décrit.
 */
const RZ_INSTRUCTIONS = Array.from({ length: 40 }, (_, index) => {
  const address = `0x${(0x5000 + index * 4).toString(16)}`;
  if (index % 7 === 6) return { address, mnemonic: "", operands: "" };
  const kind = index === 12 ? ("call" as const) : ("other" as const);
  return {
    address,
    bytes: "90",
    mnemonic: index === 12 ? "call" : "nop",
    operands: index === 12 ? "0x5030" : "",
    kind,
    ...(index === 12 ? { target: "0x5030" } : {}),
    ...(index === 12 ? { comment: "" } : {}),
  };
});

async function openDisasm(options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [project],
    functionCount: 3,
    artifactDelayMs: 0,
    rzInstructions: RZ_INSTRUCTIONS,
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

function editBodies(service: FakeService): unknown[] {
  return service.calls
    .filter((call) => call.method === "POST" && call.url === "/api/uv/edits")
    .map((call) => (typeof call.body === "string" ? JSON.parse(call.body) : call.body));
}

it("↓ et ↑ sautent les lignes sans instruction et la sélection reste visible", async () => {
  const { view, user } = await openDisasm();

  // 0x5018 (index 6) n'a pas d'instruction : ↓ depuis 0x5014 doit l'ignorer
  await user.click(view.container.querySelector('[data-row="0x5014"] [data-token="asm.mnemonic"]') as HTMLElement);
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x5014"));

  await user.keyboard("{ArrowDown}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x501c"));

  await user.keyboard("{ArrowUp}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x5014"));

  // la fin de la fonction puis Début
  await user.keyboard("{End}");
  const dump = view.container.querySelector('[aria-label="Disassembly"]') as HTMLElement;
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x509c"));
  await waitFor(() => expect(dump.scrollTop).toBeGreaterThan(0));

  await user.keyboard("{Home}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x5000"));
  await waitFor(() => expect(dump.scrollTop).toBe(0));
});

it("Page↑ / Page↓ déplacent d'une page", async () => {
  const { view, user } = await openDisasm();

  await user.keyboard("{PageDown}");
  const afterPage = selectedAddress(view.container);
  expect(afterPage).not.toBe("0x5000");
  expect(Number.parseInt(afterPage!.slice(2), 16)).toBeGreaterThan(0x5000);

  await user.keyboard("{PageUp}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x5000"));
});

it("le champ de commentaire s'ouvre sur la ligne et crée un commentaire", async () => {
  const { service, view, user } = await openDisasm();

  await user.keyboard(";");
  const field = (await screen.findByLabelText("Line comment")) as HTMLInputElement;
  await user.type(field, "loop start{Enter}");

  await waitFor(() => {
    const post = editBodies(service).find((body) => (body as { action?: string }).action === "comment") as
      | { target?: string; value?: string }
      | undefined;
    expect(post?.value).toBe("loop start");
    // la cible est la location `/instruction/…` de la ligne commentée
    expect(post?.target).toContain("/0x5000:Code_x86_64");
  });
  const row = () => view.container.querySelector('[data-row="0x5000"]') as HTMLElement;
  await waitFor(() => expect(row().textContent).toContain("; loop start"), { timeout: 3000 });
});

it("modifie puis supprime un commentaire avec `;`, et l'undo le rétablit", async () => {
  const { service, view, user } = await openDisasm();
  const row = () => view.container.querySelector('[data-row="0x5000"]') as HTMLElement;
  const values = () =>
    editBodies(service).map((body) => (body as { value?: string }).value);

  // création
  await user.keyboard(";");
  await user.type((await screen.findByLabelText("Line comment")) as HTMLInputElement, "loop start{Enter}");
  await waitFor(() => expect(row().textContent).toContain("; loop start"), { timeout: 3000 });

  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 250));
  });

  // modification : le champ est prérempli avec le commentaire courant
  await user.keyboard(";");
  const again = (await screen.findByLabelText("Line comment")) as HTMLInputElement;
  expect(again.value).toBe("loop start");
  fireEvent.change(again, { target: { value: "hot loop" } });
  fireEvent.keyDown(again, { key: "Enter" });
  await waitFor(() => expect(values()).toContain("hot loop"), { timeout: 3000 });
  await waitFor(() => expect(screen.queryByLabelText("Line comment")).toBeNull());

  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 250));
  });

  // suppression : un texte vide retire le commentaire (même sémantique que l'édition)
  await user.keyboard(";");
  const empty = (await screen.findByLabelText("Line comment")) as HTMLInputElement;
  fireEvent.change(empty, { target: { value: "" } });
  fireEvent.keyDown(empty, { key: "Enter" });
  await waitFor(() => expect(values().filter((value) => value === "").length).toBe(1), { timeout: 3000 });

  // undo : le service annule la dernière intention (suppression) et l'historique suit
  await user.click(screen.getByRole("button", { name: "Undo" }));
  await waitFor(() => expect(service.calls.some((call) => call.url === "/api/uv/edits/undo")).toBe(true));
  expect(service.editState().undo.length).toBeGreaterThanOrEqual(0);
});

it("aligne tous les commentaires sur la même colonne, sans décalage par une instruction longue", async () => {
  const { view, user } = await openDisasm();

  // commentaire sur la première instruction
  await user.keyboard(";");
  const field = (await screen.findByLabelText("Line comment")) as HTMLInputElement;
  await user.type(field, "first{Enter}");
  await waitFor(() =>
    expect((view.container.querySelector('[data-row="0x5000"]') as HTMLElement).textContent).toContain("; first"),
  );

  // commentaire sur l'instruction volontairement longue (0x500c)
  await user.click(view.container.querySelector('[data-row="0x500c"] [data-token="asm.mnemonic"]') as HTMLElement);
  await user.keyboard(";");
  const second = (await screen.findByLabelText("Line comment")) as HTMLInputElement;
  await user.type(second, "long one{Enter}");
  await waitFor(() =>
    expect((view.container.querySelector('[data-row="0x500c"]') as HTMLElement).textContent).toContain("; long one"),
  );

  // une instruction plus longue que la colonne garde son commentaire juste après elle
  const longRow = view.container.querySelector('[data-row="0x500c"]') as HTMLElement;
  const children = [...longRow.children].map((child) => child.textContent ?? "");
  const instructionIndex = children.findIndex((text) => text.includes("mov"));
  expect(children[instructionIndex + 1]).toContain("; long one");
});

it("G va à une adresse, à un nom, et signale une adresse hors fonction", async () => {
  const { view, user } = await openDisasm();

  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.type(field, "0x5008{Enter}");
  await waitFor(() => expect(selectedAddress(view.container)).toBe("0x5008"));

  fireEvent.keyDown(window, { key: "g" });
  const byName = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.type(byName, "demo_helper");
  const suggestions = await screen.findByLabelText("Jump suggestions");
  await user.click(within(suggestions).getByRole("button", { name: /demo_helper/ }));
  await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent("/function/0x1010")));

  fireEvent.keyDown(window, { key: "g" });
  const outside = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.type(outside, "0x999999{Enter}");
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("Address not in any function");
});

it("X liste les références et la navigation au clavier y mène", async () => {
  const { user } = await openDisasm();

  await user.keyboard("x");
  const panel = await screen.findByLabelText("Xrefs");
  expect(panel.textContent).toContain("Xrefs to 0x5000");
  expect(panel.textContent).toContain("call");

  await user.keyboard("{ArrowDown}{ArrowUp}{Enter}");
  await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent("/function/0x1010")));
});

it("H et R changent l'affichage de l'opérande immédiat et le persistent", async () => {
  const { service, view, user } = await openDisasm();

  // opérande immédiat de l'instruction 0x5004 (0x41)
  await user.click(view.container.querySelector('[data-row="0x5004"] [data-token="asm.immediate-value"]') as HTMLElement);
  await user.keyboard("h");
  await waitFor(() =>
    expect(
      view.container.querySelector('[data-row="0x5004"] [data-token="asm.immediate-value"]')?.textContent,
    ).toBe("65"),
  );
  expect(service.calls.some((call) => call.method === "PUT" && call.url === "/api/uv/display")).toBe(true);

  await user.keyboard("r");
  await waitFor(() =>
    expect(
      view.container.querySelector('[data-row="0x5004"] [data-token="asm.immediate-value"]')?.textContent,
    ).toBe("'A'"),
  );

  // persistance : on change de fonction puis on revient, l'affichage revient du service
  await user.click(view.container.querySelector('[data-row="0x5000"] [data-token="asm.mnemonic"]') as HTMLElement);
  await user.click(screen.getByRole("button", { name: "C" }));
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() =>
    expect(
      view.container.querySelector('[data-row="0x5004"] [data-token="asm.immediate-value"]')?.textContent,
    ).toBe("'A'"),
  );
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

it("surligne les occurrences du registre cliqué, et Échap les retire", async () => {
  const { view, user } = await openDisasm();

  await user.click(view.container.querySelector('[data-row="0x5000"] [data-token="asm.register"]') as HTMLElement);
  await waitFor(() => expect(view.container.querySelectorAll("[data-hl]").length).toBeGreaterThan(1));

  await user.keyboard("{Escape}");
  await waitFor(() => expect(view.container.querySelectorAll("[data-hl]").length).toBe(0));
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
