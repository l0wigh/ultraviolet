/**
 * Corrections relevées après P4 :
 *  1. `g <adresse>` vers une instruction **au milieu** d'une fonction doit ouvrir
 *     le désassemblage de cette fonction, défiler jusqu'à l'instruction et la
 *     sélectionner (Ghidra et rev.ng) ; le début de fonction ouvre toujours le C.
 *  2. rev.ng : la ligne patchée est marquée dans le désassemblage de la fonction.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";
import type { Patch } from "../api/types";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

const project = (engine: "ghidra" | "rizin" | "revng") => ({
  id: "p1",
  name: "revchall",
  size: 4096,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
});

const patch: Patch = {
  id: "p_000000000001",
  address: "0x1004",
  offset: 4,
  original: "0f85",
  patched: "0f84",
  kind: "invert",
  source: "invert",
  at: "2026-01-01T10:00:00.000Z",
};

async function openProject(
  engine: "ghidra" | "revng" = "revng",
  patches: Patch[] = [],
  resolveTo: Record<string, { function?: string; address?: string; kind?: "function" | "instruction" | "data" | "none" }> = {},
) {
  const service = new FakeService({ projects: [project(engine)], functionCount: 2, patches, resolveTo }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  return { service, view, user };
}

/** Saisit `g <adresse>` dans le champ de saut de la vue courante. */
async function goto(user: ReturnType<typeof userEvent.setup>, address: string) {
  // la vue doit être montée, et aucun champ ne doit avoir le clavier : `g` est
  // ignoré tant qu'un éditeur est actif (`focusIsEditable`)
  await waitFor(() => expect(document.querySelector('[data-pane="asm"], [data-pane="c"]')).toBeTruthy());
  (document.activeElement as HTMLElement | null)?.blur?.();
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, `${address}{Enter}`);
}

it("rev.ng : g sur une instruction au milieu de la fonction la sélectionne et la centre", async () => {
  // le désassemblage rev.ng simulé vit à 0x5004 : le service y résout une instruction
  const { view, user } = await openProject(
    "revng",
    [],
    { "0x5004": { kind: "instruction", function: "/function/0x1000:Code_x86_64", address: "0x5004" } },
  );
  // chez rev.ng le champ de saut vit dans la vue Disassembly
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  await waitFor(() => expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy());
  const calls: unknown[] = [];
  const original = Element.prototype.scrollIntoView;
  Element.prototype.scrollIntoView = function scrollIntoView(this: Element, options?: unknown) {
    calls.push({ element: this, options });
  };
  try {
    await goto(user, "0x5004");
    await waitFor(() => expect(view.container.querySelector('[data-row="0x5004"][data-selected="true"]')).toBeTruthy());
  } finally {
    Element.prototype.scrollIntoView = original;
  }
  // l'onglet Disassembly est actif et l'instruction est centrée
  expect(screen.getByRole("button", { name: "Disassembly" }).getAttribute("aria-pressed")).toBe("true");

  const centred = calls.find(
    (call) =>
      (call as { element: HTMLElement }).element.getAttribute?.("data-row") === "0x5004" &&
      (call as { options?: { block?: string } }).options?.block === "center",
  );
  expect(centred).toBeTruthy();
});

it("ghidra : g sur une instruction au milieu de la fonction ouvre le désassemblage", async () => {
  const { view, user } = await openProject("ghidra");
  await goto(user, "0x1004");
  await waitFor(() => expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy());
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1004"][data-selected="true"]')).toBeTruthy());
});

it("g sur le début de la fonction ouvre toujours le C", async () => {
  const { view, user } = await openProject("ghidra");
  await goto(user, "0x1000");
  await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy());
  expect(screen.getByRole("button", { name: "C" }).getAttribute("aria-pressed")).toBe("true");
});

it("rev.ng : la ligne patchée est marquée dans le désassemblage de la fonction", async () => {
  // le désassemblage rev.ng simulé vit à 0x5000… : le patch vise une de ces lignes
  const { view, user } = await openProject("revng", [{ ...patch, address: "0x5004", offset: 0x5004 }]);
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  const marked = await waitFor(() => {
    const element = view.container.querySelector('[data-row="0x5004"][data-uv-patched="true"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  expect(marked.className).toContain("uv-patched");
  expect(marked.getAttribute("title")).toBe("patched: 0f85 → 0f84");
});

/* --- `goto` depuis la barre de commandes : effects.navigateAddress -------- */

/** `g <adresse>` tapé dans la barre de commandes (cas principal de Thomas). */
async function barGoto(user: ReturnType<typeof userEvent.setup>, line: string) {
  fireEvent.keyDown(window, { key: ":" });
  const input = (await screen.findByLabelText("Command line")) as HTMLInputElement;
  await user.type(input, `${line}{Enter}`);
}

it("barre de commandes : navigateAddress sélectionne l'instruction dans le désassemblage", async () => {
  const service = new FakeService({
    projects: [project("ghidra")],
    functionCount: 2,
    // l'instruction existe réellement dans le désassemblage simulé
    disasmExtra: [{ address: "0x1001846", mnemonic: "jne" }],
  }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());

  // réponse de `/command` telle que le service la renverra
  service.nextCommandEffects = {
    reload: false,
    functionsChanged: false,
    navigate: "/function/0x1000:Code_x86_64",
    navigateAddress: "0x1001846",
  };
  await barGoto(user, "g 0x1001846");

  await waitFor(() => expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy());
  await waitFor(() =>
    expect(view.container.querySelector('[data-row="0x1001846"][data-selected="true"]')).toBeTruthy(),
  );
  expect(screen.getByRole("button", { name: "Disassembly" }).getAttribute("aria-pressed")).toBe("true");
});

it("barre de commandes : sans navigateAddress, le comportement d'avant est conservé", async () => {
  const { service, view, user } = await openProject("ghidra");
  // service plus ancien : `effects` sans navigateAddress
  service.nextCommandEffects = {
    reload: false,
    functionsChanged: false,
    navigate: "/function/0x1000:Code_x86_64",
  };
  await barGoto(user, "g 0x1000");

  await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy());
});

/* --- `g` vers une instruction d'une AUTRE fonction ------------------------ */

it("ghidra : g vers une instruction d'une autre fonction l'ouvre et la sélectionne", async () => {
  const service = new FakeService({
    projects: [project("ghidra")],
    functionCount: 2,
    disasmExtra: [{ address: "0x1001846", mnemonic: "jne" }],
  }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());

  await barGoto(user, "g 0x1001846");
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"][data-selected="true"]')).toBeTruthy());
});

it("rev.ng : g vers une instruction d'une autre fonction bascule sur son désassemblage", async () => {
  const { view, user } = await openProject(
    "revng",
    [],
    {
      "0x5010": { kind: "instruction", function: "/function/0x1010:Code_x86_64", address: "0x5010" },
    },
  );
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  await waitFor(() => expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy());

  await goto(user, "0x5010");

  // la fonction visée est ouverte (hash) et l'instruction est sélectionnée
  await waitFor(() => expect(window.location.hash).toContain("0x1010"));
  await waitFor(() =>
    expect(view.container.querySelector('[data-row="0x5010"][data-selected="true"]')).toBeTruthy(),
  );
});

/* --- Focus après un `g`/`goto` qui sélectionne une instruction ------------ */

it("goto vers le Listing : le focus passe à la vue, la ligne est sélectionnée", async () => {
  const service = new FakeService({ projects: [project("ghidra")], functionCount: 2 }).install();
  // listing asynchrone : la vue se remplit après le retour du goto
  service.linearDelayMs = 150;
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());

  // `goto` sur une adresse hors fonction : `navigate` = /address/…, plus l'adresse
  service.nextCommandEffects = {
    reload: false,
    functionsChanged: false,
    navigate: "/address/0x1001846",
    navigateAddress: "0x1001846",
  };
  fireEvent.keyDown(window, { key: ":" });
  const input = (await screen.findByLabelText("Command line")) as HTMLInputElement;
  await user.type(input, "g 0x1001846{Enter}");

  const pane = await waitFor(() => {
    const element = view.container.querySelector('[data-pane="listing"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  await waitFor(() => expect(document.activeElement).toBe(pane));
  // la vue est chargée : des lignes sont rendues (listing asynchrone)
  await waitFor(() => expect(pane.querySelectorAll("[data-linear-row]").length).toBeGreaterThan(0));
});

it("une commande sans navigateAddress laisse le focus dans la barre", async () => {
  const service = new FakeService({ projects: [project("rizin")], functionCount: 2 }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(document.querySelector(".ptml")).toBeTruthy());

  fireEvent.keyDown(window, { key: ":" });
  const input = (await screen.findByLabelText("Command line")) as HTMLInputElement;
  // `afn` : mutation rizin, aucun navigateAddress dans la réponse
  await user.type(input, "afn foo @ 0x1000{Enter}");

  await waitFor(() =>
    expect(screen.getByLabelText("Command line")).toBeTruthy(),
  );
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Command line")));
});

it("goto vers le Listing sans navigateAddress : la vue garde le focus après le retour de la commande", async () => {
  const service = new FakeService({ projects: [project("rizin")], functionCount: 2 }).install();
  // le service réel d'avant : `goto` vers une adresse, sans champ navigateAddress
  service.nextCommandEffects = {
    reload: false,
    functionsChanged: false,
    navigate: "/address/0x1001846",
  };
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());

  fireEvent.keyDown(window, { key: ":" });
  const input = (await screen.findByLabelText("Command line")) as HTMLInputElement;
  await user.type(input, "g 0x1001846{Enter}");

  const pane = await waitFor(() => {
    const element = view.container.querySelector('[data-pane="listing"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  // la barre ne reprend pas le focus : le Listing l'a pris, il le garde
  await waitFor(() => expect(document.activeElement).toBe(pane));
  // et il le garde encore après l'arrivée des lignes
  await waitFor(() => expect(pane.querySelectorAll("[data-linear-row]").length).toBeGreaterThan(0));
  expect(document.activeElement).toBe(pane);
});
