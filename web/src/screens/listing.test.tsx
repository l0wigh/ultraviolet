/**
 * B5 — listing linéaire et touches P/U/C/D/A.
 *
 * Le listing est ouvert par `G` sur une adresse hors fonction ; les touches
 * passent toutes par `POST /api/uv/command` (`runCommand`), jamais par une route
 * d'édition à part.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { commandForKey, dataCommand } from "../lib/command-keys";
import { escapeHtml, mergeLines, normalizeListingAddress } from "../components/LinearListing";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

const ghidraProject = {
  id: "g1",
  name: "revchall",
  size: 1000,
  sha256: "d".repeat(64),
  status: "ready" as const,
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

/** Ouvre le projet ghidra et l'onglet Disassembly (le champ `G` y vit). */
async function openDisasm() {
  const service = new FakeService({
    projects: [ghidraProject],
    functionCount: 2,
    // adresse mappée mais hors de toute fonction : cas du listing linéaire
    resolveTo: { "0x10017c0": { kind: "data", address: "0x10017c0" } },
  }).install();
  fake = service;
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy());
  return { service, view, user };
}

it("G sur une adresse hors fonction ouvre le Listing dans un volet, la vue ASM reste", async () => {
  const { view, user } = await openDisasm();
  // `G` ouvre le champ, puis on saisit une adresse inconnue de la fonction
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "0x10017c0{Enter}");

  await waitFor(() => expect(view.container.querySelector('[data-pane="listing"]')).toBeTruthy());
  expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy();
  // volet à côté de la vue : le désassemblage n'est pas remplacé
  expect(view.container.querySelector("[data-listing-pane]")).toBeTruthy();
  expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy();
});

it("P sur la première ligne du listing envoie « p 0x… »", async () => {
  const { service, view, user } = await openDisasm();
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "0x10017c0{Enter}");
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy());

  await user.keyboard("p");

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/command");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toEqual({ line: "p 0x10017c0", mode: "uv" });
  });
});

it("une réponse navigate ouvre la fonction", async () => {
  const { view, user } = await openDisasm();
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "0x10017c0{Enter}");
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy());

  await user.keyboard("p");

  // `navigate` = /function/0x10017c0:Code_x86_64 → la vue C s'ouvre
  await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy());
});

it("U en début de fonction envoie delfunc", async () => {
  const { service, view, user } = await openDisasm();
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "0x10017c0{Enter}");
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy());

  await user.keyboard("u");

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/command");
    expect(JSON.parse(String(call!.body)).line).toBe("delfunc 0x10017c0");
  });
});

it("une touche pressée dans un champ n'envoie aucune commande", async () => {
  const { service, view, user } = await openDisasm();
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.type(field, "p");
  await user.keyboard("u");
  await user.keyboard("a");

  expect(service.calls.filter((call) => call.url === "/api/uv/command")).toHaveLength(0);
  expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy();
});

it("un 422 affiche le message du service sans bloquer", async () => {
  const { service, view, user } = await openDisasm();
  service.nextCommandError = {
    status: 422,
    code: "unsupported-for-engine",
    message: "Not implemented for the ghidra engine in this block.",
  };
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "0x10017c0{Enter}");
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy());

  await user.keyboard("c");

  await waitFor(() =>
    expect(view.container.querySelector("[data-command-notice]")?.textContent).toBe(
      "Not implemented for the ghidra engine in this block.",
    ),
  );
  // la vue reste utilisable : le listing est toujours là
  expect(view.container.querySelector('[data-pane="listing"]')).toBeTruthy();
});

it("deux P pendant une requête différée ne produisent qu'un seul POST", async () => {
  const { service, view, user } = await openDisasm();
  service.deferCommands = true;
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "0x10017c0{Enter}");
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy());

  await user.keyboard("p");
  await user.keyboard("p");

  await waitFor(() =>
    expect(service.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/command")).toHaveLength(1),
  );
  // « Running… » vit dans la barre de commandes (B6), plus dans l'en-tête
  await waitFor(() =>
    expect((document.querySelector("[data-command-bar]") as HTMLElement).textContent).toContain("Running…"),
  );

  service.releaseCommands();
  await waitFor(() =>
    expect((document.querySelector("[data-command-bar]") as HTMLElement).textContent).not.toContain("Running…"),
  );
  expect(service.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/command")).toHaveLength(1);
});

/* --- helpers purs, sans DOM ------------------------------------------------ */

it("commandForKey couvre P/U/C/A et D passe par l'éditeur", () => {
  expect(commandForKey("p", { address: "0x10017c0" })).toBe("p 0x10017c0");
  expect(commandForKey("u", { address: "0x10017c0" })).toBe("u 0x10017c0");
  expect(commandForKey("u", { address: "0x10017c0", functionStart: true })).toBe("delfunc 0x10017c0");
  expect(commandForKey("c", { address: "0x10" })).toBe("c 0x10");
  expect(commandForKey("a", { address: "0x10" })).toBe("a 0x10");
  expect(commandForKey("d", { address: "0x10" })).toBeNull();
  expect(dataCommand("0x10", "char[32]")).toBe("d 0x10 char[32]");
  expect(dataCommand("0x10", "   ")).toBeNull();
});

it("le listing normalise les adresses, fusionne les pages et échappe le texte", () => {
  expect(normalizeListingAddress("10017C0")).toBe("0x10017c0");
  expect(normalizeListingAddress("0x10017c0")).toBe("0x10017c0");
  const line = (address: string) => ({ address, section: ".text", bytes: "", disasm: "", function: null, kind: "code" as const });
  expect(mergeLines([line("0x10"), line("0x20")], [line("0x20"), line("0x30")]).map((entry) => entry.address)).toEqual([
    "0x10",
    "0x20",
    "0x30",
  ]);
  expect(escapeHtml("<script>alert('x')</script>")).toBe("&lt;script&gt;alert('x')&lt;/script&gt;");
});

/* ------------------------------------------------------------------------- *
 * Régression : la fonction affichée disparaît (undo / delfunc) — pas d'écran
 * noir, on bascule sur le listing linéaire à son adresse.
 * ------------------------------------------------------------------------- */

/** Ouvre le projet, crée une fonction avec `p`, revient dessus dans la barre. */
async function createAndShow(address = "0x10017c0") {
  const { service, view, user } = await openDisasm();
  fireEvent.keyDown(window, { key: ":" });
  const input = (await screen.findByLabelText("Command line")) as HTMLInputElement;
  await user.type(input, `p ${address}{Enter}`);
  // la fonction créée s'ouvre (navigate)
  await waitFor(() => expect(window.location.hash).toContain("0x10017c0"));
  return { service, view, user, address };
}

/** Envoie une ligne dans la barre de commandes. */
async function barCommand(user: ReturnType<typeof userEvent.setup>, line: string) {
  const input = (await screen.findByLabelText("Command line")) as HTMLInputElement;
  await user.click(input);
  await user.type(input, `${line}{Enter}`);
}

it("undo de la fonction affichée : pas d'écran noir, le listing s'ouvre à son adresse", async () => {
  const { view, user } = await createAndShow();

  await barCommand(user, "undo");

  // l'application reste vivante : la barre de commandes est toujours là
  await waitFor(() => expect(document.querySelector("[data-command-bar]")).toBeTruthy());
  await waitFor(() => expect(view.container.querySelector('[data-pane="listing"]')).toBeTruthy());
  expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy();
});

it("delfunc sur la fonction affichée : même repli sur le listing", async () => {
  const { view, user } = await createAndShow("0x10017c0");

  await barCommand(user, "delfunc 0x10017c0");

  await waitFor(() => expect(view.container.querySelector('[data-pane="listing"]')).toBeTruthy());
  await waitFor(() => expect(document.querySelector("[data-command-bar]")).toBeTruthy());
  expect(view.container.textContent ?? "").not.toContain("Something went wrong");
});

it("undo ghidra structurel (sans undo/redo/epoch) ne casse pas l'écran", async () => {
  const { service, view, user } = await createAndShow();
  // forme réelle du service ghidra : {action:"restore", value:"code", code:null, canUndo, canRedo}
  service.structuralUndo = true;

  await barCommand(user, "undo");

  // rien n'a planté : la coquille de l'application est toujours là
  await waitFor(() => expect(document.querySelector("[data-command-bar]")).toBeTruthy());
  expect(document.querySelector("[data-error-boundary]")).toBeNull();
  expect((view.container.textContent ?? "").length).toBeGreaterThan(50);
  // et le repli sur le listing fonctionne malgré la forme inattendue
  await waitFor(() => expect(view.container.querySelector('[data-pane="listing"]')).toBeTruthy());
});

it("la barre de la vue n'affiche jamais un identifiant interne (/function/…)", async () => {
  const { service, view, user } = await openDisasm();
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "0x10017c0{Enter}");
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy());

  // le service répond comme `goto` : l'id de la vue dans `output`
  service.nextCommandOutput = "/function/0x10017c0:Code_x86_64";
  service.nextCommandEffects = { reload: false, functionsChanged: false, navigate: null };
  await user.keyboard("c");
  await waitFor(() => expect(service.calls.some((call) => call.url === "/api/uv/command")).toBe(true));
  await new Promise((resolve) => setTimeout(resolve, 100));

  // barre de la vue = la rangée qui porte les onglets et le bouton Split
  const toolbar = screen.getByRole("button", { name: "Split" }).parentElement as HTMLElement;
  const leaks = [...toolbar.querySelectorAll<HTMLElement>("*")]
    .filter((element) => element.children.length === 0)
    .map((element) => (element.textContent ?? "").trim())
    .filter((text) => /^\/(function|address|type|rz-var)\//.test(text));
  expect(leaks).toEqual([]);
});
