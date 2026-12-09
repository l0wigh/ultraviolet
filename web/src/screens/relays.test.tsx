/**
 * Relais PLT (`relayOf`) : masqués par défaut dans Functions et Names, la case
 * « Show PLT stubs » les affiche (grisés + « → import »), un relais renommé
 * reste toujours visible, et le compteur de l'onglet suit ce qui est affiché.
 */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const project = {
  id: "p1",
  name: "ls",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
  // la case « Show PLT stubs » n'est proposée que hors Rizin (Ghidra)
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

const RELAYS = [
  { address: "0x6000", name: "strlen_2", relayOf: "/dynamic-function/strlen" },
  { address: "0x6010", name: "sv_strlen", relayOf: "/dynamic-function/strlen", renamed: true },
];

async function open(options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [project],
    functionCount: 3,
    artifactDelayMs: 0,
    relays: RELAYS,
    ...options,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  return { service: fake, view, user };
}

function tab(name: string): HTMLElement {
  return screen.getByRole("button", { name: new RegExp(`^${name}`, "i") });
}

it("masque les relais PLT dans Functions et Names, sauf s'ils sont renommés", async () => {
  const { user } = await open();

  // Functions : « strlen_2 » est masqué, « sv_strlen » (renommé) reste visible
  const functions = await screen.findByLabelText("Function list");
  await waitFor(() => expect(functions.textContent).toContain("demo_entry"));
  expect(functions.textContent).not.toContain("strlen_2");
  expect(functions.textContent).toContain("sv_strlen");

  // compteur = ce qui est affiché (3 fonctions + 1 relais renommé)
  expect(tab("functions").textContent).toContain("4");

  await user.click(tab("names"));
  const names = await screen.findByLabelText("Name list");
  await waitFor(() => expect(names.textContent).toContain("demo_entry"));
  expect(names.textContent).not.toContain("strlen_2");
  expect(names.textContent).toContain("sv_strlen");
});

it("la case « Show PLT stubs » affiche les relais, grisés et suivis de l'import", async () => {
  const { user } = await open();
  const functions = await screen.findByLabelText("Function list");
  await waitFor(() => expect(functions.textContent).toContain("demo_entry"));

  await user.click(screen.getByLabelText("Show PLT stubs"));

  await waitFor(() => expect(screen.getByLabelText("Function list").textContent).toContain("strlen_2"));
  const list = screen.getByLabelText("Function list");
  expect(list.textContent).toContain("→ strlen (import)");
  // grisé
  expect(within(list).getByText("strlen_2").className).toContain("text-dim-fog");
  // le compteur suit
  expect(tab("functions").textContent).toContain("5");
});

it("mémorise la case et l'applique à l'onglet Names", async () => {
  const { user } = await open();
  await screen.findByLabelText("Function list");

  await user.click(screen.getByLabelText("Show PLT stubs"));
  expect(window.localStorage.getItem("ultraviolet.showPltStubs")).toBe("1");

  await user.click(tab("names"));
  const names = await screen.findByLabelText("Name list");
  await waitFor(() => expect(names.textContent).toContain("strlen_2"));
  expect(names.textContent).toContain("→ strlen (import)");
  expect(tab("names").textContent).toContain("6");
});

it("un relais renommé reste visible même avec la case décochée", async () => {
  const { user } = await open();

  const functions = await screen.findByLabelText("Function list");
  await waitFor(() => expect(functions.textContent).toContain("sv_strlen"));
  expect(screen.getByLabelText("Show PLT stubs")).toHaveProperty("checked", false);

  // visible, mais pas grisé : ce n'est pas un stub par défaut
  expect(within(functions).getByText("sv_strlen").className).not.toContain("text-dim-fog");

  await user.click(tab("names"));
  const names = await screen.findByLabelText("Name list");
  await waitFor(() => expect(names.textContent).toContain("sv_strlen"));
});

it("la case ne s'affiche pas dans les autres onglets", async () => {
  const { user } = await open();
  await screen.findByLabelText("Function list");

  await user.click(tab("imports"));
  await waitFor(() => expect(screen.getByLabelText("Import list")).toBeTruthy());
  expect(screen.queryByLabelText("Show PLT stubs")).toBeNull();

  await user.click(tab("segments"));
  await waitFor(() => expect(screen.getByLabelText("Segment list")).toBeTruthy());
  expect(screen.queryByLabelText("Show PLT stubs")).toBeNull();
});
