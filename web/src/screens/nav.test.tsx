/**
 * Navigation : fenêtre Calls (Callers/Callees, sites d'appel, arbre), onglets
 * Names / Exports / Segments, clavier, fermeture et focus.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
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
  fake = new FakeService({ projects: [project], functionCount: 3, artifactDelayMs: 0,
    codeInstructions: CODE_DISASM_FIXTURE, ...options }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-row="0x5000"]')).toBeTruthy(), { timeout: 5000 });
  return { service: fake, view, user };
}

const selected = (container: HTMLElement) =>
  container.querySelector('[data-row][data-selected="true"]')?.getAttribute("data-row") ?? null;

it("Ctrl+X ouvre la fenêtre Calls sur les appelés", async () => {
  const { user } = await openDisasm();

  await user.keyboard("{Control>}x{/Control}");
  const panel = await screen.findByLabelText("Calls");
  expect(within(panel).getByRole("button", { name: "Callees" }).getAttribute("aria-pressed")).toBe("true");
  await waitFor(() => expect(within(panel).getByText("demo_helper")).toBeTruthy());
  expect(within(panel).getByText("strlen")).toBeTruthy();
});

it("déplie les sites d'appel et saute à l'instruction exacte", async () => {
  const { view, user } = await openDisasm();

  await user.keyboard("{Control>}x{/Control}");
  const panel = await screen.findByLabelText("Calls");
  await waitFor(() => expect(within(panel).getByText("demo_helper")).toBeTruthy());

  await user.click(within(panel).getByRole("button", { name: /Expand demo_helper/ }));
  const site = await within(panel).findByText("0x5014");
  await user.click(site);

  await waitFor(() => expect(selected(view.container)).toBe("0x5014"));
});

it("navigue dans Calls au clavier et suit la fonction", async () => {
  const { user } = await openDisasm();

  await user.keyboard("{Control>}x{/Control}");
  const panel = await screen.findByLabelText("Calls");
  await waitFor(() => expect(within(panel).getByText("demo_helper")).toBeTruthy());

  await user.keyboard("{ArrowDown}{ArrowUp}{Enter}");
  await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent("/function/0x1010")));
});

it("affiche l'arbre d'appels, plie et déplie, et marque les cycles", async () => {
  const { user } = await openDisasm();

  await user.keyboard("{Control>}x{/Control}");
  const panel = await screen.findByLabelText("Calls");
  await waitFor(() => expect(within(panel).getByText("demo_helper")).toBeTruthy());

  await user.click(within(panel).getByRole("button", { name: "Tree" }));
  await user.click(within(panel).getByRole("button", { name: "Tree depth 3" }));

  await waitFor(() => expect(panel.textContent).toContain("↻"));
  const rowsBefore = panel.querySelectorAll("[data-calls-row]").length;
  expect(rowsBefore).toBeGreaterThan(1);

  // ← replie le nœud courant (racine), → le déplie
  await user.keyboard("{ArrowLeft}");
  await waitFor(() => expect(panel.querySelectorAll("[data-calls-row]").length).toBeLessThan(rowsBefore));
  await user.keyboard("{ArrowRight}");
  await waitFor(() => expect(panel.querySelectorAll("[data-calls-row]").length).toBe(rowsBefore));
});

it("la carte Calls : un seul sélecteur Callers/Callees/Tree, pleine largeur, titre sans majuscules espacées", async () => {
  const { user } = await openDisasm();

  await user.keyboard("{Control>}x{/Control}");
  const panel = await screen.findByLabelText("Calls");
  await waitFor(() => expect(within(panel).getByText("demo_helper")).toBeTruthy());

  // un seul groupe segmenté pour la vue : trois segments, dont Tree (plus de bouton bordé à part)
  const view = within(panel).getByRole("group", { name: "Calls view" });
  expect(within(view).getAllByRole("button").map((b) => b.textContent)).toEqual(["Callers", "Callees", "Tree"]);
  expect(within(panel).queryByRole("group", { name: "Calls direction" })).toBeNull();
  // la profondeur n'apparaît qu'en mode Tree
  expect(within(panel).queryByRole("group", { name: "Tree depth" })).toBeNull();
  await user.click(within(view).getByRole("button", { name: "Tree" }));
  expect(within(panel).getByRole("group", { name: "Tree depth" })).toBeTruthy();
  expect(within(view).getByRole("button", { name: "Tree" }).getAttribute("aria-pressed")).toBe("true");
  expect(within(view).getByRole("button", { name: "Callees" }).getAttribute("aria-pressed")).toBe("false");

  // largeur : suit l'îlot, plus de colonne fixe de 340 px
  expect(panel.className).toContain("w-full");
  expect(panel.className).not.toContain("340px");
  // en-tête d'îlot standard, titre en casse normale (ni uppercase ni tracking)
  const head = panel.querySelector("[data-island-head]") as HTMLElement;
  expect(head.className).toContain("uv-island-head");
  expect(head.textContent).toContain("Calls");
  expect(panel.innerHTML).not.toMatch(/uppercase|tracking-\[/);
});

it("la carte Calls : l'état vide est structuré (titre + aide)", async () => {
  const { user } = await openDisasm({ index: { xrefs: { "/function/0x1000:Code_x86_64": [] } } });

  await user.keyboard("{Control>}x{/Control}");
  const panel = await screen.findByLabelText("Calls");
  await user.click(within(panel).getByRole("button", { name: "Callers" }));
  await waitFor(() => expect(within(panel).getByText(/No (caller|callee) found/)).toBeTruthy());
  expect(within(panel).getByText(/Nothing in this binary calls|does not call anything/)).toBeTruthy();
});

it("Ctrl+X n'agit pas quand le focus est dans un champ", async () => {
  const { user } = await openDisasm();

  const filter = screen.getByLabelText("Filter functions") as HTMLInputElement;
  await user.click(filter);
  await user.keyboard("{Control>}x{/Control}");

  expect(screen.queryByLabelText("Calls")).toBeNull();
  expect(filter.value).toBe("");
});

it("l'onglet Names filtre, trie et met en avant les noms renommés", async () => {
  const { user } = await openDisasm();

  await user.click(screen.getByRole("button", { name: /^names/i }));
  const list = await screen.findByLabelText("Name list");
  await waitFor(() => expect(within(list).getByText("demo_entry")).toBeTruthy());

  // nom renommé : mis en avant
  expect(within(list).getByText("demo_entry").className).toContain("text-lilac-beam");

  // filtre texte
  await user.type(screen.getByLabelText("Filter names"), "counter");
  await waitFor(() => expect(within(screen.getByLabelText("Name list")).getByText("counter")).toBeTruthy());
  expect(within(screen.getByLabelText("Name list")).queryByText("demo_entry")).toBeNull();

  // filtre par type : la globale « counter » disparaît, la chaîne reste
  fireEvent.change(screen.getByLabelText("Filter by kind"), { target: { value: "string" } });
  await user.clear(screen.getByLabelText("Filter names"));
  await waitFor(() => expect(screen.getByText("total %d")).toBeTruthy());
  expect(screen.queryByText("counter")).toBeNull();

  // tri : l'intitulé du bouton bascule
  const sort = screen.getByRole("button", { name: /^Sort by/ });
  await user.click(sort);
  await waitFor(() => expect(screen.getByRole("button", { name: /^Sort by/ }).textContent).toBe("address"));
});

it("l'onglet Exports annonce l'absence d'export", async () => {
  const { user } = await openDisasm();
  await user.click(screen.getByRole("button", { name: /^exports/i }));
  expect(await screen.findByText("No exports in this binary")).toBeTruthy();
});

it("l'onglet Exports liste les exports fournis par le service", async () => {
  const { user } = await openDisasm({ exports: [{ name: "main", address: "0x401000" }] });
  await user.click(screen.getByRole("button", { name: /^exports/i }));
  const list = await screen.findByLabelText("Export list");
  await waitFor(() => expect(list.textContent).toContain("main"));
});

it("un clic sur un segment ouvre le hex viewer à son début", async () => {
  const { view, user } = await openDisasm({
    segmentsIndex: [
      { name: ".rodata", start: "0x402000", end: "0x403000", fileOffset: 0x800, fileSize: 4096, virtualSize: 4096, perms: "r--", functions: 0 },
    ],
    binary: { size: 4096 },
  });

  await user.click(screen.getByRole("button", { name: /^segments/i }));
  const list = await screen.findByLabelText("Segment list");
  await waitFor(() => expect(list.textContent).toContain(".rodata"));

  await user.click(within(list).getByText(".rodata"));

  const dump = await screen.findByLabelText("Hex dump");
  await waitFor(() => expect(dump.textContent).toContain("00000800"));
  expect(view.container.querySelector("header")).toBeTruthy();
});

