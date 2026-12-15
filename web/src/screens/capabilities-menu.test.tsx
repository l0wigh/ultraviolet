/**
 * G3 : les menus lisent `GET /api/uv/capabilities` et **masquent** les actions que le moteur du
 * projet actif ne sait pas faire (au lieu de les proposer puis de recevoir un 422).
 *
 * Le faux service répond, comme le vrai, avec la table du moteur du projet (`capabilities.fixture.json`,
 * comparée à `service/src/capabilities.ts` par les tests du service).
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import type { Capabilities } from "../lib/capabilities";
import { CAPABILITIES_FIXTURE, FakeService, type FakeServiceOptions } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const project = () => ({
  id: "p1",
  name: "sample",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
});

/** Ouvre le projet sur l'onglet C. */
async function openC(options: FakeServiceOptions = {}) {
  fake = new FakeService({ projects: [project()], functionCount: 3, artifactDelayMs: 0, ...options }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  return { view, user, service: fake };
}

const span = (view: ReturnType<typeof render>, selector: string) =>
  waitFor(() => {
    const element = view.container.querySelector(selector) as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });

/** Clic droit puis le menu « Edit » une fois ses entrées chargées. */
async function editMenu(element: HTMLElement) {
  fireEvent.contextMenu(element, { clientX: 40, clientY: 60 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await within(menu).findByRole("menuitem", { name: /Rename/ });
  return menu;
}

const without = (table: Capabilities, family: string, ...actions: string[]): Capabilities => ({
  engine: table.engine,
  actions: { ...table.actions, [family]: table.actions[family]!.filter((action) => !actions.includes(action)) },
});

describe("GET /api/uv/capabilities", () => {
  it("est appelé une fois, à l'ouverture du projet", async () => {
    await openC();
    const calls = fake!.calls.filter((call) => call.url === "/api/uv/capabilities");
    expect(calls).toHaveLength(1);
    expect(calls[0]!.method).toBe("GET");
  });
});

describe("projet Ghidra : aucune action absente de la table", () => {
  const FUNCTION = '[data-span-target^="/function/"][data-span-target$=":Code_x86_64"]';

  it("le menu d'une fonction n'a ni noreturn ni convention d'appel ; Rename, signature et Delete function… restent", async () => {
    const { view } = await openC();
    const menu = await editMenu(await span(view, FUNCTION));
    expect(within(menu).getByRole("menuitem", { name: "Rename" })).toBeTruthy();
    expect(within(menu).getByRole("menuitem", { name: "Edit signature…" })).toBeTruthy();
    for (const absent of [/noreturn/i, /Calling convention/, /Create type/, /New struct/, /Create global/, /Rename global/]) {
      expect(within(menu).queryByRole("menuitem", { name: absent }), String(absent)).toBeNull();
    }
  });

  it("une variable locale garde Rename et Change type…, sans Create type", async () => {
    const { view } = await openC();
    const menu = await editMenu(await span(view, '[data-span-target*="/param/0"]'));
    expect(within(menu).getByRole("menuitem", { name: "Change type…" })).toBeTruthy();
    expect(within(menu).queryByRole("menuitem", { name: /Create type|New struct/ })).toBeNull();
  });

  it("le fond du C n'ouvre pas de menu d'options du décompilateur", async () => {
    const { view } = await openC();
    const pane = await span(view, '[data-pane="c"]');
    fireEvent.contextMenu(pane, { clientX: 10, clientY: 20 });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("menu", { name: "Decompiler options" })).toBeNull();
  });

  it("une table sans `rename` pour la famille function retire Rename du menu", async () => {
    const { view } = await openC({ capabilities: without(CAPABILITIES_FIXTURE.ghidra, "function", "rename") });
    fireEvent.contextMenu(await span(view, FUNCTION), { clientX: 40, clientY: 60 });
    const menu = await screen.findByRole("menu", { name: "Edit" });
    expect(within(menu).queryByRole("menuitem", { name: "Rename" })).toBeNull();
    expect(within(menu).getByRole("menuitem", { name: "Edit signature…" })).toBeTruthy();
  });
});

describe("table indisponible : rien n'est masqué", () => {
  it("un service sans la route (404) laisse le menu de la fonction complet", async () => {
    const { view } = await openC({ capabilities: null });
    const menu = await editMenu(await span(view, '[data-span-target^="/function/"][data-span-target$=":Code_x86_64"]'));
    expect(await within(menu).findByRole("menuitem", { name: "Delete function…" })).toBeTruthy();
    expect(fake!.calls.some((call) => call.url === "/api/uv/capabilities")).toBe(true);
  });
});

describe("« Delete function… »", () => {
  const FUNCTION = '[data-span-target^="/function/"][data-span-target$=":Code_x86_64"]';
  const edits = () => fake!.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/edits");

  it("est proposé, confirme avec le nom de la fonction, et envoie delete-function sur l'adresse de la cible", async () => {
    const { view, user } = await openC();
    const element = await span(view, FUNCTION);
    const target = element.getAttribute("data-span-target")!;
    const address = /\/function\/(0x[0-9a-f]+)/i.exec(target)![1]!;
    const menu = await editMenu(element);
    await user.click(within(menu).getByRole("menuitem", { name: "Delete function…" }));

    const confirm = await within(menu).findByRole("menuitem", { name: "Confirm delete" });
    expect(menu.textContent).toContain(`Delete function ${element.textContent}?`);
    expect(edits()).toHaveLength(0);
    await user.click(confirm);

    await waitFor(() => expect(edits()).toHaveLength(1));
    expect(JSON.parse(String(edits()[0]!.body))).toEqual({ action: "delete-function", target: `/address/${address}`, value: "" });
  });

  it("la fonction affichée disparaît : la vue retombe sur le Listing à son adresse, pas sur une vue morte", async () => {
    const { view, user } = await openC();
    const element = await span(view, FUNCTION);
    const address = /\/function\/(0x[0-9a-f]+)/i.exec(element.getAttribute("data-span-target")!)![1]!;
    const menu = await editMenu(element);
    await user.click(within(menu).getByRole("menuitem", { name: "Delete function…" }));
    await user.click(await within(menu).findByRole("menuitem", { name: "Confirm delete" }));
    await waitFor(() => expect(view.container.querySelector('[data-pane="listing"]')).toBeTruthy(), { timeout: 5000 });
    expect(view.container.querySelector(`[data-linear-row="${address}"]`)).toBeTruthy();
  });

  it("Cancel referme la confirmation sans rien envoyer, l'item revient", async () => {
    const { view, user } = await openC();
    const menu = await editMenu(await span(view, FUNCTION));
    await user.click(within(menu).getByRole("menuitem", { name: "Delete function…" }));
    await user.click(await within(menu).findByRole("menuitem", { name: "Cancel" }));
    expect(within(menu).getByRole("menuitem", { name: "Delete function…" })).toBeTruthy();
    expect(edits()).toHaveLength(0);
  });

  it("item danger et confirmation à bordure danger", async () => {
    const { view, user } = await openC();
    const menu = await editMenu(await span(view, FUNCTION));
    const item = within(menu).getByRole("menuitem", { name: "Delete function…" });
    await user.click(item);
    const box = (await within(menu).findByRole("menuitem", { name: "Confirm delete" })).closest("div.rounded-md");
    expect(box?.className).toContain("border-danger-line/40");
    expect((await within(menu).findByRole("menuitem", { name: "Confirm delete" })).className).toContain("bg-danger-tint/20");
  });

  for (const [label, selector] of [
    ["un paramètre", '[data-span-target*="/param/0"]'],
    ["une variable locale", '[data-span-target*="/local/"]'],
    ["le type de retour", '[data-span-target$="/return"]'],
  ] as const) {
    it(`${label} n'a pas d'item Delete`, async () => {
      const { view } = await openC();
      const element = await span(view, selector);
      fireEvent.contextMenu(element, { clientX: 40, clientY: 60 });
      const menu = await screen.findByRole("menu", { name: "Edit" });
      await within(menu).findAllByRole("menuitem", { name: /Rename|Change/ });
      expect(within(menu).queryByRole("menuitem", { name: /Delete function/ })).toBeNull();
    });
  }

  it("une table sans delete-function : pas d'item", async () => {
    const { view } = await openC({ capabilities: without(CAPABILITIES_FIXTURE.ghidra, "function", "delete-function") });
    const menu = await editMenu(await span(view, FUNCTION));
    expect(within(menu).queryByRole("menuitem", { name: /Delete function/ })).toBeNull();
  });
});
