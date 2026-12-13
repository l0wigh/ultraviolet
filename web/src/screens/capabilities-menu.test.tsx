/**
 * G3 : les menus lisent `GET /api/uv/capabilities` et **masquent** les actions que le moteur du
 * projet actif ne sait pas faire (au lieu de les proposer puis de recevoir un 422).
 *
 * Le faux service répond, comme le vrai, avec la table du moteur du projet (`capabilities.fixture.json`,
 * comparée à `service/src/capabilities.ts` par les tests du service). Son `/rizin/function` répond
 * aussi pour un projet ghidra : si le menu n'affiche rien de rizin, c'est la table qui l'a décidé.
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

const project = (engine: "rizin" | "ghidra") => ({
  id: "p1",
  name: "sample",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
});

/** Ouvre le projet sur l'onglet C. */
async function openC(engine: "rizin" | "ghidra", options: FakeServiceOptions = {}) {
  fake = new FakeService({ projects: [project(engine)], functionCount: 3, artifactDelayMs: 0, ...options }).install();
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

const names = (menu: HTMLElement) => within(menu).queryAllByRole("menuitem").map((item) => item.textContent ?? "");

describe("GET /api/uv/capabilities", () => {
  it("est appelé une fois, à l'ouverture du projet", async () => {
    await openC("ghidra");
    const calls = fake!.calls.filter((call) => call.url === "/api/uv/capabilities");
    expect(calls).toHaveLength(1);
    expect(calls[0]!.method).toBe("GET");
  });
});

describe("projet Ghidra : aucune action absente de la table", () => {
  const FUNCTION = '[data-span-target^="/function/"][data-span-target$=":Code_x86_64"]';

  it("le menu d'une fonction n'a ni noreturn ni convention d'appel ; Rename, signature et Delete function… restent", async () => {
    const { view } = await openC("ghidra");
    const menu = await editMenu(await span(view, FUNCTION));
    expect(within(menu).getByRole("menuitem", { name: "Rename" })).toBeTruthy();
    expect(within(menu).getByRole("menuitem", { name: "Edit signature…" })).toBeTruthy();
    for (const absent of [/noreturn/i, /Calling convention/, /Create type/, /New struct/, /Create global/, /Rename global/]) {
      expect(within(menu).queryByRole("menuitem", { name: absent }), String(absent)).toBeNull();
    }
    // aucune requête d'attributs rizin : la table dit « pas pour ce moteur »
    expect(fake!.calls.some((call) => call.url.startsWith("/api/uv/rizin/function"))).toBe(false);
  });

  it("une variable locale garde Rename et Change type…, sans Create type", async () => {
    const { view } = await openC("ghidra");
    const menu = await editMenu(await span(view, '[data-span-target*="/param/0"]'));
    expect(within(menu).getByRole("menuitem", { name: "Change type…" })).toBeTruthy();
    expect(within(menu).queryByRole("menuitem", { name: /Create type|New struct/ })).toBeNull();
  });

  it("le fond du C n'ouvre pas les options du décompilateur rizin", async () => {
    const { view } = await openC("ghidra");
    const pane = await span(view, '[data-pane="c"]');
    fireEvent.contextMenu(pane, { clientX: 10, clientY: 20 });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("menu", { name: "Decompiler options" })).toBeNull();
    expect(fake!.calls.some((call) => call.url === "/api/uv/rizin/options")).toBe(false);
  });

  it("une table sans `rename` pour la famille function retire Rename du menu", async () => {
    const { view } = await openC("ghidra", { capabilities: without(CAPABILITIES_FIXTURE.ghidra, "function", "rename") });
    fireEvent.contextMenu(await span(view, FUNCTION), { clientX: 40, clientY: 60 });
    const menu = await screen.findByRole("menu", { name: "Edit" });
    expect(within(menu).queryByRole("menuitem", { name: "Rename" })).toBeNull();
    expect(within(menu).getByRole("menuitem", { name: "Edit signature…" })).toBeTruthy();
  });
});

describe("projet Rizin : les actions de la table sont présentes", () => {
  const FUNCTION = '[data-span-target="/function/0x1000:Code_x86_64"]';

  it("fonction : convention d'appel, noreturn, suppression", async () => {
    const { view } = await openC("rizin");
    const menu = await editMenu(await span(view, FUNCTION));
    expect(await within(menu).findByRole("menuitem", { name: /Calling convention/ })).toBeTruthy();
    expect(within(menu).getByRole("menuitem", { name: "Mark as noreturn" })).toBeTruthy();
    expect(within(menu).getByRole("menuitem", { name: /Delete function/ })).toBeTruthy();
  });

  it("variable : Create type… et New struct from scratch…", async () => {
    const { view } = await openC("rizin");
    const menu = await editMenu(await span(view, '[data-span-target="/rz-var/0x1000/iVar9"]'));
    expect(within(menu).getByRole("menuitem", { name: /Create type/ })).toBeTruthy();
    expect(within(menu).getByRole("menuitem", { name: /New struct from scratch/ })).toBeTruthy();
  });

  it("fond du C : options du décompilateur", async () => {
    const { view } = await openC("rizin");
    fireEvent.contextMenu(await span(view, '[data-pane="c"]'), { clientX: 10, clientY: 20 });
    expect(await screen.findByRole("menu", { name: "Decompiler options" })).toBeTruthy();
  });

  it("une table sans noreturn, set-cc ni delete-function masque ces entrées, pas Rename", async () => {
    const trimmed = without(CAPABILITIES_FIXTURE.rizin, "function", "noreturn", "clear-noreturn", "set-cc", "delete-function");
    const { view } = await openC("rizin", { capabilities: trimmed });
    const menu = await editMenu(await span(view, FUNCTION));
    expect(within(menu).getByRole("menuitem", { name: "Rename" })).toBeTruthy();
    await waitFor(() => expect(fake!.calls.some((call) => call.url.startsWith("/api/uv/rizin/function"))).toBe(true));
    // laisse le temps à `rizinFunctionInfo` de répondre : les entrées ne doivent toujours pas apparaître
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(within(menu).queryByRole("menuitem", { name: /Calling convention/ })).toBeNull();
    expect(within(menu).queryByRole("menuitem", { name: /noreturn/i })).toBeNull();
    expect(within(menu).queryByRole("menuitem", { name: /Delete function/ })).toBeNull();
  });

  it("une table sans create-type masque Create type… et New struct, pas Change type…", async () => {
    const { view } = await openC("rizin", { capabilities: without(CAPABILITIES_FIXTURE.rizin, "type", "create-type") });
    const menu = await editMenu(await span(view, '[data-span-target="/rz-var/0x1000/iVar9"]'));
    expect(within(menu).getByRole("menuitem", { name: "Change type…" })).toBeTruthy();
    expect(within(menu).queryByRole("menuitem", { name: /Create type/ })).toBeNull();
    expect(within(menu).queryByRole("menuitem", { name: /New struct/ })).toBeNull();
  });

  it("une table sans decompiler/options : pas de menu d'options", async () => {
    const { view } = await openC("rizin", { capabilities: without(CAPABILITIES_FIXTURE.rizin, "decompiler", "options") });
    fireEvent.contextMenu(await span(view, '[data-pane="c"]'), { clientX: 10, clientY: 20 });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("menu", { name: "Decompiler options" })).toBeNull();
  });
});

describe("table indisponible : rien n'est masqué", () => {
  it("un service sans la route (404) laisse le menu rizin complet", async () => {
    const { view } = await openC("rizin", { capabilities: null });
    const menu = await editMenu(await span(view, '[data-span-target="/function/0x1000:Code_x86_64"]'));
    expect(await within(menu).findByRole("menuitem", { name: "Mark as noreturn" })).toBeTruthy();
    expect(fake!.calls.some((call) => call.url === "/api/uv/capabilities")).toBe(true);
  });
});

describe("filet de sécurité : un 422 unsupported-for-engine malgré la table", () => {
  it("l'action refusée n'est plus proposée au clic droit suivant, les autres le restent", async () => {
    const { view, user } = await openC("rizin");
    // le service refuse `set-cc` (table et service en désaccord)
    const inner = window.fetch;
    window.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.pathname : input.url;
      if (url === "/api/uv/edits" && init?.method === "POST" && String(init.body).includes('"set-cc"')) {
        return new Response(JSON.stringify({ error: { code: "unsupported-for-engine", message: "refused by the service" } }), { status: 422 });
      }
      return inner(input, init);
    }) as typeof window.fetch;
    try {
      const target = await span(view, '[data-span-target="/function/0x1000:Code_x86_64"]');
      let menu = await editMenu(target);
      await user.click(await within(menu).findByRole("menuitem", { name: /Calling convention/ }));
      const ccMenu = await screen.findByRole("menu", { name: "Calling convention" });
      await user.click(within(ccMenu).getByRole("menuitemradio", { name: "ms" }));
      await waitFor(() => expect(screen.queryByRole("menu", { name: "Calling convention" })).toBeNull());

      menu = await editMenu(target);
      await within(menu).findByRole("menuitem", { name: "Mark as noreturn" });
      expect(within(menu).queryByRole("menuitem", { name: /Calling convention/ })).toBeNull();
      expect(names(menu)).toContain("Rename");
    } finally {
      window.fetch = inner;
    }
  });
});

describe("« Delete function… » sur un projet sans /rizin/function (ghidra)", () => {
  const FUNCTION = '[data-span-target^="/function/"][data-span-target$=":Code_x86_64"]';
  const edits = () => fake!.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/edits");

  it("est proposé, confirme avec le nom de la fonction, et envoie delete-function sur l'adresse de la cible", async () => {
    const { view, user } = await openC("ghidra");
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
    // aucune requête d'attributs rizin pour y arriver
    expect(fake!.calls.some((call) => call.url.startsWith("/api/uv/rizin/function"))).toBe(false);
  });

  it("la fonction affichée disparaît : la vue retombe sur le Listing à son adresse, pas sur une vue morte", async () => {
    const { view, user } = await openC("ghidra");
    const element = await span(view, FUNCTION);
    const address = /\/function\/(0x[0-9a-f]+)/i.exec(element.getAttribute("data-span-target")!)![1]!;
    const menu = await editMenu(element);
    await user.click(within(menu).getByRole("menuitem", { name: "Delete function…" }));
    await user.click(await within(menu).findByRole("menuitem", { name: "Confirm delete" }));
    await waitFor(() => expect(view.container.querySelector('[data-pane="listing"]')).toBeTruthy(), { timeout: 5000 });
    expect(view.container.querySelector(`[data-linear-row="${address}"]`)).toBeTruthy();
  });

  it("Cancel referme la confirmation sans rien envoyer, l'item revient", async () => {
    const { view, user } = await openC("ghidra");
    const menu = await editMenu(await span(view, FUNCTION));
    await user.click(within(menu).getByRole("menuitem", { name: "Delete function…" }));
    await user.click(await within(menu).findByRole("menuitem", { name: "Cancel" }));
    expect(within(menu).getByRole("menuitem", { name: "Delete function…" })).toBeTruthy();
    expect(edits()).toHaveLength(0);
  });

  it("même rendu que la branche rizin : item danger et confirmation à bordure danger", async () => {
    const { view, user } = await openC("ghidra");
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
      const { view } = await openC("ghidra");
      const element = await span(view, selector);
      fireEvent.contextMenu(element, { clientX: 40, clientY: 60 });
      const menu = await screen.findByRole("menu", { name: "Edit" });
      await within(menu).findAllByRole("menuitem", { name: /Rename|Change/ });
      expect(within(menu).queryByRole("menuitem", { name: /Delete function/ })).toBeNull();
    });
  }

  it("une table sans delete-function : pas d'item", async () => {
    const { view } = await openC("ghidra", { capabilities: without(CAPABILITIES_FIXTURE.ghidra, "function", "delete-function") });
    const menu = await editMenu(await span(view, FUNCTION));
    expect(within(menu).queryByRole("menuitem", { name: /Delete function/ })).toBeNull();
  });
});

describe("« Delete function… » sur un projet rizin : inchangé", () => {
  it("le nom vient de `info`, l'adresse de `info.address`, un seul item", async () => {
    const { view, user } = await openC("rizin");
    const menu = await editMenu(await span(view, '[data-span-target="/function/0x1000:Code_x86_64"]'));
    const items = await within(menu).findAllByRole("menuitem", { name: "Delete function…" });
    expect(items).toHaveLength(1);
    await user.click(items[0]!);
    // le nom affiché est celui de `/rizin/function`, pas le texte du span
    expect(menu.textContent).toContain("Delete function demo_entry?");
    await user.click(await within(menu).findByRole("menuitem", { name: "Confirm delete" }));
    await waitFor(() => {
      const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
      expect(call).toBeTruthy();
      expect(JSON.parse(String(call!.body))).toEqual({ action: "delete-function", target: "/address/0x1000", value: "" });
    });
  });

  it("la fonction affichée supprimée : la vue retombe aussi sur le Listing (même chemin qu'en ghidra)", async () => {
    const { view, user } = await openC("rizin");
    const menu = await editMenu(await span(view, '[data-span-target="/function/0x1000:Code_x86_64"]'));
    await user.click((await within(menu).findAllByRole("menuitem", { name: "Delete function…" }))[0]!);
    await user.click(await within(menu).findByRole("menuitem", { name: "Confirm delete" }));
    await waitFor(() => expect(view.container.querySelector('[data-pane="listing"]')).toBeTruthy(), { timeout: 5000 });
  });
});
