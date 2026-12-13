/**
 * G3 : touches du Listing (`P U C D A`), pense-bête, menu du Listing, menu des segments et barre de
 * commande lisent la table de capacités du moteur du projet.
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

const without = (table: Capabilities, family: string, ...actions: string[]): Capabilities => ({
  engine: table.engine,
  actions: { ...table.actions, [family]: table.actions[family]!.filter((action) => !actions.includes(action)) },
});

/** Ouvre le Listing sur une adresse hors fonction (`G`), comme `listing.test.tsx`. */
async function openListing(engine: "rizin" | "ghidra", options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [project(engine)],
    functionCount: 2,
    artifactDelayMs: 0,
    resolveTo: { "0x10017c0": { kind: "data", address: "0x10017c0" } },
    ...options,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy(), { timeout: 5000 });
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "0x10017c0{Enter}");
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy());
  return { view, user, service: fake };
}

const commands = () => fake!.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/command");
const hint = (view: ReturnType<typeof render>) => (view.container.querySelector('[data-listing-pane] [role="status"]')?.textContent ?? "").replace(/\s+/g, " ");

describe("Listing : touches et pense-bête", () => {
  it("ghidra : toutes les touches de la table, `C disassemble` comprise", async () => {
    const { view } = await openListing("ghidra");
    expect(hint(view)).toContain("P create function · U undefine · C disassemble · D data · A string");
  });

  it("rizin : pas de `C disassemble` (la table ne l'accorde pas), les autres touches restent", async () => {
    const { view } = await openListing("rizin");
    const text = hint(view);
    expect(text).not.toContain("C disassemble");
    expect(text).toContain("P create function · U undefine · D data · A string");
  });

  it("rizin : la touche C n'envoie aucune commande", async () => {
    const { user } = await openListing("rizin");
    await user.keyboard("c");
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(commands()).toHaveLength(0);
  });

  it("ghidra : la touche C envoie `c 0x…`", async () => {
    const { user } = await openListing("ghidra");
    await user.keyboard("c");
    await waitFor(() => expect(JSON.parse(String(commands()[0]!.body)).line).toBe("c 0x10017c0"));
  });

  it("une table sans create-function : P ne fait rien, A (define-string) reste", async () => {
    const { user } = await openListing("ghidra", { capabilities: without(CAPABILITIES_FIXTURE.ghidra, "function", "create-function") });
    await user.keyboard("p");
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(commands()).toHaveLength(0);
    await user.keyboard("a");
    await waitFor(() => expect(JSON.parse(String(commands()[0]!.body)).line).toBe("a 0x10017c0"));
  });

  it("U en début de fonction est `delfunc` : la table doit accorder delete-function", async () => {
    const { user } = await openListing("ghidra", { capabilities: without(CAPABILITIES_FIXTURE.ghidra, "function", "delete-function") });
    await user.keyboard("u");
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(commands()).toHaveLength(0);
  });

  it("une table sans define-data : D n'ouvre pas l'éditeur de type", async () => {
    const { user } = await openListing("ghidra", { capabilities: without(CAPABILITIES_FIXTURE.ghidra, "address", "define-data") });
    await user.keyboard("d");
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByLabelText(/Data type|Type/i, { selector: "input" })).toBeNull();
    expect(commands()).toHaveLength(0);
  });
});

describe("Listing : menu contextuel", () => {
  const rowMenu = async (view: ReturnType<typeof render>) => {
    fireEvent.contextMenu(view.container.querySelector('[data-linear-row="0x10017c0"]') as HTMLElement, { clientX: 30, clientY: 40 });
    return screen.findByRole("menu", { name: "Function" });
  };

  it("ghidra, table complète : « Delete function… » est proposé, sans appel d'attributs rizin", async () => {
    const { view } = await openListing("ghidra");
    const menu = await rowMenu(view);
    expect(within(menu).getByRole("menuitem", { name: /Delete function/ })).toBeTruthy();
    expect(fake!.calls.some((call) => call.url.startsWith("/api/uv/rizin/function"))).toBe(false);
  });

  it("une table sans delete-function : pas de « Delete function… »", async () => {
    const { view } = await openListing("ghidra", { capabilities: without(CAPABILITIES_FIXTURE.ghidra, "function", "delete-function") });
    const menu = await rowMenu(view);
    expect(within(menu).queryByRole("menuitem", { name: /Delete function/ })).toBeNull();
  });
});

describe("Barre de commande", () => {
  const modeButton = () => screen.queryByLabelText(/^Command mode/);

  it("ghidra : pas de bascule rz> (la table n'accorde que uv)", async () => {
    await openListing("ghidra");
    expect(modeButton()).toBeNull();
  });

  it("rizin : bascule uv> / rz> présente", async () => {
    await openListing("rizin");
    expect(modeButton()).toBeTruthy();
  });

  it("rizin, table sans command/rz : plus de bascule", async () => {
    await openListing("rizin", { capabilities: without(CAPABILITIES_FIXTURE.rizin, "command", "rz") });
    expect(modeButton()).toBeNull();
  });
});

describe("Panneau latéral : segments", () => {
  async function openSegments(engine: "rizin" | "ghidra", options: FakeServiceOptions = {}) {
    fake = new FakeService({ projects: [project(engine)], functionCount: 2, ...options }).install();
    window.location.hash = "#/project/p1";
    const view = render(<App />);
    const user = userEvent.setup();
    await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: /^segments/i }));
    return waitFor(() => {
      const element = view.container.querySelector('[data-segment="0x401000"]') as HTMLElement | null;
      expect(element).toBeTruthy();
      return element!;
    });
  }

  it("ghidra : le clic droit sur un segment propose Rename (la table accorde segment/rename)", async () => {
    const row = await openSegments("ghidra");
    fireEvent.contextMenu(row, { clientX: 20, clientY: 40 });
    expect(await screen.findByRole("menuitem", { name: "Rename" })).toBeTruthy();
  });

  it("rizin : pas de menu de segment (la table n'accorde rien)", async () => {
    const row = await openSegments("rizin");
    fireEvent.contextMenu(row, { clientX: 20, clientY: 40 });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("menuitem", { name: "Rename" })).toBeNull();
  });

  it("ghidra, table sans segment/rename : pas de menu", async () => {
    const row = await openSegments("ghidra", { capabilities: without(CAPABILITIES_FIXTURE.ghidra, "segment", "rename") });
    fireEvent.contextMenu(row, { clientX: 20, clientY: 40 });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("menuitem", { name: "Rename" })).toBeNull();
  });
});
