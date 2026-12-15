/** G13 : bouton Export du workspace (capacité `interop`) et menu ancré au haut de l'écran. */
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import type { Capabilities } from "../lib/capabilities";
import { CAPABILITIES_FIXTURE, FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  cleanup();
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

async function openProject(engine: "ghidra" | "rizin", capabilities?: Capabilities) {
  fake = new FakeService({
    projects: [
      { id: "p1", name: "sample", size: 1000, sha256: "a".repeat(64), status: "ready", engine, createdAt: "2026-01-01T10:00:00.000Z", timeoutMs: 1800000, elapsedMs: 10 },
    ],
    functionCount: 3,
    ...(capabilities ? { capabilities } : {}),
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await waitFor(() => expect(fake!.calls.some((call) => call.url.endsWith("/capabilities"))).toBe(true));
  return view;
}

describe("Workspace — menu Export", () => {
  it("Ghidra : le bouton Export, près d'Analysis et Scripts, ouvre le menu à trois exports et l'import", async () => {
    await openProject("ghidra");
    const user = userEvent.setup();
    const button = await screen.findByRole("button", { name: "Export" });
    const bar = button.closest("[data-topbar-block]");
    expect(bar).toBeTruthy();
    expect(within(bar as HTMLElement).getByRole("button", { name: "Scripts" })).toBeTruthy();
    await user.click(button);
    const menu = await screen.findByRole("menu", { name: "Export" });
    expect(within(menu).getAllByRole("menuitem").map((item) => item.textContent)).toEqual([
      "Ghidra archive (.gzf)",
      "Annotations (SARIF)",
      "C source",
      "Import annotations…",
    ]);
  });

  it("capacité interop absente : pas de bouton Export", async () => {
    await openProject("ghidra", { engine: "ghidra", actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, interop: [] } });
    await screen.findByRole("button", { name: "Analysis" });
    expect(screen.queryByRole("button", { name: "Export" })).toBeNull();
  });

  it("service sans la famille interop (ancien service) : pas de bouton Export", async () => {
    const { interop: _omitted, ...actions } = CAPABILITIES_FIXTURE.ghidra.actions;
    await openProject("ghidra", { engine: "ghidra", actions });
    await screen.findByRole("button", { name: "Analysis" });
    expect(screen.queryByRole("button", { name: "Export" })).toBeNull();
  });

  it("une seule action accordée : seule cette entrée est proposée", async () => {
    await openProject("ghidra", { engine: "ghidra", actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, interop: ["export-sarif"] } });
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Export" }));
    const menu = await screen.findByRole("menu", { name: "Export" });
    expect(within(menu).getAllByRole("menuitem").map((item) => item.textContent)).toEqual(["Annotations (SARIF)"]);
  });

  it("Rizin : pas de bouton Export", async () => {
    await openProject("rizin");
    expect(screen.queryByRole("button", { name: "Export" })).toBeNull();
  });
});
