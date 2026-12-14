/**
 * G5 : un projet qui n'est pas x86 (ex. `ARM:LE:32:v8`) n'a ni émulateur ni Debug. L'onglet se masque
 * quand la table de capacités du projet déclare la famille `emulator` sans l'action `debug` ;
 * une table qui ne parle pas d'`emulator` (service antérieur) ne masque rien.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { canDoIfDeclared, type Capabilities } from "../lib/capabilities";
import { CAPABILITIES_FIXTURE, FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const ghidraWith = (emulator?: string[]): Capabilities => ({
  engine: "ghidra",
  actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, ...(emulator ? { emulator } : {}) },
});

async function openProject(language: string, capabilities: Capabilities) {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "sample",
        size: 1000,
        sha256: "a".repeat(64),
        status: "ready",
        engine: "ghidra",
        language,
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
    ],
    functionCount: 3,
    capabilities,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  // la table est chargée à l'ouverture du projet : on laisse passer la requête
  await waitFor(() => expect(fake!.calls.some((call) => call.url.endsWith("/capabilities"))).toBe(true));
  return view;
}

describe("Debug et architecture du projet", () => {
  it("projet ARM : l'onglet Debug est masqué et F9 ne démarre rien", async () => {
    await openProject("ARM:LE:32:v8", ghidraWith([]));
    expect(screen.getByRole("button", { name: "ASM" })).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole("button", { name: "Debug" })).toBeNull());
    fireEvent.keyDown(window, { key: "F9" });
    expect(screen.queryByRole("dialog", { name: "Start debug session" })).toBeNull();
  });

  it("projet x86-64 : Debug reste disponible et F9 ouvre la boîte de démarrage", async () => {
    await openProject("x86:LE:64:default", ghidraWith(["debug"]));
    const debug = await screen.findByRole("button", { name: "Debug" });
    expect(debug).toBeTruthy();
    await userEvent.setup().click(debug);
    expect(await screen.findByRole("dialog", { name: "Start debug session" })).toBeTruthy();
  });

  it("table sans la famille `emulator` (service antérieur) : rien n'est masqué", async () => {
    await openProject("x86:LE:64:default", ghidraWith());
    expect(await screen.findByRole("button", { name: "Debug" })).toBeTruthy();
  });
});

describe("canDoIfDeclared", () => {
  it("absente → accordée ; déclarée → seulement ce qui est listé", () => {
    const table = ghidraWith();
    expect(canDoIfDeclared(null, "emulator", "debug")).toBe(true);
    expect(canDoIfDeclared(table, "emulator", "debug")).toBe(true);
    expect(canDoIfDeclared({ ...table, actions: { ...table.actions, emulator: [] } }, "emulator", "debug")).toBe(false);
    expect(canDoIfDeclared({ ...table, actions: { ...table.actions, emulator: ["debug"] } }, "emulator", "debug")).toBe(true);
  });
});
