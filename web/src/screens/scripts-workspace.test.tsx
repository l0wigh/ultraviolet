/** G12 : bouton Scripts du workspace, Ctrl+J, run, sortie, bandeau Undo, suivi après fermeture, capacités. */
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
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

describe("Workspace — tiroir Scripts", () => {
  it("Ghidra : le bouton Scripts ouvre le tiroir en bas, plein-largeur ; Échap le ferme", async () => {
    await openProject("ghidra");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Scripts" }));
    const drawer = await screen.findByRole("dialog", { name: "Scripts" });
    expect(drawer.className).toContain("uv-island");
    expect(drawer.className).not.toMatch(/\bright-0\b|\binset-y-0\b/);
    await screen.findByText("RenameMain.java");
    fireEvent.keyDown(drawer, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Scripts" })).toBeNull());
  });

  it("Ctrl+J ouvre puis referme le tiroir", async () => {
    await openProject("ghidra");
    fireEvent.keyDown(window, { key: "j", ctrlKey: true });
    await screen.findByRole("dialog", { name: "Scripts" });
    fireEvent.keyDown(window, { key: "j", ctrlKey: true });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Scripts" })).toBeNull());
  });

  it("Run → sortie, Done, bandeau « Program modified », Undo annule l'édition du journal", async () => {
    await openProject("ghidra");
    const user = userEvent.setup();
    fireEvent.keyDown(window, { key: "j", ctrlKey: true });
    await user.click(await screen.findByRole("button", { name: /RenameMain\.java/ }));
    await screen.findByLabelText("Source of scripts/RenameMain.java");
    await user.click(screen.getByRole("button", { name: "Run" }));
    const log = await screen.findByRole("log", { name: "Script output" });
    await waitFor(() => expect(within(log).getByText("Renamed main to entry_main")).toBeTruthy());
    await waitFor(() => expect(screen.getByText("Done (120 ms)")).toBeTruthy());
    expect(screen.getByText("Program modified")).toBeTruthy();
    // le bouton Undo du pied est actif : le run a laissé une entrée annulable
    const footerUndo = screen.getAllByRole("button", { name: "Undo" }).find((button) => !button.closest("[data-script-banner]"))!;
    await waitFor(() => expect((footerUndo as HTMLButtonElement).disabled).toBe(false));
    await user.click(within(screen.getByRole("dialog", { name: "Scripts" })).getByRole("button", { name: "Undo" }));
    await screen.findByText("Change undone");
    expect(fake!.calls.some((call) => call.method === "POST" && call.url === "/api/uv/edits/undo")).toBe(true);
    await waitFor(() => expect((footerUndo as HTMLButtonElement).disabled).toBe(true));
  });

  it("un run en cours reste suivi quand on ferme puis rouvre le tiroir", async () => {
    await openProject("ghidra");
    const user = userEvent.setup();
    fireEvent.keyDown(window, { key: "j", ctrlKey: true });
    await user.click(await screen.findByRole("button", { name: /LongRunning\.java/ }));
    await screen.findByLabelText("Source of scripts/LongRunning.java");
    await user.click(screen.getByRole("button", { name: "Run" }));
    await screen.findByText(/tick 1/);
    fireEvent.keyDown(screen.getByRole("dialog", { name: "Scripts" }), { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Scripts" })).toBeNull());
    // la barre de commandes continue d'afficher l'état
    await waitFor(() => expect(document.querySelector("[data-command-bar]")!.textContent).toContain("Running..."));
    await new Promise((resolve) => setTimeout(resolve, 1200));
    fireEvent.keyDown(window, { key: "j", ctrlKey: true });
    const log = await screen.findByRole("log", { name: "Script output" });
    expect(screen.getByText("Running...", { selector: "[data-script-status]" })).toBeTruthy();
    await waitFor(() => expect(within(log).getAllByText(/^tick \d+$/).length).toBeGreaterThan(1));
    await user.click(screen.getByRole("button", { name: "Stop" }));
    await waitFor(() => expect(screen.getByText("Stopped", { selector: "[data-script-status]" })).toBeTruthy());
  });

  it("capacité scripts absente : ni bouton, ni Ctrl+J", async () => {
    await openProject("ghidra", { engine: "ghidra", actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, scripts: [] } });
    await screen.findByRole("button", { name: "Analysis" });
    expect(screen.queryByRole("button", { name: "Scripts" })).toBeNull();
    fireEvent.keyDown(window, { key: "j", ctrlKey: true });
    expect(screen.queryByRole("dialog", { name: "Scripts" })).toBeNull();
  });

  it("Rizin : pas de bouton Scripts, Ctrl+J sans effet", async () => {
    await openProject("rizin");
    expect(screen.queryByRole("button", { name: "Scripts" })).toBeNull();
    fireEvent.keyDown(window, { key: "j", ctrlKey: true });
    expect(screen.queryByRole("dialog", { name: "Scripts" })).toBeNull();
  });
});
