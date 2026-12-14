/** G11 : bouton « Analysis » du workspace et tiroir, gatés par la famille de capacités `analysis`. */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { ghidraAnalysis, type AnalyzerList } from "../api/ghidra-analysis";
import type { Capabilities } from "../lib/capabilities";
import { CAPABILITIES_FIXTURE, FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

const PROGRAM: AnalyzerList = {
  engine: "ghidra",
  source: "program",
  analyzers: [{ name: "ASCII Strings", enabled: true, defaultEnabled: true, description: "Finds ASCII strings." }],
};

beforeEach(() => {
  vi.spyOn(ghidraAnalysis, "options").mockResolvedValue(PROGRAM);
  vi.spyOn(ghidraAnalysis, "status").mockResolvedValue({ state: "idle", message: "", elapsedMs: 0, startedAt: "" });
  vi.spyOn(ghidraAnalysis, "log").mockResolvedValue({
    entries: [{ source: "analysis", level: "warning", message: "Could not resolve switch table", address: "0x401234" }],
    counts: { total: 1, warnings: 1, errors: 0 },
    truncated: false,
  });
});

afterEach(() => {
  fake?.uninstall();
  fake = null;
  vi.restoreAllMocks();
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

async function openProject(engine: "ghidra" | "rizin", capabilities?: Capabilities) {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "sample",
        size: 1000,
        sha256: "a".repeat(64),
        status: "ready",
        engine,
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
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

describe("Workspace — bouton Analysis", () => {
  it("Ghidra : le bouton ouvre le tiroir ancré à droite, Échap le ferme", async () => {
    await openProject("ghidra");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Analysis" }));
    const drawer = await screen.findByRole("dialog", { name: "Analysis" });
    expect(drawer.className).toContain("right-0");
    expect(drawer.className).toContain("inset-y-0");
    await screen.findByRole("list", { name: "Analyzers" });
    fireEvent.keyDown(drawer, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Analysis" })).toBeNull());
  });

  it("une entrée du journal avec adresse fait naviguer le workspace", async () => {
    await openProject("ghidra");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Analysis" }));
    await user.click(await screen.findByRole("button", { name: "Log" }));
    const before = fake!.calls.length;
    await user.click(await screen.findByRole("button", { name: /Could not resolve switch table/ }));
    // le workspace demande la vue de l'adresse (navigation) : une requête de plus part vers le service
    await waitFor(() => expect(fake!.calls.length).toBeGreaterThan(before));
  });

  it("table sans l'action `options` de la famille `analysis` : pas de bouton", async () => {
    await openProject("ghidra", { engine: "ghidra", actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, analysis: [] } });
    await waitFor(() => expect(screen.queryByRole("button", { name: "Analysis" })).toBeNull());
  });

  it("Rizin : pas de bouton Analysis", async () => {
    await openProject("rizin");
    expect(screen.queryByRole("button", { name: "Analysis" })).toBeNull();
  });
});
