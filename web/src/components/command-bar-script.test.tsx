/** G12 : `script <nom> [args]` dans la barre de commandes — aide `uv>`, complétion des noms, statut court, pas de popup. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  cleanup();
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

async function open(engine: "ghidra" | "rizin" = "ghidra") {
  fake = new FakeService({
    projects: [{ id: "p1", name: "revchall", size: 1000, sha256: "e".repeat(64), status: "ready", engine, createdAt: "2026-01-01T10:00:00.000Z", timeoutMs: 1800000, elapsedMs: 10 }],
    functionCount: 2,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector("[data-command-bar]")).toBeTruthy());
  fireEvent.keyDown(window, { key: ":" });
  const input = (await screen.findByLabelText("Command line")) as HTMLInputElement;
  await waitFor(() => expect(document.activeElement).toBe(input));
  return { input, user: userEvent.setup(), view };
}

const bar = () => document.querySelector("[data-command-bar]") as HTMLElement;

it("`script RenameMain main entry_main` : corps envoyé, statut Running... puis ✓ script finished · N ms, sans popup", async () => {
  const { input, user } = await open();
  await user.type(input, "script RenameMain main entry_main{Enter}");
  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/command");
    expect(JSON.parse(String(call!.body))).toEqual({ line: "script RenameMain main entry_main", mode: "uv" });
  });
  await waitFor(() => expect(bar().textContent).toContain("✓ script finished · 120 ms"));
  expect(bar().textContent).not.toContain("epoch");
  // le suivi est celui du tiroir : la sortie y retrouve les lignes du run
  fireEvent.keyDown(window, { key: "j", ctrlKey: true });
  const log = await screen.findByRole("log", { name: "Script output" });
  expect(log.textContent).toContain("Started RenameMain.java");
  expect(log.textContent).toContain("Arguments: main entry_main");
  expect(screen.getByText("Program modified")).toBeTruthy();
});

it("un script en échec : ✗ script failed", async () => {
  const { input, user } = await open();
  await user.type(input, "script Failing{Enter}");
  await waitFor(() => expect(bar().textContent).toContain("✗ script failed"));
});

it("un script inconnu : message d'erreur du service, aucun run suivi", async () => {
  const { input, user } = await open();
  await user.type(input, "script Nope{Enter}");
  await waitFor(() => expect(bar().textContent).toContain("No script matches that name."));
  expect(bar().textContent).not.toContain("Running...");
});

it("l'aide `uv>` décrit `script <name> [args]`", async () => {
  const { user } = await open();
  await user.click(screen.getByRole("button", { name: "Help: uv commands" }));
  expect((await screen.findAllByText("script <name> [args]")).length).toBeGreaterThan(0);
});

it("la complétion propose les scripts après `script `", async () => {
  const { input, user } = await open();
  await user.type(input, "script Re");
  await waitFor(() => expect(screen.getAllByText("script RenameMain.java [args]").length).toBeGreaterThan(0));
});
