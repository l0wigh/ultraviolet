/**
 * Un `title` sur le conteneur de défilement de l'ASM déclenche l'infobulle native
 * du navigateur sur toute la vue, qui masque l'aperçu de fonction de l'app.
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

async function openAsm(engine: "rizin" | "ghidra") {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "revchall",
        size: 4096,
        sha256: "a".repeat(64),
        status: "ready" as const,
        engine,
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
    ],
    functionCount: 2,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy());
  return view.container.querySelector('[data-pane="asm"]') as HTMLElement;
}

it.each(["rizin", "ghidra"] as const)("le conteneur ASM (%s) n'a pas de title natif et porte aria-description", async (engine) => {
  const pane = await openAsm(engine);
  expect(pane.hasAttribute("title")).toBe(false);
  expect(pane.getAttribute("aria-description")).toContain("PgUp/PgDn");
});
