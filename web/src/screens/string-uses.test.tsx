/**
 * Onglet Strings : copie par bouton dédié (le panneau « Used by » a été retiré
 * de l'atelier ; les références passent par X / axt).
 */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";
import { setIndexPollMsForTests } from "../lib/useIndex";

let fake: FakeService | null = null;

afterEach(() => {
  setIndexPollMsForTests(null);
  fake?.uninstall();
  fake = null;
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const STRINGS = [
  { address: "0x4120a8", fileOffset: 73768, section: ".rodata", encoding: "ascii" as const, value: "total %d", length: 8 },
  { address: "0x4120c8", fileOffset: 73800, section: ".rodata", encoding: "ascii" as const, value: "orphan", length: 6 },
];

async function openStrings(options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "ls",
        size: 1000,
        sha256: "a".repeat(64),
        status: "ready",
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
    ],
    functionCount: 3,
    artifactDelayMs: 0,
    index: { strings: STRINGS, ...options.index },
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await user.click(screen.getByRole("button", { name: /strings/i }));
  await waitFor(() => expect(screen.getByText("total %d")).toBeTruthy());
  return { service: fake, view, user };
}

function stringRow(value: string): HTMLElement {
  return screen.getByText(value).closest('[role="option"]') as HTMLElement;
}

it("le bouton dédié copie la chaîne", async () => {
  const { user } = await openStrings({
    index: { strings: STRINGS, xrefs: { "/string/0x4120c8": [] } },
  });

  await user.click(within(stringRow("orphan")).getByRole("button", { name: "Copy string" }));

  await waitFor(async () => expect(await navigator.clipboard.readText()).toBe("orphan"));
});

