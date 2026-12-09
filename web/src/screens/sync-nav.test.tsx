/**
 * Régression : navigation rapide entre fonctions avec des réponses retardées et
 * désordonnées. Chaque vue doit rester sur la fonction courante.
 *
 * Le défaut : `Workspace` gardait les documents dans un simple `{ c, disassembly }`
 * non indexé par la fonction, et `splitDocs` n'était pas remis à zéro au
 * changement de fonction. Le document d'une fonction précédente était donc
 * réaffiché pour la suivante (C d'une fonction, en-tête d'une autre, lignes
 * d'une troisième).
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { RZ_DISASM_FIXTURE } from "../test/rz-fixture";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const project = {
  id: "p1",
  name: "sample-stripped",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
    engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

/** Trois fonctions distinctes : 0x1000 (lente), 0x1010 (moyenne), 0x1020 (rapide). */
const DELAYS = {
  "/function/0x1000:Code_x86_64": 400,
  "/function/0x1010:Code_x86_64": 150,
  "/function/0x1020:Code_x86_64": 0,
};

async function open(options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [project],
    functionCount: 3,
    artifactDelayMs: 0,
    rzInstructions: RZ_DISASM_FIXTURE,
    artifactDelays: DELAYS,
    ...options,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  return { service: fake, view, user };
}

async function selectFunction(user: ReturnType<typeof userEvent.setup>, name: string) {
  const option = await screen.findByRole("option", { name: new RegExp(name) });
  await user.click(option);
}

it("en split : après A → B → C avec des réponses désordonnées, tout est sur C", async () => {
  const { user, view } = await open();

  // split activé, puis navigation rapide : la réponse de A arrive en dernier
  await user.click(screen.getByRole("button", { name: "Split" }));
  await waitFor(() => expect(view.container.querySelector(".split-view")).toBeTruthy());

  await selectFunction(user, "demo_entry"); // A (0x1000), artefact lent
  await selectFunction(user, "demo_helper"); // B (0x1010)
  await selectFunction(user, "demo_tail"); // C (0x1020), rapide

  const split = view.container.querySelector(".split-view") as HTMLElement;
  const [cPane, asmPane] = split.querySelectorAll("section");

  // on attend que la réponse retardée de A soit arrivée et ignorée
  await waitFor(
    () => {
      expect(screen.getByRole("button", { name: /demo_tail/ }).getAttribute("aria-pressed")).not.toBe("true");
    },
    { timeout: 5_000 },
  ).catch(() => undefined);

  await new Promise((resolve) => setTimeout(resolve, 600));

  // les deux volets et l'en-tête sont sur C
  await waitFor(
    () => {
      // la location de la fonction vit dans un attribut
      expect(cPane.querySelector('[data-action-context-location^="/function/0x1020"]')).toBeTruthy();
      expect(asmPane.textContent).toContain("fn_0x1020");
    },
    { timeout: 10_000 },
  );

  expect(cPane.querySelector('[data-action-context-location^="/function/0x1000"]')).toBeNull();
  expect(cPane.querySelector('[data-action-context-location^="/function/0x1010"]')).toBeNull();
  expect(asmPane.textContent).not.toContain("fn_0x1000");
  expect(asmPane.textContent).not.toContain("fn_0x1010");
  expect(view.container.querySelector("header")?.textContent).toContain("demo_tail");
}, 40_000);

it("hors split : après A → B → C, l'onglet C ne montre que le document de C", async () => {
  const { user, view } = await open();

  await selectFunction(user, "demo_entry");
  await selectFunction(user, "demo_helper");
  await selectFunction(user, "demo_tail");

  await new Promise((resolve) => setTimeout(resolve, 600));
  await waitFor(
    () => {
      const host = view.container.querySelector(".ptml") as HTMLElement | null;
      expect(host?.querySelector('[data-action-context-location^="/function/0x1020"]')).toBeTruthy();
    },
    { timeout: 10_000 },
  );
  const host = view.container.querySelector(".ptml") as HTMLElement;
  expect(host.querySelector('[data-action-context-location^="/function/0x1000"]')).toBeNull();
  expect(host.querySelector('[data-action-context-location^="/function/0x1010"]')).toBeNull();
}, 40_000);
