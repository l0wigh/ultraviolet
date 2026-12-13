/**
 * Ligne « Decompiling {done}/{total} » : alimentée par `decompiled` de
 * `GET /api/uv/index/status`, dans la pastille d'état de la barre du haut.
 */
import { render, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it } from "vitest";
import App from "../App";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";
import { setDecompilePollMsForTests } from "../lib/useDecompileProgress";

const SELECTOR = "[data-decompile-progress]";

const project = (engine: "ghidra" | "rizin") => ({
  id: "p1",
  name: "crackme",
  size: 1000,
  sha256: "b".repeat(64),
  status: "ready" as const,
  engine,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
});

let fake: FakeService | null = null;

beforeEach(() => {
  window.localStorage.clear();
  setDecompilePollMsForTests(20);
});

afterEach(() => {
  fake?.uninstall();
  fake = null;
  setDecompilePollMsForTests(null);
  window.localStorage.clear();
  window.location.hash = "#/";
});

const statusCalls = () => fake!.calls.filter((call) => call.url === "/api/uv/index/status").length;

async function open(engine: "ghidra" | "rizin", decompiled?: FakeServiceOptions["decompiled"]) {
  fake = new FakeService({ projects: [project(engine)], functionCount: 2, decompiled }).install();
  window.location.hash = "#/project/p1";
  return render(<App />);
}

it("affiche « Decompiling 312/840 » sur une seule ligne", async () => {
  const view = await open("ghidra", { done: 312, total: 840 });
  await waitFor(() => expect(view.container.querySelector(SELECTOR)).toBeTruthy());
  const line = view.container.querySelector(SELECTOR)!;
  expect(line.textContent).toBe("Decompiling 312/840");
  expect(line.children.length).toBe(0);
  expect(line.className).not.toMatch(/animate|transition|spin|pulse/);
});

it("se met à jour quand done augmente, puis disparaît à done === total et cesse d'interroger", async () => {
  const view = await open("ghidra", [
    { done: 312, total: 840 },
    { done: 600, total: 840 },
    { done: 840, total: 840 },
  ]);
  await waitFor(() => expect(view.container.querySelector(SELECTOR)?.textContent).toBe("Decompiling 312/840"));
  await waitFor(() => expect(view.container.querySelector(SELECTOR)?.textContent).toBe("Decompiling 600/840"));
  await waitFor(() => expect(view.container.querySelector(SELECTOR)).toBeNull());

  const calls = statusCalls();
  await new Promise((resolve) => setTimeout(resolve, 150));
  expect(statusCalls()).toBe(calls);
});

it("absente quand `decompiled` est absent (ancien modèle)", async () => {
  const view = await open("ghidra");
  await waitFor(() => expect(statusCalls()).toBeGreaterThan(0));
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  expect(view.container.querySelector(SELECTOR)).toBeNull();
});

it("absente et sans interrogation pour un projet rizin", async () => {
  const view = await open("rizin", { done: 3, total: 10 });
  await waitFor(() => expect(view.container.querySelector(".ptml, [data-row]")).toBeTruthy());
  await new Promise((resolve) => setTimeout(resolve, 100));
  expect(view.container.querySelector(SELECTOR)).toBeNull();
  expect(view.container.textContent).not.toContain("Decompiling");
});

it("cesse d'interroger au démontage", async () => {
  const view = await open("ghidra", { done: 1, total: 10 });
  await waitFor(() => expect(view.container.querySelector(SELECTOR)).toBeTruthy());
  view.unmount();
  const calls = statusCalls();
  await new Promise((resolve) => setTimeout(resolve, 120));
  expect(statusCalls()).toBe(calls);
});
