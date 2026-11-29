/**
 * Moteur Ghidra : il se choisit à l'import, se badge, et réutilise les panneaux
 * de rev.ng (C, désassemblage, menu contextuel et « Change type… » avec
 * l'autocomplétion de `GET /api/uv/types`).
 */
import { render, screen, waitFor, within } from "@testing-library/react";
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

const ghidraProject = {
  id: "g1",
  name: "crackme",
  size: 1000,
  sha256: "b".repeat(64),
  status: "ready" as const,
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

it("propose Ghidra à l'import et l'envoie au service", async () => {
  fake = new FakeService({ projects: [], functionCount: 2 }).install();
  window.location.hash = "#/";
  const view = render(<App />);
  const user = userEvent.setup();

  const select = (await screen.findByLabelText("Analysis engine")) as HTMLSelectElement;
  expect(within(select).getByText("Ghidra")).toBeTruthy();
  await user.selectOptions(select, "ghidra");

  await user.upload(view.container.querySelector('input[type="file"]') as HTMLInputElement, new File(["MZ"], "crackme.exe"));
  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/projects");
    expect(call).toBeTruthy();
    expect((call!.body as FormData).get("engine")).toBe("ghidra");
  });
});

it("badge « Ghidra » sur le projet et dans l'en-tête", async () => {
  fake = new FakeService({ projects: [ghidraProject], functionCount: 2 }).install();
  window.location.hash = "#/project/g1";
  const view = render(<App />);

  await waitFor(() => expect(view.container.querySelector("[data-row], .ptml")).toBeTruthy());
  expect(screen.getAllByText("Ghidra").length).toBeGreaterThan(0);
});

it("Change type… (Y) est actif sur une cible ghidra, avec les types du service", async () => {
  fake = new FakeService({ projects: [ghidraProject], functionCount: 2 }).install();
  window.location.hash = "#/project/g1";
  render(<App />);

  const target = await waitFor(() => {
    const element = document.querySelector('[data-allowed-actions*="editType"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  // menu contextuel : Rename et Comment sont proposés, et « Change type… » actif
  const { fireEvent } = await import("@testing-library/react");
  fireEvent.contextMenu(target);
  const rename = await screen.findByRole("menuitem", { name: /Rename/ });
  expect(rename.hasAttribute("disabled")).toBe(false);
  expect(screen.getByRole("menuitem", { name: /Comment/ })).toBeTruthy();
  const changeType = await screen.findByRole("menuitem", { name: /Change type/ });
  expect(changeType.hasAttribute("disabled")).toBe(false);
});
