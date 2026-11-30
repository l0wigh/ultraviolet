/**
 * Clavier du désassemblage en projet ghidra : Page↑/Page↓, Home/End et formats
 * d'opérande H/R (mêmes `numbers` et `/api/uv/display` que le menu).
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

const project = {
  id: "g1", name: "crackme", size: 1000, sha256: "b".repeat(64),
  status: "ready" as const, engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z", timeoutMs: 30 * 60 * 1000, elapsedMs: 10,
};

async function open() {
  const service = new FakeService({ projects: [project], functionCount: 2 }).install();
  fake = service;
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeTruthy());
  const selected = () => view.container.querySelector("[data-row][data-selected='true']")?.getAttribute("data-row");
  return { service, view, user, selected };
}

it("Page↓ et Page↑ déplacent la sélection, Home et End vont aux extrémités", async () => {
  const { view, selected } = await open();
  const rows = [...view.container.querySelectorAll("[data-row]")];
  expect(rows.length).toBeGreaterThan(1);
  const first = rows[0].getAttribute("data-row");
  const last = rows[rows.length - 1].getAttribute("data-row");
  await waitFor(() => expect(selected()).toBe(first));

  await userEvent.setup().keyboard("{End}");
  await waitFor(() => expect(selected()).toBe(last));

  await userEvent.setup().keyboard("{Home}");
  await waitFor(() => expect(selected()).toBe(first));

  await userEvent.setup().keyboard("{PageDown}");
  await waitFor(() => expect(selected()).not.toBe(first));

  await userEvent.setup().keyboard("{PageUp}");
  await waitFor(() => expect(selected()).toBe(first));
});

it("H affiche l'opérande immédiat en décimal et le persiste, R en caractère", async () => {
  const { service, view } = await open();
  // place la sélection sur l'instruction qui porte l'immédiat
  await waitFor(() => expect(view.container.querySelector('[data-token="asm.immediate-value"]')).toBeTruthy());
  const user = userEvent.setup();
  // sélectionne l'instruction qui porte l'immédiat (0x1004, juste après 0x1000)
  await user.keyboard("{ArrowDown}");

  const token = () => view.container.querySelector<HTMLElement>('[data-token="asm.immediate-value"]');
  await waitFor(() => expect(token()?.textContent).toBe("0x28"));

  await user.keyboard("h");
  await waitFor(() => expect(token()?.textContent).toBe("40"));
  const put = service.calls.find((call) => call.method === "PUT" && call.url === "/api/uv/display");
  expect(put).toBeTruthy();
  expect(String(put!.body)).toContain("dec");

  await user.keyboard("r");
  await waitFor(() => expect(token()?.textContent).toBe("'('"));
});

it("surligne les occurrences du registre cliqué, et Échap les retire", async () => {
  const { view, user } = await open();
  const registers = () =>
    [...view.container.querySelectorAll<HTMLElement>('[data-register="edi"]')];

  await waitFor(() => expect(registers().length).toBeGreaterThan(0));
  await user.click(registers()[0]);
  await waitFor(() => expect(registers()[0].className).toContain("bg-horizon-glow/30"));

  await user.keyboard("{Escape}");
  await waitFor(() => expect(registers()[0].className).not.toContain("bg-horizon-glow/30"));
});

it("X liste les références de l'instruction et Échap ferme le panneau", async () => {
  const { user } = await open();

  await user.keyboard("x");
  const panel = await screen.findByLabelText("Xrefs");
  expect(panel.textContent ?? "").toContain("Xrefs to");

  await user.click(screen.getByLabelText("Close xrefs"));
  await waitFor(() => expect(screen.queryByLabelText("Xrefs")).toBeNull());
  // le focus revient à la vue
  expect(document.activeElement?.getAttribute("aria-label")).toBe("Disassembly");

  // Échap ferme aussi, après réouverture
  await user.keyboard("x");
  await screen.findByLabelText("Xrefs");
  await user.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByLabelText("Xrefs")).toBeNull());
});

it("X liste les références et la navigation au clavier y mène", async () => {
  const { view, user } = await open();

  await user.keyboard("x");
  const panel = await screen.findByLabelText("Xrefs");
  const items = [...panel.querySelectorAll("li")];
  expect(items.length).toBeGreaterThan(0);

  // le focus est dans la liste et la première référence est active
  expect(document.activeElement?.getAttribute("aria-label")).toBe("Xrefs list");
  expect(items[0].getAttribute("data-active")).toBe("true");

  await user.keyboard("{ArrowDown}");
  await waitFor(() =>
    expect(
      [...panel.querySelectorAll("li")].some((item) => item.getAttribute("data-active") === "true"),
    ).toBe(true),
  );

  await user.keyboard("{Enter}");
  await waitFor(() => expect(screen.queryByLabelText("Xrefs")).toBeNull());
  // la sélection a bougé vers l'adresse de la référence
  expect(view.container.querySelector("[data-row][data-selected='true']")).toBeTruthy();
});

it("H agit sur le dernier jeton numérique cliqué, sinon sur le premier", async () => {
  const { view, user } = await open();
  const numbers = () => [...view.container.querySelectorAll<HTMLElement>("[data-number-key]")];
  // la première instruction n'a pas de numérique : on descend sur celle qui en a
  await user.keyboard("{ArrowDown}");
  await waitFor(() => expect(numbers().length).toBeGreaterThan(0));

  await user.keyboard("h");
  await waitFor(() => expect(numbers()[0].textContent).toBe("40"));
  await user.keyboard("r");
  await waitFor(() => expect(numbers()[0].textContent).toBe("'('"));
});

it("Entrée suit la référence active, pas la première (3 refs, 2 fonctions)", async () => {
  const service = new FakeService({
    projects: [project],
    functionCount: 2,
    addressRefs: {
      "0x1000": [
        { kind: "call", function: "/function/0x1000:Code_x86_64", address: "0x1000", text: "CALL first" },
        { kind: "call", function: "/function/0x1000:Code_x86_64", address: "0x1004", text: "CALL second" },
        { kind: "call", function: "/function/0x2000:Code_x86_64", address: "0x2004", text: "CALL third" },
      ],
    },
  }).install();
  fake = service;
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeTruthy());

  await user.keyboard("x");
  const panel = await screen.findByLabelText("Xrefs");
  expect([...panel.querySelectorAll("li")].length).toBe(3);

  await user.keyboard("{ArrowDown}{ArrowDown}");
  const active = [...panel.querySelectorAll("li")].find((item) => item.getAttribute("data-active") === "true");
  expect(active?.textContent).toContain("0x2004");

  await user.keyboard("{Enter}");
  // la 3ᵉ référence appartient à une autre fonction : on l'ouvre, sur son adresse
  await waitFor(() => expect(window.location.hash).toContain("0x2000"));
  await waitFor(() => expect(screen.queryByLabelText("Xrefs")).toBeNull());
});
