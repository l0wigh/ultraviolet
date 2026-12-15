/**
 * V5 — références en ligne (`ref?`).
 *
 * Le champ est **facultatif** : tant que le service ne le renvoie pas, rien ne
 * change à l'écran. On vérifie donc les deux cas.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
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
  id: "p1",
  name: "revchall",
  size: 4096,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

type Extra = {
  address: string;
  mnemonic?: string;
  kind?: "call" | "jump" | "cjump" | "ret" | "other";
  ref?: { kind: "string" | "data" | "function"; address: string; text: string };
};

const STRING_REF: Extra = {
  address: "0x1001846",
  mnemonic: "lea",
  kind: "other" as const,
  ref: { kind: "string" as const, address: "0x1002004", text: "password: " },
};

async function openAsm(extra: Extra[] = [STRING_REF]) {
  const service = new FakeService({ projects: [project], functionCount: 2, disasmExtra: extra }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"]')).toBeTruthy());
  return { service, view, user };
}

it("affiche la chaîne référencée entre guillemets, en commentaire", async () => {
  const { view } = await openAsm();
  const ref = await waitFor(() => {
    const element = view.container.querySelector('[data-inline-ref="string"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  // un seul `;` en tête de colonne (il est porté par le groupe de commentaires)
  expect(ref.textContent).toBe('"password: "');
  expect(ref.closest("[data-asm-comment]")?.textContent).toBe('; "password: "');
  expect(ref.getAttribute("data-inline-ref-address")).toBe("0x1002004");
  expect(ref.className).toContain("text-token-literal");
});

it("le commentaire utilisateur prime sur la référence", async () => {
  const service = new FakeService({
    projects: [project],
    functionCount: 2,
    disasmExtra: [{ ...STRING_REF, address: "0x1001846" }],
  }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"]')).toBeTruthy());

  // commentaire utilisateur sur cette instruction
  await user.click(view.container.querySelector('[data-row="0x1001846"]') as HTMLElement);
  fireEvent.keyDown(window, { key: ";" });
  const input = await screen.findByRole("textbox", { name: "Comment" });
  await user.type(input, "mine{Control>}{Enter}{/Control}");

  // depuis la mission « explication des mnémoniques », le commentaire utilisateur
  // et la référence **coexistent**, dans cet ordre (user · ref · explication)
  await waitFor(() => {
    const comment = view.container.querySelector('[data-row="0x1001846"] [data-asm-comment]');
    expect(comment).toBeTruthy();
    const text = comment!.textContent ?? "";
    // un seul `;` en tête, puis l'utilisateur, puis la référence
    expect(text).toBe('; mine · "password: "');
    expect(text.indexOf("mine")).toBeLessThan(text.indexOf('"password: "'));
  });
});

it("le clic sur la référence ouvre un aperçu, sans changer de vue ni ouvrir le Listing", async () => {
  const { view } = await openAsm();
  const ref = await waitFor(() => {
    const element = view.container.querySelector('[data-inline-ref="string"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.click(ref);
  await screen.findByRole("dialog", { name: "Reference preview" });
  // la vue ASM est conservée, aucun Listing ne s'est ouvert (ni onglet, ni volet)
  expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("true");
  expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy();
  expect(view.container.querySelector('[data-pane="listing"]')).toBeNull();
  expect(view.container.querySelector("[data-listing-pane]")).toBeNull();
});

it("sans ref (service plus ancien), la ligne reste inchangée", async () => {
  const { view } = await openAsm([{ address: "0x1001846", mnemonic: "nop", kind: "other" }]);
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"]')).toBeTruthy());
  expect(view.container.querySelector("[data-inline-ref]")).toBeNull();
});

it("sans ref, aucune erreur si le service n'envoie pas le champ", async () => {
  const service = new FakeService({ projects: [project], functionCount: 2 }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  expect(view.container.querySelector("[data-inline-ref]")).toBeNull();
});
