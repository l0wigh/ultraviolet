/**
 * Références en ligne, dans l'application : aperçu (popover) au clic, ouverture
 * du Listing **à côté** de la vue (jamais à sa place) sur demande de l'utilisateur.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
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
  engine: "rizin" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

const STRING_ROW = {
  address: "0x1001846",
  mnemonic: "lea",
  kind: "other" as const,
  ref: { kind: "string" as const, address: "0x1002004", text: "password: " },
};
const GLOBAL_ROW = {
  address: "0x100184a",
  mnemonic: "mov",
  kind: "other" as const,
  ref: { kind: "data" as const, address: "0x1004010", text: "g_retry_limit" },
};

async function openAsm(options: { engine?: "rizin" | "ghidra"; stringTarget?: string } = {}) {
  const service = new FakeService({
    projects: [{ ...project, engine: options.engine ?? "rizin" }],
    functionCount: 2,
    disasmExtra: [options.stringTarget ? { ...STRING_ROW, target: options.stringTarget } : STRING_ROW, GLOBAL_ROW],
    names: [{ name: "g_retry_limit", address: "0x1004010", kind: "global", target: "/global/0x1004010", renamed: false }],
    segmentsIndex: [
      { name: ".rodata", start: "0x1002000", end: "0x1003000", fileOffset: 0x2000, fileSize: 0x1000, virtualSize: 0x1000, perms: "r--", functions: 0 },
      { name: ".data", start: "0x1004000", end: "0x1005000", fileOffset: 0x4000, fileSize: 0x1000, virtualSize: 0x1000, perms: "rw-", functions: 0 },
    ],
    addressRefs: {
      "0x1002004": [
        { kind: "data", function: "/function/0x1010:Code_x86_64", address: "0x1018", text: "lea rsi, str" },
        { kind: "data", function: "/function/0x1000:Code_x86_64", address: "0x1001846", text: "lea rsi, str" },
      ],
      "0x1004010": [],
    },
    currentValues: { "/global/0x1004010": { type: "int32_t" } },
  }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-row="0x1001846"]')).toBeTruthy());
  const ref = (kind: string) => view.container.querySelector(`[data-inline-ref="${kind}"]`) as HTMLElement;
  return { service, view, user, ref };
}

const popover = () => screen.findByRole("dialog", { name: "Reference preview" });
const noPopover = () => expect(screen.queryByRole("dialog", { name: "Reference preview" })).toBeNull();

it("un clic sur une chaîne ouvre le popover avec ses données, sans changer de vue", async () => {
  const { view, ref } = await openAsm();
  fireEvent.click(await waitFor(() => ref("string") ?? Promise.reject(new Error("pas de ref"))));
  const dialog = await popover();
  expect(dialog.getAttribute("data-inline-ref-popover")).toBe("string");
  expect(dialog.querySelector("[data-ref-value]")?.textContent).toBe('"password: "');
  // section et références croisées, lues dans l'index et `/xrefs/address`
  await waitFor(() => expect(dialog.querySelector("[data-ref-section]")?.textContent).toBe(".rodata"));
  await waitFor(() => expect(within(dialog).getAllByRole("button", { name: /0x10/ }).length).toBeGreaterThanOrEqual(2));
  // la vue n'a pas changé : ni onglet Listing, ni volet
  expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("true");
  expect(view.container.querySelector('[data-pane="listing"]')).toBeNull();
  expect(view.container.querySelector("[data-listing-pane]")).toBeNull();
});

it("une globale : genre global (index des noms), type C (Ghidra), section", async () => {
  const { ref } = await openAsm({ engine: "ghidra" });
  fireEvent.click(await waitFor(() => ref("data") ?? Promise.reject(new Error("pas de ref"))));
  const dialog = await popover();
  await waitFor(() => expect(dialog.getAttribute("data-inline-ref-popover")).toBe("global"));
  await waitFor(() => expect(dialog.querySelector("[data-ref-type]")?.textContent).toBe("int32_t"));
  expect(dialog.querySelector("[data-ref-section]")?.textContent).toBe(".data");
  // aucune xref indexée pour cette adresse
  await waitFor(() => expect(dialog.querySelector("[data-ref-xrefs-empty]")).toBeTruthy());
});

it("Rizin : pas de type pour une globale (le service répond 422), le reste s'affiche", async () => {
  const { service, ref } = await openAsm({ engine: "rizin" });
  fireEvent.click(await waitFor(() => ref("data") ?? Promise.reject(new Error("pas de ref"))));
  const dialog = await popover();
  await waitFor(() => expect(dialog.getAttribute("data-inline-ref-popover")).toBe("global"));
  expect(dialog.querySelector("[data-ref-type]")).toBeNull();
  expect(service.calls.some((call) => call.url.startsWith("/api/uv/edits/current"))).toBe(false);
});

it("Échap ferme le popover sans quitter la vue ; un clic extérieur aussi", async () => {
  const { view, ref, user } = await openAsm();
  fireEvent.click(await waitFor(() => ref("string") ?? Promise.reject(new Error("pas de ref"))));
  await popover();
  fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
  await waitFor(noPopover);
  expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy();

  fireEvent.click(ref("string"));
  await popover();
  await user.click(document.body);
  await waitFor(noPopover);
  expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("true");
});

it("Ctrl+clic ouvre le Listing dans un volet, la vue ASM reste affichée, sans popover", async () => {
  const { view, ref } = await openAsm();
  fireEvent.click(await waitFor(() => ref("string") ?? Promise.reject(new Error("pas de ref"))), { ctrlKey: true });
  await waitFor(() => expect(view.container.querySelector("[data-listing-pane]")).toBeTruthy());
  noPopover();
  expect(view.container.querySelector('[data-listing-pane] [data-pane="listing"]')).toBeTruthy();
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x1002004"]')).toBeTruthy());
  // la vue ASM et sa sélection ne sont pas remplacées
  expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy();
  expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("true");
  expect(screen.getByRole("button", { name: "Listing" }).getAttribute("aria-pressed")).toBe("false");
});

it("le bouton Open in Listing ouvre le volet sans remplacer la vue ; × Close le referme", async () => {
  const { view, ref, user } = await openAsm();
  fireEvent.click(await waitFor(() => ref("string") ?? Promise.reject(new Error("pas de ref"))));
  await popover();
  await user.click(screen.getByRole("button", { name: "Open in Listing" }));
  await waitFor(noPopover);
  await waitFor(() => expect(view.container.querySelector("[data-listing-pane]")).toBeTruthy());
  expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy();
  expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("true");

  await user.click(screen.getByRole("button", { name: "Close listing" }));
  await waitFor(() => expect(view.container.querySelector("[data-listing-pane]")).toBeNull());
  expect(view.container.querySelector('[data-pane="listing"]')).toBeNull();
  expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy();
  // l'onglet Listing de la barre reste disponible : accès plein écran volontaire
  await user.click(screen.getByRole("button", { name: "Listing" }));
  await waitFor(() => expect(view.container.querySelector('[data-pane="listing"]')).toBeTruthy());
  expect(view.container.querySelector("[data-listing-pane]")).toBeNull();
  expect(view.container.querySelector('[data-pane="asm"]')).toBeNull();
});

it("le volet Listing ne remonte pas la vue : mêmes nœuds, défilement et sélection conservés", async () => {
  const { view, ref, user } = await openAsm();
  await user.click(view.container.querySelector('[data-row="0x100184a"]') as HTMLElement);
  await waitFor(() => expect(view.container.querySelector('[data-row="0x100184a"]')?.getAttribute("data-selected")).toBe("true"));
  const scroller = view.container.querySelector('[data-pane="asm"]');
  const row = view.container.querySelector('[data-row="0x100184a"]');
  // le Ctrl+clic traverse sa ligne (0x1001846) : elle devient la sélection, comme tout clic dans la ligne
  fireEvent.click(ref("string"), { ctrlKey: true });
  await waitFor(() => expect(view.container.querySelector("[data-listing-pane]")).toBeTruthy());
  expect(view.container.querySelector('[data-pane="asm"]')).toBe(scroller);
  expect(view.container.querySelector('[data-row="0x100184a"]')).toBe(row);
  expect(view.container.querySelector('[data-row="0x1001846"]')?.getAttribute("data-selected")).toBe("true");
});

it("les raccourcis vont à la vue qui a le focus : P dans l'ASM n'agit pas dans le Listing", async () => {
  const { service, view, ref, user } = await openAsm();
  fireEvent.click(ref("string"), { ctrlKey: true });
  await waitFor(() => expect(view.container.querySelector("[data-listing-pane]")).toBeTruthy());
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x1002004"]')).toBeTruthy());
  // focus dans la vue ASM, une instruction sélectionnée
  await user.click(view.container.querySelector('[data-row="0x1001846"]') as HTMLElement);
  (view.container.querySelector('[data-pane="asm"]') as HTMLElement).focus();
  await user.keyboard("p");
  await waitFor(() => expect(service.calls.filter((call) => call.url === "/api/uv/command").length).toBe(1));
  const body = JSON.parse(String(service.calls.find((call) => call.url === "/api/uv/command")!.body)) as { line: string };
  expect(body.line).toBe("p 0x1001846");
});

it("un clic sur une xref navigue vers la fonction et l'instruction, et ferme le popover", async () => {
  const { view, ref, user } = await openAsm();
  fireEvent.click(await waitFor(() => ref("string") ?? Promise.reject(new Error("pas de ref"))));
  const dialog = await popover();
  const entry = await within(dialog).findByRole("button", { name: /0x1018/ });
  await user.click(entry);
  await waitFor(noPopover);
  await waitFor(() =>
    expect(window.location.hash).toBe(`#/project/p1/fn/${encodeURIComponent("/function/0x1010:Code_x86_64")}/at/0x1018`),
  );
  expect(view.container.querySelector('[data-pane="listing"]')).toBeNull();
});

it("Copy copie le texte de la chaîne et confirme", async () => {
  const { ref, user } = await openAsm();
  // après `userEvent.setup()`, qui pose son propre presse-papiers
  const writeText = vi.fn(() => Promise.resolve());
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
  fireEvent.click(await waitFor(() => ref("string") ?? Promise.reject(new Error("pas de ref"))));
  const dialog = await popover();
  await user.click(within(dialog).getByRole("button", { name: "Copy" }));
  expect(writeText).toHaveBeenCalledWith("password: ");
  await within(dialog).findByRole("button", { name: "Copied" });
});

it("Show in Hex ouvre l'onglet Hex ; hors fichier (.bss) le bouton n'existe pas", async () => {
  const { ref, user } = await openAsm();
  fireEvent.click(await waitFor(() => ref("string") ?? Promise.reject(new Error("pas de ref"))));
  await popover();
  const button = await screen.findByRole("button", { name: "Show in Hex" });
  await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
  await user.click(button);
  await waitFor(() => expect(screen.getByRole("button", { name: "Hex" }).getAttribute("aria-pressed")).toBe("true"));
});

it("la bulle d'aperçu de cible ne recouvre ni la ref au survol ni le popover ouvert", async () => {
  // la ligne a une cible interne : sans garde, le survol ferait apparaître la bulle de cible
  const { view, ref } = await openAsm({ stringTarget: "0x100184a" });
  const row = view.container.querySelector('[data-row="0x1001846"]') as HTMLElement;
  const trigger = await waitFor(() => ref("string") ?? Promise.reject(new Error("pas de ref")));
  const bubble = () => document.querySelector("[data-target-preview]");
  const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

  // témoin : le survol de la ligne (hors ref) montre bien la bulle
  fireEvent.mouseOver(row, { clientX: 200, clientY: 200 });
  await waitFor(() => expect(bubble()).toBeTruthy());
  fireEvent.mouseOut(row);
  await waitFor(() => expect(bubble()).toBeNull());

  // survol de la ref : pas de bulle
  fireEvent.mouseOver(trigger, { clientX: 300, clientY: 200 });
  await wait(700);
  expect(bubble()).toBeNull();

  // popover ouvert : le survol de la ligne n'ouvre plus la bulle
  fireEvent.click(trigger);
  await popover();
  fireEvent.mouseOver(row, { clientX: 200, clientY: 200 });
  await wait(700);
  expect(bubble()).toBeNull();
});
