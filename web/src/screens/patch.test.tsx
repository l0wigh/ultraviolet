/**
 * P4 — UI du patching.
 *
 * Touches Shift+A/N/J/R interceptées **avant** `commandForKey` (qui met la
 * touche en minuscule : Shift+A déclenchait `a <addr>`), aperçu `dryRun` de
 * l'éditeur d'assembleur, onglet Patches, surlignage `uv-patched`, bandeau
 * rev.ng et édition hexadécimale.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { patchActionForKey, patchCommand } from "../lib/patch-keys";
import { patchAt } from "../lib/patch-range";
import { FakeService } from "../test/fake-service";
import type { Patch } from "../api/types";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

const project = (engine: "ghidra" | "rizin" | "revng", id = "p1") => ({
  id,
  name: "revchall",
  size: 4096,
  sha256: "f".repeat(64),
  status: "ready" as const,
  engine,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
});

const patch: Patch = {
  id: "p_000000000001",
  address: "0x1001846",
  offset: 0x846,
  original: "0f85",
  patched: "0f84",
  kind: "invert",
  source: "invert",
  at: "2026-01-01T10:00:00.000Z",
};

/** Ouvre le projet et l'onglet Disassembly, puis le listing à 0x10017c0. */
async function openListing(engine: "ghidra" | "rizin" | "revng" = "ghidra", patches: Patch[] = []) {
  const service = new FakeService({
    projects: [project(engine)],
    functionCount: 2,
    patches,
    resolveTo: { "0x10017c0": { kind: "data", address: "0x10017c0" } },
  }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  fireEvent.keyDown(window, { key: "g" });
  const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "0x10017c0{Enter}");
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy());
  return { service, view, user };
}


/** Ouvre le projet puis l'onglet **Disassembly** (désassemblage de fonction). */
async function openDisasmTab(patches: Patch[] = []) {
  const service = new FakeService({ projects: [project("ghidra")], functionCount: 2, patches }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy());
  return { service, view, user };
}

/* --- P4.1 touches --------------------------------------------------------- */

it("patchActionForKey ne répond que sur Shift + lettre", () => {
  const base = { shiftKey: true, ctrlKey: false, metaKey: false, altKey: false };
  expect(patchActionForKey({ ...base, key: "A" })).toBe("assemble");
  expect(patchActionForKey({ ...base, key: "N" })).toBe("nop");
  expect(patchActionForKey({ ...base, key: "J" })).toBe("invert");
  expect(patchActionForKey({ ...base, key: "R" })).toBe("revert");
  // sans Shift, ou avec un modificateur : aucune action de patch
  expect(patchActionForKey({ ...base, key: "A", shiftKey: false })).toBeNull();
  expect(patchActionForKey({ ...base, key: "A", ctrlKey: true })).toBeNull();
  expect(patchActionForKey({ ...base, key: "Z" })).toBeNull();
  expect(patchCommand("nop", "0x1001846")).toBe("nop 0x1001846");
  expect(patchCommand("invert", "0x1001846")).toBe("invert 0x1001846");
  expect(patchCommand("revert", "0x1001846")).toBe("unpatch 0x1001846");
  expect(patchCommand("assemble", "0x1001846")).toBeNull();
});

it("Shift+A n'envoie plus « a <addr> » (define-string)", async () => {
  const { service, view } = await openListing();
  const row = view.container.querySelector('[data-linear-row="0x10017c0"]') as HTMLElement;
  fireEvent.click(row);

  fireEvent.keyDown(window, { key: "A", shiftKey: true });

  // l'éditeur d'assembleur s'ouvre, aucune commande `a` n'est partie
  await waitFor(() => expect(view.container.querySelector("[data-patch-editor]")).toBeTruthy());
  expect(service.calls.filter((call) => call.url === "/api/uv/command")).toHaveLength(0);
});

it("Shift+N, Shift+J et Shift+R envoient nop, invert et unpatch", async () => {
  const { service, view } = await openListing();
  const row = view.container.querySelector('[data-linear-row="0x10017c0"]') as HTMLElement;
  fireEvent.click(row);

  fireEvent.keyDown(window, { key: "N", shiftKey: true });
  await waitFor(() => {
    const call = service.calls.find((entry) => entry.url === "/api/uv/command");
    expect(JSON.parse(String(call!.body)).line).toBe("nop 0x10017c0");
  });

  await waitFor(() => expect(service.calls.filter((call) => call.url === "/api/uv/command")).toHaveLength(1));
  fireEvent.keyDown(window, { key: "J", shiftKey: true });
  await waitFor(() =>
    expect(
      service.calls.some((entry) => entry.url === "/api/uv/command" && JSON.parse(String(entry.body)).line === "invert 0x10017c0"),
    ).toBe(true),
  );

  await waitFor(() => expect(service.calls.filter((call) => call.url === "/api/uv/command")).toHaveLength(2));
  fireEvent.keyDown(window, { key: "R", shiftKey: true });
  await waitFor(() =>
    expect(
      service.calls.some((entry) => entry.url === "/api/uv/command" && JSON.parse(String(entry.body)).line === "unpatch 0x10017c0"),
    ).toBe(true),
  );
});

/* --- P4.2 éditeur d'assembleur ------------------------------------------- */

it("l'éditeur d'assembleur affiche l'aperçu dryRun du service", async () => {
  const { service, view, user } = await openListing();
  fireEvent.click(view.container.querySelector('[data-linear-row="0x10017c0"]') as HTMLElement);
  fireEvent.keyDown(window, { key: "A", shiftKey: true });

  const field = (await screen.findByLabelText("Assembly")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "xor eax, eax; ret");

  await waitFor(() => {
    const preview = view.container.querySelector("[data-patch-preview]");
    expect(preview?.textContent).toContain("31 c0 c3");
    expect(preview?.textContent).toContain("(3 bytes)");
  });
  // rizin encode au plus court : le complément NOP est signalé
  await waitFor(() =>
    expect(view.container.querySelector("[data-patch-overwritten]")?.textContent).toContain("NOP"),
  );
  const dry = service.calls.find((call) => call.method === "POST" && call.url === "/api/uv/patches");
  expect(JSON.parse(String(dry!.body))).toMatchObject({ kind: "asm", dryRun: true });
});

it("assemble-failed s'affiche sous le champ sans fermer l'éditeur", async () => {
  const { service, view, user } = await openListing();
  fireEvent.click(view.container.querySelector('[data-linear-row="0x10017c0"]') as HTMLElement);
  fireEvent.keyDown(window, { key: "A", shiftKey: true });
  service.patchDryRunError = { status: 400, code: "assemble-failed", message: "Cannot assemble 'zzz'" };

  const field = (await screen.findByLabelText("Assembly")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "zzz");

  await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("Cannot assemble"));
  expect(view.container.querySelector("[data-patch-editor]")).toBeTruthy();
});

/* --- P4.3 surlignage ------------------------------------------------------ */

it("patchAt couvre la plage address → address + patched.length/2", () => {
  expect(patchAt([patch], "0x1001846")?.id).toBe(patch.id);
  expect(patchAt([patch], "0x1001847")?.id).toBe(patch.id);
  expect(patchAt([patch], "0x1001848")).toBeNull();
});

it("une ligne patchée porte la classe uv-patched et son title", async () => {
  const { view } = await openListing("ghidra", [{ ...patch, address: "0x10017c0", offset: 0x7c0 }]);
  await waitFor(() => {
    const marked = view.container.querySelector('[data-uv-patched="true"]') as HTMLElement | null;
    expect(marked?.className).toContain("uv-patched");
    expect(marked?.getAttribute("title")).toContain("patched:");
  });
});

/* --- P4.4 onglet Patches -------------------------------------------------- */

it("l'onglet Patches liste, révoque et expose les exports", async () => {
  const { service, view, user } = await openListing("ghidra", [patch]);

  await user.click(screen.getByRole("button", { name: /^patches/i }));
  const row = await waitFor(() => {
    const element = view.container.querySelector('[data-patch-row]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  expect(row.textContent).toContain("0x1001846");
  expect(row.textContent).toContain("0f85");

  // exports : liens directs vers les routes du contrat
  const binary = screen.getByRole("link", { name: "Export binary" }) as HTMLAnchorElement;
  const dif = screen.getByRole("link", { name: "Export .dif" }) as HTMLAnchorElement;
  expect(binary.getAttribute("href")).toBe("/api/uv/patches/export");
  expect(dif.getAttribute("href")).toBe("/api/uv/patches/export?format=dif");

  // revert ligne par ligne d'abord (ensuite la liste est vide, « Revert all »
  // serait désactivé), puis revert global sur un second service
  await user.click(within(row).getByRole("button", { name: /Revert 0x1001846/i }));
  await waitFor(() =>
    expect(service.calls.some((call) => call.method === "DELETE" && call.url === `/api/uv/patches/${patch.id}`)).toBe(true),
  );

  view.unmount();
  fake?.uninstall();
  window.localStorage.clear();
  const second = await openListing("ghidra", [patch]);
  await second.user.click(screen.getByRole("button", { name: /^patches/i }));
  await waitFor(() => expect(second.view.container.querySelector("[data-patch-row]")).toBeTruthy());
  await second.user.click(screen.getByRole("button", { name: "Revert all" }));
  await waitFor(() =>
    expect(second.service.calls.some((call) => call.method === "DELETE" && call.url === "/api/uv/patches")).toBe(true),
  );
});

/* --- P4.6 bandeau rev.ng -------------------------------------------------- */

it("le bandeau stale n'apparaît qu'avec au moins un patch", async () => {
  // sans patch : aucun bandeau, même en stale
  const without = await openListing("revng");
  await waitFor(() => expect(without.view.container.querySelector("[data-patch-banner]")).toBeNull());
  without.view.unmount();
  fake?.uninstall();
  window.localStorage.clear();

  const { view, user } = await openListing("revng", [patch]);
  // design v2 : le bandeau vit en haut du panneau C
  await user.click(screen.getByRole("button", { name: "C" }));
  await waitFor(() => expect(view.container.querySelector("[data-patch-banner]")).toBeTruthy());
  expect(view.container.querySelector("[data-patch-banner]")?.textContent).toContain("not in the C yet");
});

/* --- P4.5 hex éditable ---------------------------------------------------- */

it("E puis deux chiffres hexadécimaux envoient un seul patch d'octets", async () => {
  const { service, view, user } = await openListing();
  await user.click(screen.getByRole("button", { name: "Hex" }));
  const cells = await waitFor(() => {
    const found = view.container.querySelectorAll("[data-byte]");
    expect(found.length).toBeGreaterThan(0);
    return found;
  });
  fireEvent.mouseDown(cells[0] as HTMLElement);
  fireEvent.keyDown(window, { key: "e" });
  await waitFor(() => expect(view.container.querySelector("[data-hex-overwrite]")).toBeTruthy());
  fireEvent.keyDown(window, { key: "9" });
  fireEvent.keyDown(window, { key: "0" });
  fireEvent.keyDown(window, { key: "Enter" });

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/patches");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({ kind: "bytes", bytes: "90" });
  });
});

/* --- Compléments : surlignage Disasm / Hex, Shift+A dans le Disasm --------- */

it("une instruction patchée est surlignée dans le désassemblage", async () => {
  // le désassemblage simulé démarre à 0x1000 : le patch couvre la 1ʳᵉ ligne
  const { view } = await openDisasmTab([{ ...patch, address: "0x1000", offset: 0x0, patched: "90909090" }]);

  const marked = await waitFor(() => {
    const element = view.container.querySelector('[data-pane="asm"] [data-uv-patched="true"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  expect(marked.className).toContain("uv-patched");
  expect(marked.getAttribute("title")).toBe("patched: 0f85 → 90909090");
});

it("seuls les octets du patch sont surlignés dans le Hex", async () => {
  // deux octets patchés à l'offset 2 (le Hex affiche les offsets du fichier)
  const { view, user } = await openListing("ghidra", [{ ...patch, address: "0x1000002", offset: 2, patched: "9090" }]);
  await user.click(screen.getByRole("button", { name: "Hex" }));

  const marked = await waitFor(() => {
    const found = view.container.querySelectorAll("[data-byte][data-uv-patched='true']");
    expect(found.length).toBe(2);
    return found;
  });
  const offsets = [...marked].map((element) => element.getAttribute("data-byte"));
  expect(offsets).toEqual(["2", "3"]);
  // les voisins immédiats ne sont pas marqués
  expect(view.container.querySelector('[data-byte="1"][data-uv-patched]')).toBeNull();
  expect(view.container.querySelector('[data-byte="4"][data-uv-patched]')).toBeNull();
  expect((marked[0] as HTMLElement).className).toContain("uv-patched");
});

it("Shift+A dans le désassemblage ouvre l'éditeur et envoie un dryRun", async () => {
  const { service, view, user } = await openDisasmTab();

  // on sélectionne une ligne du désassemblage puis Shift+A
  const row = view.container.querySelector('[data-pane="asm"] [data-row]') as HTMLElement;
  fireEvent.click(row);
  fireEvent.keyDown(window, { key: "A", shiftKey: true });

  const field = (await screen.findByLabelText("Assembly")) as HTMLInputElement;
  expect(field.value.length).toBeGreaterThan(0);
  await user.clear(field);
  await user.type(field, "xor eax, eax; ret");

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/patches");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({ kind: "asm", dryRun: true });
  });
  // aucun `a <addr>` n'est parti (Shift+A ne doit plus être une define-string)
  expect(service.calls.filter((entry) => entry.url === "/api/uv/command")).toHaveLength(0);
});

/* --- Finitions demandées après la preuve navigateur ----------------------- */

it("ouvrir l'éditeur garde la ligne éditée à l'écran (block: nearest)", async () => {
  const { view } = await openListing();
  const row = view.container.querySelector('[data-linear-row="0x10017c0"]') as HTMLElement;
  fireEvent.click(row);

  // jsdom n'implémente pas scrollIntoView : on observe l'appel
  const calls: { target: HTMLElement; options: unknown }[] = [];
  const original = Element.prototype.scrollIntoView;
  Element.prototype.scrollIntoView = function scrollIntoView(this: Element, options?: unknown) {
    calls.push({ target: this as HTMLElement, options });
  };
  try {
    fireEvent.keyDown(window, { key: "A", shiftKey: true });
    await waitFor(() => expect(view.container.querySelector("[data-patch-editor]")).toBeTruthy());
    await waitFor(() => expect(calls.length).toBeGreaterThan(0));
  } finally {
    Element.prototype.scrollIntoView = original;
  }

  const edited = calls.find((call) => call.target.getAttribute("data-linear-row") === "0x10017c0");
  expect(edited).toBeTruthy();
  expect(edited!.options).toEqual({ block: "nearest" });
});

it("l'éditeur est rendu au-dessus de la liste, avec une hauteur naturelle", async () => {
  const { view } = await openListing();
  fireEvent.click(view.container.querySelector('[data-linear-row="0x10017c0"]') as HTMLElement);
  fireEvent.keyDown(window, { key: "A", shiftKey: true });

  const editor = await waitFor(() => {
    const element = view.container.querySelector("[data-patch-editor]") as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  // au-dessus du défilement : l'éditeur n'est jamais rogné par le panneau du bas
  const scroller = view.container.querySelector('[data-pane="listing"]') as HTMLElement;
  expect(editor.compareDocumentPosition(scroller) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(editor.className).toContain("shrink-0");
});

it("l'onglet Patches a son propre libellé de filtre", async () => {
  const { view, user } = await openListing("ghidra", [patch]);
  await user.click(screen.getByRole("button", { name: /^patches/i }));
  await waitFor(() => expect(view.container.querySelector("[data-patch-row]")).toBeTruthy());
  expect(screen.getByPlaceholderText("Filter patches")).toBeTruthy();
  expect(screen.queryByPlaceholderText("Filter segments")).toBeNull();
});

it("une ligne patchée garde un glyphe ambre, y compris sélectionnée", async () => {
  const { view } = await openListing("ghidra", [{ ...patch, address: "0x10017c0", offset: 0x7c0 }]);
  const row = await waitFor(() => {
    const element = view.container.querySelector('[data-linear-row="0x10017c0"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });

  // marqueur indépendant du fond : un glyphe plein dans la gouttière
  const glyph = row.querySelector("[data-patched-glyph]");
  expect(glyph?.textContent).toBe("●");

  // et il survit à la sélection (le fond change, le glyphe reste)
  fireEvent.click(row.querySelector("[data-row]") as HTMLElement);
  const line = await waitFor(() => {
    const element = row.querySelector("[data-row][data-selected='true']") as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  expect(line.querySelector("[data-patched-glyph]")?.textContent).toBe("●");
  expect(line.className).toContain("uv-patched");
});
