/**
 * Lecture avancée : onglets de la barre latérale, palette, recherche dans le
 * code, « Called by », rechargement après édition et performance.
 *
 * Tout passe par le faux service (contrat `/api/uv/index/*`, `xrefs`, `search`),
 * donc les parcours sont ceux de l'utilisateur : clics, raccourcis, attente du
 * `202`.
 */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";
import { filterBy, highlightParts, searchFunctions } from "../lib/fuzzy";
import { setIndexPollMsForTests } from "../lib/useIndex";
import type { FunctionSummary, StringEntry } from "../api/types";

let fake: FakeService | null = null;

afterEach(() => {
  setIndexPollMsForTests(null);
  fake?.uninstall();
  fake = null;
  vi.useRealTimers();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

function readyProject(id = "p1", name = "ls") {
  return {
    id,
    name,
    size: 1000,
    sha256: "a".repeat(64),
    status: "ready" as const,
    createdAt: "2026-01-01T10:00:00.000Z",
    timeoutMs: 30 * 60 * 1000,
    elapsedMs: 10,
  };
}

function install(options: FakeServiceOptions = {}): FakeService {
  fake = new FakeService({ projects: [readyProject()], functionCount: 3, artifactDelayMs: 0, ...options }).install();
  return fake;
}

async function openWorkspace(options: FakeServiceOptions = {}) {
  const service = install(options);
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  // L'epoch arrive avec le statut du service. Tant qu'il n'est pas connu, la clé
  // d'artefact change (0 → epoch réel) et le document est rechargé : un menu
  // ouvert à ce moment-là serait refermé. On attend donc l'état réel.
  await waitFor(() => expect(view.container.querySelector("header[data-epoch]:not([data-epoch=''])")).toBeTruthy(), { timeout: 5000 });
  return { service, view };
}

describe("barre latérale à onglets", () => {
  it("Functions, Imports et Strings, avec filtre instantané", async () => {
    const { view } = await openWorkspace({
      index: {
        imports: [
          { id: "/dynamic-function/strlen", name: "strlen", library: "libc" },
          { id: "/dynamic-function/free", name: "free", library: "libc" },
        ],
        strings: [
          { address: "0x4120a8", fileOffset: 73768, section: ".rodata", encoding: "ascii", value: "total %d", length: 8 },
          { address: "0x4120c8", fileOffset: 73800, section: ".rodata", encoding: "ascii", value: "invalid", length: 7 },
        ],
      },
    });
    const user = userEvent.setup();

    // Functions (par défaut)
    expect(within(view.container).getAllByRole("option").map((o) => o.textContent).join(" ")).toContain("demo_entry");

    await user.click(screen.getByRole("button", { name: /imports/ }));
    await waitFor(() => expect(screen.getByText("strlen")).toBeTruthy());
    expect(screen.getByText("free")).toBeTruthy();

    // filtre instantané
    await user.type(screen.getByLabelText("Filter imports"), "str");
    await waitFor(() => expect(screen.queryByText("free")).toBeNull());
    expect(screen.getByText("strlen")).toBeTruthy();

    // Strings : valeur, adresse, offset, section ; clic = copie
    await user.click(screen.getByRole("button", { name: /strings/ }));
    await waitFor(() => expect(screen.getByText("total %d")).toBeTruthy());
    const row = screen.getByText("total %d").closest('[role="option"]') as HTMLElement;
    expect(row.textContent).toContain("0x4120a8");
    expect(row.textContent).toContain(".rodata");

    // le clic ouvre les utilisations ; la copie a son bouton dédié
    await user.click(row);
    await waitFor(async () => expect(await navigator.clipboard.readText()).not.toBe("total %d"));

    await user.click(within(row).getByRole("button", { name: "Copy string" }));
    await waitFor(async () => expect(await navigator.clipboard.readText()).toBe("total %d"));
  });
});

describe("palette Ctrl+P", () => {
  it("cherche par nom et par adresse, navigue au clavier et se ferme", async () => {
    const { view } = await openWorkspace();
    const user = userEvent.setup();

    fireEvent.keyDown(window, { key: "p", ctrlKey: true });
    const dialog = await screen.findByRole("dialog", { name: "Go to function" });
    const input = within(dialog).getByLabelText("Search functions") as HTMLInputElement;

    await user.type(input, "hel");
    const options = await within(dialog).findAllByRole("option");
    expect(options[0].textContent).toContain("demo_helper");

    await user.keyboard("{ArrowDown}{ArrowUp}{Enter}");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Go to function" })).toBeNull());
    await waitFor(() => expect(window.location.hash).toContain(encodeURIComponent("/function/0x1010")));

    // par adresse
    fireEvent.keyDown(window, { key: "p", ctrlKey: true });
    const again = await screen.findByRole("dialog", { name: "Go to function" });
    await user.type(within(again).getByLabelText("Search functions"), "0x1010");
    expect((await within(again).findAllByRole("option"))[0].textContent).toContain("demo_helper");

    // Échap ferme
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Go to function" })).toBeNull());

    // clic extérieur ferme aussi
    fireEvent.keyDown(window, { key: "p", ctrlKey: true });
    await screen.findByRole("dialog", { name: "Go to function" });
    fireEvent.pointerDown(document.body);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Go to function" })).toBeNull());
    expect(view.container).toBeTruthy();
  });
});

describe("recherche dans le code Ctrl+Shift+F", () => {
  it("affiche l'état d'indexation pendant un 202", async () => {
    // attente longue : l'état « Indexing… » reste affiché, donc testable
    setIndexPollMsForTests(60_000);
    await openWorkspace({ index: { searchPendingPolls: 5 } });
    const user = userEvent.setup();

    fireEvent.keyDown(window, { key: "F", ctrlKey: true, shiftKey: true });
    const dialog = await screen.findByRole("dialog", { name: "Search in code" });
    await user.type(within(dialog).getByLabelText("Search in code"), "demo");

    const indexing = await screen.findByText(/Indexing…/);
    expect(indexing.textContent).toMatch(/Indexing… \d+ \/ \d+ functions/);
  });

  it("affiche la troncature puis ouvre le résultat à la ligne", async () => {
    setIndexPollMsForTests(20);
    const { view } = await openWorkspace({ index: { searchPendingPolls: 1, truncated: true } });
    const user = userEvent.setup();

    fireEvent.keyDown(window, { key: "F", ctrlKey: true, shiftKey: true });
    const dialog = await screen.findByRole("dialog", { name: "Search in code" });
    await user.type(within(dialog).getByLabelText("Search in code"), "demo");

    expect(await screen.findByText(/Showing first \d+ results/)).toBeTruthy();
    const hits = [...dialog.querySelectorAll("button")].filter((button) => button.textContent?.includes("demo_"));
    expect(hits.length).toBeGreaterThan(0);
    // le terme est surligné dans l'extrait
    expect(hits[0].querySelector("mark")?.textContent).toBe("demo");

    await user.click(hits[0]);
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Search in code" })).toBeNull());
    await waitFor(() => expect(view.container.querySelector("[data-focus-line]")).toBeTruthy());
  });

  it("exige deux caractères", async () => {
    await openWorkspace();
    const user = userEvent.setup();

    fireEvent.keyDown(window, { key: "F", ctrlKey: true, shiftKey: true });
    const dialog = await screen.findByRole("dialog", { name: "Search in code" });
    await user.type(within(dialog).getByLabelText("Search in code"), "d");

    expect(await screen.findByText("Type at least 2 characters.")).toBeTruthy();
  });
});

describe("Called by", () => {
  it("liste les appelantes et permet de les ouvrir", async () => {
    const { view } = await openWorkspace({
      index: { xrefs: { "/function/0x1000:Code_x86_64": [{ function: "/function/0x1020:Code_x86_64", name: "demo_tail", count: 4 }] } },
    });
    const user = userEvent.setup();

    const section = await screen.findByRole("button", { name: /Called by/ });
    await waitFor(() => expect(screen.getByText("4×")).toBeTruthy());
    expect(within(section.closest("section") as HTMLElement).getByText("demo_tail")).toBeTruthy();

    await user.click(within(section.closest("section") as HTMLElement).getByText("demo_tail"));
    await waitFor(() => expect(view.container.querySelector("header")?.textContent).toContain("demo_tail"));
    expect(section).toBeTruthy();
  });
});

describe("rechargement après édition", () => {
  it("le renommage apparaît dans l'onglet Functions", async () => {
    const { service, view } = await openWorkspace();
    const user = userEvent.setup();

    // l'élément est attendu, jamais supposé présent
    const target = await waitFor(() => {
      const element = view.container.querySelector('[data-action-context-location="/function/0x1000:Code_x86_64"]');
      expect(element).toBeTruthy();
      return element as HTMLElement;
    });
    fireEvent.contextMenu(target);
    await user.click(await screen.findByRole("menuitem", { name: /^Rename/ }));
    const input = await screen.findByLabelText("New name");
    await user.clear(input);
    await user.type(input, "renamed_entry{Enter}");

    await waitFor(() =>
      expect(view.container.querySelector('[role="listbox"][aria-label="Function list"]')?.textContent).toContain(
        "renamed_entry",
      ),
    );
    // la liste est bien relue depuis le service après l'édition
    await waitFor(() =>
      expect(service.calls.filter((call) => call.url === "/api/uv/index/functions").length).toBeGreaterThanOrEqual(2),
    );
  });
});

describe("changement de projet pendant une indexation", () => {
  it("abandonne l'indexation du projet quitté", async () => {
    setIndexPollMsForTests(20);
    const service = new FakeService({
      projects: [readyProject("pA", "alpha.bin"), readyProject("pB", "beta.bin")],
      artifactDelayMs: 0,
      index: { stringsPendingPolls: 50 },
    }).install();
    fake = service;
    window.location.hash = "#/project/pA";
    const view = render(<App />);
    const user = userEvent.setup();

    await user.click(await screen.findByRole("button", { name: /strings/ }));
    const indexing = await screen.findByText(/Indexing…/);
    expect(indexing).toBeTruthy();

    const callsBeforeSwitch = service.calls.filter((call) => call.url === "/api/uv/index/strings").length;

    // on change de projet : l'indexation de A doit s'arrêter
    await act(async () => {
      window.location.hash = "#/project/pB";
      await new Promise((resolve) => setTimeout(resolve, 150));
    });
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 200));
    });

    const stringCalls = service.calls.filter((call) => call.url === "/api/uv/index/strings");
    // aucune nouvelle interrogation ne doit viser l'index du projet quitté
    expect(stringCalls.length - callsBeforeSwitch).toBeLessThanOrEqual(1);
    expect(view.container).toBeTruthy();
  });
});

describe("performance", () => {
  it("filtre 5 000 fonctions et 50 000 chaînes sans bloquer", () => {
    const functions: FunctionSummary[] = Array.from({ length: 5000 }, (_, index) => ({
      id: `/function/0x${(0x400000 + index * 16).toString(16)}:Code_x86_64`,
      name: `function_${index}`,
      address: `0x${(0x400000 + index * 16).toString(16)}`,
      size: 32,
      kind: "function",
    }));
    const strings: StringEntry[] = Array.from({ length: 50_000 }, (_, index) => ({
      address: `0x${(0x600000 + index * 8).toString(16)}`,
      fileOffset: 1000 + index,
      section: ".rodata",
      encoding: "ascii",
      value: `string number ${index} with some payload text`,
      length: 12,
    }));

    const time = <T,>(run: () => T) => {
      const started = performance.now();
      const result = run();
      return { ms: performance.now() - started, result };
    };

    const fnFilter = time(() => filterBy(functions, "function_499", (item) => [item.name, item.address]));
    const strFilter = time(() => filterBy(strings, "number 4999", (item) => [item.value]));
    const palette = time(() => searchFunctions(functions, "0x4004", 50));
    const highlight = time(() => highlightParts(strings[49999].value, "payload"));

    // valeurs mesurées dans ce test (jsdom ≈ navigateur pour du code pur)
    console.log(
      `[perf] fonctions ${functions.length} : ${fnFilter.ms.toFixed(2)} ms · ` +
        `chaînes ${strings.length} : ${strFilter.ms.toFixed(2)} ms · ` +
        `palette : ${palette.ms.toFixed(2)} ms · surlignage : ${highlight.ms.toFixed(2)} ms`,
    );

    expect(fnFilter.result.length).toBeGreaterThan(0);
    expect(strFilter.result.length).toBeGreaterThan(0);
    expect(palette.result.length).toBeGreaterThan(0);
    expect(fnFilter.ms).toBeLessThan(150);
    expect(strFilter.ms).toBeLessThan(150);
  });

  it("ne monte qu'une fenêtre de lignes pour 50 000 chaînes", async () => {
    const strings: StringEntry[] = Array.from({ length: 50_000 }, (_, index) => ({
      address: `0x${(0x600000 + index * 8).toString(16)}`,
      fileOffset: 1000 + index,
      section: ".rodata",
      encoding: "ascii",
      value: `string ${index}`,
      length: 8,
    }));
    const { service, view } = await openWorkspace({ index: { strings } });
    const user = userEvent.setup();

    await user.click(screen.getByRole("button", { name: /strings/ }));
    await waitFor(() => expect(view.container.querySelector('[aria-label="String list"]')).toBeTruthy());

    const rows = view.container.querySelectorAll('[aria-label="String list"] [role="option"]');
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.length).toBeLessThan(80);
    expect(service.calls.some((call) => call.url === "/api/uv/index/strings")).toBe(true);
  });
});
