/**
 * Édition dans l'interface : renommer, commenter, undo/redo.
 *
 * Tout passe par la vraie couche `src/api` contre le faux service du contrat :
 * les parcours testés sont ceux de l'utilisateur (menu contextuel, raccourcis,
 * boutons), pas des appels de fonction internes.
 */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";
import type { Edit } from "../api/types";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

function readyProject() {
  return {
    id: "p1",
    name: "ls",
    size: 1000,
    sha256: "a".repeat(64),
    status: "ready" as const,
    engine: "rizin" as const,
    createdAt: "2026-01-01T10:00:00.000Z",
    timeoutMs: 30 * 60 * 1000,
    elapsedMs: 10,
  };
}

const TARGET = "/function/0x1000:Code_x86_64";

/** Ouvre l'espace de travail du projet et attend le PTML du C. */
async function openWorkspace(options: FakeServiceOptions = {}) {
  fake = new FakeService({ projects: [readyProject()], functionCount: 3, artifactDelayMs: 0, ...options }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);

  await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy(), { timeout: 5000 });
  // le contenu doit être stabilisé : le menu se ferme à tout rechargement
  // (la vue rizin-ghidra affiche le nom sans le préfixe d'index `demo_`)
  await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')?.textContent).toContain("entry"), {
    timeout: 5000,
  });
  return view;
}

function target(view: ReturnType<typeof render>): HTMLElement {
  // chemin Rizin : la fonction est rendue comme jeton C (`data-token`) ; le
  // chemin PTML portait `data-action-context-location`.
  const element =
    view.container.querySelector(`[data-action-context-location="${TARGET}"]`) ??
    view.container.querySelector('[data-token="c.function"]');
  expect(element).toBeTruthy();
  return element as HTMLElement;
}

/** Attend que le panneau affiche du contenu (après un rechargement, il repasse par « Loading… »). */
async function waitPanel(view: ReturnType<typeof render>) {
  await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy(), { timeout: 5000 });
}

/** Noms affichés dans la liste latérale (le préfixe est le type de fonction). */
function listNames(): string[] {
  return screen.getAllByRole("option").map((option) => (option.textContent ?? "").replace(/^[ƒti]/, "").replace(/\s*0x[0-9a-f]+$/i, "").trim());
}

function editCalls(service: FakeService) {
  return service.calls.filter((call) => call.url === "/api/uv/edits" && call.method === "POST");
}

describe("renommer", () => {
  it("menu contextuel, champ prérempli, Entrée valide et la liste suit", async () => {
    const view = await openWorkspace();
    const service = fake!;
    const user = userEvent.setup();

    expect(listNames()).toContain("demo_entry");

    fireEvent.contextMenu(target(view), { clientX: 30, clientY: 50 });
    const menu = await screen.findByRole("menu");
    // menu du chemin rizin-ghidra : signature, commentaire, renommage
    expect(within(menu).getByRole("menuitem", { name: /^Edit signature/ })).toBeTruthy();
    expect(within(menu).getByRole("menuitem", { name: /^Comment function/ })).toBeTruthy();

    await user.click(within(menu).getByRole("menuitem", { name: /^Rename/ }));

    const input = (await screen.findByLabelText("New name")) as HTMLInputElement;
    // prérempli avec le nom courant affiché par la vue rizin (`entry`, sans préfixe d'index)
    expect(input.value).toBe("entry");

    await user.clear(input);
    await user.type(input, "my_entry{Enter}");

    await waitFor(() => expect(editCalls(service)).toHaveLength(1));
    expect(JSON.parse(String(editCalls(service)[0].body))).toEqual({
      action: "rename",
      target: TARGET,
      value: "my_entry",
    });

    // le renommage apparaît tout de suite dans la liste latérale
    await waitFor(() => expect(listNames()).toContain("my_entry"));
    expect(screen.queryByLabelText("New name")).toBeNull();
  });

  it("raccourci N sur la cible survolée", async () => {
    const view = await openWorkspace();
    const user = userEvent.setup();

    fireEvent.click(target(view));
    await user.keyboard("n");

    expect(await screen.findByLabelText("New name")).toBeTruthy();
  });

  it("Échap annule sans rien envoyer", async () => {
    const view = await openWorkspace();
    const service = fake!;
    const user = userEvent.setup();

    fireEvent.contextMenu(target(view), { clientX: 30, clientY: 50 });
    await user.click(await screen.findByRole("menuitem", { name: /^Rename/ }));
    await screen.findByLabelText("New name");

    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByLabelText("New name")).toBeNull());
    expect(editCalls(service)).toHaveLength(0);
  });

  it("invalid-name : message du service sous le champ", async () => {
    const view = await openWorkspace();
    const user = userEvent.setup();

    fireEvent.contextMenu(target(view), { clientX: 30, clientY: 50 });
    await user.click(await screen.findByRole("menuitem", { name: /^Rename/ }));
    const input = await screen.findByLabelText("New name");
    await user.clear(input);
    await user.type(input, "1pas_un_nom{Enter}");

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Not a valid C identifier");
    expect(screen.getByLabelText("New name")).toBeTruthy(); // le champ reste ouvert
  });

  it("name-conflict : message du service sous le champ", async () => {
    const view = await openWorkspace();
    const user = userEvent.setup();

    fireEvent.contextMenu(target(view), { clientX: 30, clientY: 50 });
    await user.click(await screen.findByRole("menuitem", { name: /^Rename/ }));
    const input = await screen.findByLabelText("New name");
    await user.clear(input);
    await user.type(input, "demo_helper{Enter}");

    expect((await screen.findByRole("alert")).textContent).toContain("already used");
  });
});

describe("commenter", () => {
  it("raccourci ; puis Ctrl+Entrée envoie le commentaire", async () => {
    const view = await openWorkspace();
    const service = fake!;
    const user = userEvent.setup();

    fireEvent.contextMenu(target(view), { clientX: 30, clientY: 50 });
    await user.click(await screen.findByRole("menuitem", { name: /^Comment function/ }));
    const area = await screen.findByLabelText("Comment");
    await user.click(area);
    await user.type(area, "returns the length");
    await user.keyboard("{Control>}{Enter}{/Control}");

    await waitFor(() => expect(editCalls(service)).toHaveLength(1));
    expect(JSON.parse(String(editCalls(service)[0].body))).toMatchObject({
      action: "comment",
      target: TARGET,
      value: "returns the length",
    });
  });

  it("un commentaire vide supprime le commentaire", async () => {
    const view = await openWorkspace();
    const service = fake!;
    const user = userEvent.setup();

    fireEvent.contextMenu(target(view), { clientX: 30, clientY: 50 });
    await user.click(await screen.findByRole("menuitem", { name: /^Comment function/ }));
    const area = await screen.findByLabelText("Comment");
    await user.click(area);
    await user.keyboard("{Control>}{Enter}{/Control}");

    await waitFor(() => expect(editCalls(service)).toHaveLength(1));
    expect(JSON.parse(String(editCalls(service)[0].body))).toMatchObject({ action: "comment", value: "" });
  });
});

describe("undo / redo", () => {
  async function rename(view: ReturnType<typeof render>, name: string) {
    const user = userEvent.setup();
    await waitPanel(view);
    fireEvent.contextMenu(target(view), { clientX: 30, clientY: 50 });
    await user.click(await screen.findByRole("menuitem", { name: /^Rename/ }));
    const input = await screen.findByLabelText("New name");
    await user.clear(input);
    await user.type(input, `${name}{Enter}`);
    await waitFor(() => expect(screen.queryByLabelText("New name")).toBeNull());
    // le PTML rechargé porte le nouveau nom : c'est la preuve que le panneau est stable
    await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')?.textContent).toContain(name), {
      timeout: 5000,
    });
  }

  it("boutons désactivés sans historique, puis Undo/Redo avec info-bulle", async () => {
    const view = await openWorkspace();

    const undo = await screen.findByRole("button", { name: "Undo" });
    const redo = await screen.findByRole("button", { name: "Redo" });
    expect((undo as HTMLButtonElement).disabled).toBe(true);
    expect((redo as HTMLButtonElement).disabled).toBe(true);
    expect(undo.getAttribute("title")).toBe("Nothing to undo");

    await rename(view, "my_entry");

    await waitFor(() => expect((screen.getByRole("button", { name: "Undo" }) as HTMLButtonElement).disabled).toBe(false));
    expect(screen.getByRole("button", { name: "Undo" }).getAttribute("title")).toBe(
      "Undo: Rename demo_entry → my_entry",
    );
    expect((screen.getByRole("button", { name: "Redo" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("Undo annule, Redo rétablit, et une nouvelle édition vide le redo", async () => {
    const view = await openWorkspace();
    const user = userEvent.setup();

    await rename(view, "my_entry");
    await waitFor(() => expect(listNames()).toContain("my_entry"));

    await user.click(screen.getByRole("button", { name: "Undo" }));
    await waitFor(() => expect(listNames()).toContain("demo_entry"));
    await waitPanel(view);
    const redo = screen.getByRole("button", { name: "Redo" });
    expect((redo as HTMLButtonElement).disabled).toBe(false);
    expect(redo.getAttribute("title")).toBe("Redo: Rename demo_entry → my_entry");

    await user.click(redo);
    await waitFor(() => expect(listNames()).toContain("my_entry"));
    await waitPanel(view);

    // nouvelle édition : la pile redo est vidée
    await user.click(screen.getByRole("button", { name: "Undo" }));
    await waitFor(() => expect((screen.getByRole("button", { name: "Redo" }) as HTMLButtonElement).disabled).toBe(false));
    await rename(view, "third_name");
    await waitFor(() =>
      expect((screen.getByRole("button", { name: "Redo" }) as HTMLButtonElement).disabled).toBe(true),
    );
  });

  it("raccourcis Ctrl+Z / Ctrl+Shift+Z, ignorés dans un champ de saisie", async () => {
    const view = await openWorkspace();
    const service = fake!;
    const user = userEvent.setup();

    await rename(view, "my_entry");
    const before = service.calls.filter((call) => call.url === "/api/uv/edits/undo").length;

    // le focus est dans le champ de renommage : rien ne doit partir
    fireEvent.contextMenu(target(view), { clientX: 30, clientY: 50 });
    await user.click(await screen.findByRole("menuitem", { name: /^Rename/ }));
    await screen.findByLabelText("New name");
    await user.keyboard("{Control>}z{/Control}");
    expect(service.calls.filter((call) => call.url === "/api/uv/edits/undo").length).toBe(before);

    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByLabelText("New name")).toBeNull());

    await user.keyboard("{Control>}z{/Control}");
    await waitFor(() =>
      expect(service.calls.filter((call) => call.url === "/api/uv/edits/undo").length).toBe(before + 1),
    );

    await user.keyboard("{Control>}{Shift>}z{/Shift}{/Control}");
    await waitFor(() =>
      expect(service.calls.filter((call) => call.url === "/api/uv/edits/redo").length).toBeGreaterThan(0),
    );
  });

  it("history-conflict est affiché sans casser l'interface", async () => {
    const view = await openWorkspace();
    const user = userEvent.setup();

    await rename(view, "my_entry");
    fake!.nextHistoryError = { status: 409, code: "history-conflict", message: "History conflict: value changed" };

    await user.click(screen.getByRole("button", { name: "Undo" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("History conflict: value changed");
    // la liste reste utilisable (les options du sélecteur de thème ne comptent pas)
    const functionList = view.container.querySelector('[aria-label="Function list"]');
    expect(functionList ? functionList.querySelectorAll('[role="option"]').length : screen.getAllByRole("option").length).toBe(3);
  });
});

describe("historique persistant", () => {
  it("est relu à l'ouverture du projet (boutons déjà actifs)", async () => {
    const edit: Edit = {
      id: "e0",
      action: "rename",
      target: TARGET,
      label: "Rename strlen_2 → my_strlen",
      before: "strlen_2",
      after: "my_strlen",
      at: "2026-01-01T10:00:00.000Z",
    };
    const service = new FakeService({
      projects: [readyProject()],
      functionCount: 3,
      artifactDelayMs: 0,
      edits: { undo: [edit] },
    });
    fake = service.install();
    window.location.hash = "#/project/p1";
    render(<App />);

    const undo = await screen.findByRole("button", { name: "Undo" });
    await waitFor(() => expect((undo as HTMLButtonElement).disabled).toBe(false));
    expect(undo.getAttribute("title")).toBe("Undo: Rename strlen_2 → my_strlen");
    expect(service.calls.some((call) => call.url === "/api/uv/edits" && call.method === "GET")).toBe(true);
  });

  it("une édition vide le cache d'artefacts et recharge la fonction affichée", async () => {
    const view = await openWorkspace();
    const service = fake!;
    const artifactsBefore = service.calls.filter((call) => call.url.startsWith("/api/uv/rz/decompile")).length;
    const indexBefore = service.calls.filter((call) => call.url === "/api/uv/index/functions").length;

    await act(async () => {
      fireEvent.contextMenu(target(view), { clientX: 30, clientY: 50 });
    });
    const user = userEvent.setup();
    await user.click(await screen.findByRole("menuitem", { name: /^Rename/ }));
    const input = await screen.findByLabelText("New name");
    await user.clear(input);
    await user.type(input, "fresh_name{Enter}");

    // le cache est vidé : l'artefact affiché est redemandé, et la liste relue
    await waitFor(() =>
      expect(service.calls.filter((call) => call.url.startsWith("/api/uv/rz/decompile")).length).toBeGreaterThan(
        artifactsBefore,
      ),
    );
    expect(service.calls.filter((call) => call.url === "/api/uv/index/functions").length).toBeGreaterThan(indexBefore);
    // la file d'artefacts du moteur retiré n'existe plus : plus de sérialisation
    // à vérifier ici
  });
});
