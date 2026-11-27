/**
 * Menu contextuel du PTML, sur les VRAIS échantillons du binaire `ls`.
 *
 * Deux points signalés après essai :
 *  - le menu ne se fermait qu'avec Échap ;
 *  - une instruction contient des cibles plus précises (ex. `/dynamic-function/strlen`),
 *    et le désassemblage ne déclare aucune action : impossible de commenter une
 *    ligne autrement qu'en haut de la fonction.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PtmlView } from "./PtmlView";
import rawC from "../../public/samples/c/0x404870.html?raw";
import rawAsm from "../../public/samples/disassembly/0x404870.html?raw";

afterEach(() => {
  vi.restoreAllMocks();
});

const noop = () => {};

function renderPtml(html: string) {
  const onEdit = vi.fn().mockResolvedValue(undefined);
  const view = render(<PtmlView html={html} onNavigate={noop} onEdit={onEdit} />);
  const panel = view.container.querySelector(".ptml") as HTMLElement;
  return { ...view, onEdit, panel };
}

function menu(): HTMLElement | null {
  return screen.queryByRole("menu");
}

describe("fermeture du menu", () => {
  it("se ferme au clic extérieur", async () => {
    const { panel } = renderPtml(rawC);
    const target = panel.querySelector('[data-action-context-location="/function/0x404870:Code_x86_64"]')!;

    fireEvent.contextMenu(target);
    expect(menu()).toBeTruthy();

    fireEvent.pointerDown(document.body);
    await waitFor(() => expect(menu()).toBeNull());
  });

  it("se ferme au défilement du panneau et au redimensionnement", async () => {
    const { panel } = renderPtml(rawC);
    const target = panel.querySelector('[data-action-context-location="/function/0x404870:Code_x86_64"]')!;

    fireEvent.contextMenu(target);
    expect(menu()).toBeTruthy();
    fireEvent.scroll(panel);
    await waitFor(() => expect(menu()).toBeNull());

    fireEvent.contextMenu(target);
    expect(menu()).toBeTruthy();
    fireEvent(window, new Event("resize"));
    await waitFor(() => expect(menu()).toBeNull());
  });

  it("se ferme avec Échap et au changement de contenu (fonction ou onglet)", async () => {
    const { panel, rerender, onEdit } = renderPtml(rawC);
    const target = panel.querySelector('[data-action-context-location="/function/0x404870:Code_x86_64"]')!;

    fireEvent.contextMenu(target);
    expect(menu()).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(menu()).toBeNull());

    fireEvent.contextMenu(target);
    expect(menu()).toBeTruthy();
    fireEvent(window, new Event("blur"));
    await waitFor(() => expect(menu()).toBeNull());

    fireEvent.contextMenu(target);
    expect(menu()).toBeTruthy();
    rerender(<PtmlView html={rawAsm} onNavigate={noop} onEdit={onEdit} />);
    await waitFor(() => expect(menu()).toBeNull());
  });
});

describe("actions de toute la chaîne d'ancêtres", () => {
  it("sur `strlen`, propose le renommage de la fonction ET le commentaire de la ligne", async () => {
    const { panel, onEdit } = renderPtml(rawC);
    const strlen = panel.querySelector('[data-action-context-location="/dynamic-function/strlen"]')!;
    expect(strlen.textContent).toBe("strlen");

    fireEvent.contextMenu(strlen);

    const items = await screen.findAllByRole("menuitem");
    const labels = items.map((item) => item.textContent);
    expect(labels).toContain("Rename strlen");
    expect(labels).toContain("Comment line");
    // « Edit type » est devenu une vraie action (« Change type … »)
    expect(labels.some((label) => label?.startsWith("Change type"))).toBe(true);
    expect(labels).toContain("Code switch");

    // le renommage vise la fonction appelée, le commentaire vise l'instruction
    const user = userEvent.setup();
    await user.click(screen.getByRole("menuitem", { name: "Comment line" }));
    const area = await screen.findByLabelText("Comment");
    await user.click(area);
    await user.type(area, "appel à strlen");
    await user.keyboard("{Control>}{Enter}{/Control}");

    await waitFor(() => expect(onEdit).toHaveBeenCalled());
    expect(onEdit).toHaveBeenCalledWith(
      "comment",
      "/instruction/0x404870:Code_x86_64/0x404870:Code_x86_64/0x404874:Code_x86_64",
      "appel à strlen",
    );
  });

  it("hors jeton, prend l'instruction de la ligne (via son conteneur)", async () => {
    const { panel } = renderPtml(rawC);
    // `return` est le premier jeton de la ligne de l'instruction
    const keyword = Array.from(panel.querySelectorAll('[data-token="c.keyword"]')).find(
      (node) => node.textContent === "return",
    )!;

    fireEvent.contextMenu(keyword);

    const labels = (await screen.findAllByRole("menuitem")).map((item) => item.textContent);
    expect(labels).toContain("Comment line");
  });

  it("ligne sans instruction : entrée inactive explicite", async () => {
    const { panel } = renderPtml(rawC);
    // `{` de la signature : aucune cible d'instruction sur cette ligne
    const brace = Array.from(panel.querySelectorAll('[data-token="c.punctuation"]')).find(
      (node) => node.textContent === "{",
    )!;

    fireEvent.contextMenu(brace);

    const note = await screen.findByRole("note");
    expect(note.textContent).toContain("No instruction on this line");
    expect(screen.queryByRole("menuitem", { name: /Comment/ })).toBeNull();
    // le menu reste utilisable pour le reste
    // « Change type » n'apparaît que si la cible autorise `editType` dans le PTML
    expect(screen.getAllByRole("menuitem").length).toBeGreaterThan(0);
  });
});

describe("désassemblage", () => {
  it("une instruction sans data-allowed-actions est commentable", async () => {
    const { panel, onEdit } = renderPtml(rawAsm);
    const instruction = panel.querySelector(
      '[data-scope="asm.instruction"][data-action-context-location^="/instruction/"]',
    )!;
    expect(instruction.getAttribute("data-allowed-actions")).toBeNull();

    fireEvent.contextMenu(instruction);

    const labels = (await screen.findAllByRole("menuitem")).map((item) => item.textContent);
    expect(labels).toContain("Comment line");

    const user = userEvent.setup();
    await user.click(screen.getByRole("menuitem", { name: "Comment line" }));
    const area = await screen.findByLabelText("Comment");
    await user.click(area);
    await user.keyboard("{Control>}{Enter}{/Control}");

    await waitFor(() => expect(onEdit).toHaveBeenCalled());
    expect(onEdit.mock.calls[0][0]).toBe("comment");
    expect(String(onEdit.mock.calls[0][1])).toMatch(/^\/instruction\//);
  });

  it("raccourci ; sur l'instruction survolée ouvre le commentaire", async () => {
    const { panel } = renderPtml(rawAsm);
    const instruction = panel.querySelector(
      '[data-scope="asm.instruction"][data-action-context-location^="/instruction/"]',
    )!;
    const user = userEvent.setup();

    fireEvent.mouseOver(instruction);
    await user.keyboard(";");

    const area = await screen.findByLabelText("Comment");
    expect(area).toBeTruthy();
  });
});

describe("champ en ligne", () => {
  it("un clic extérieur l'annule s'il n'a pas été modifié", async () => {
    const { panel } = renderPtml(rawC);
    // la cible qui autorise `rename` (l'enveloppe extérieure ne permet que comment)
    const fn = panel.querySelector(
      '[data-action-context-location="/function/0x404870:Code_x86_64"][data-allowed-actions*="rename"]',
    )!;
    const user = userEvent.setup();

    fireEvent.contextMenu(fn);
    await user.click(await screen.findByRole("menuitem", { name: /^Rename/ }));
    expect(await screen.findByLabelText("New name")).toBeTruthy();

    fireEvent.pointerDown(document.body);
    await waitFor(() => expect(screen.queryByLabelText("New name")).toBeNull());
  });

  it("un clic extérieur le garde ouvert si le texte a été modifié", async () => {
    const { panel } = renderPtml(rawC);
    const fn = panel.querySelector(
      '[data-action-context-location="/function/0x404870:Code_x86_64"][data-allowed-actions*="rename"]',
    )!;
    const user = userEvent.setup();

    fireEvent.contextMenu(fn);
    await user.click(await screen.findByRole("menuitem", { name: /^Rename/ }));
    const input = (await screen.findByLabelText("New name")) as HTMLInputElement;
    await user.clear(input);
    await user.type(input, "nouveau_nom");

    fireEvent.pointerDown(document.body);
    await waitFor(() => expect(screen.getByLabelText("New name")).toBeTruthy());
    expect((screen.getByLabelText("New name") as HTMLInputElement).value).toBe("nouveau_nom");
  });
});
