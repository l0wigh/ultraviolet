/**
 * Barre d'actions du workspace : aucun débordement horizontal (1440, 1280, 1024 px).
 *
 * Cause : la 3e colonne de la barre (`minmax(0,1fr)`, une part égale à la colonne d'identité) était plus
 * étroite que ses blocs (vues + actions, boutons `shrink-0`) ; le bloc d'actions, en `min-w-0`, se
 * resserrait sans que ses boutons le suivent, et les icônes finissaient 105 px au-delà de la fenêtre.
 * Correctif : la colonne de droite prend la largeur de son contenu, et sous 1280 px Analysis, Scripts et
 * Compare passent dans le menu « More ». La largeur ne se mesure pas en jsdom : le seuil est une media
 * query (`useCompactToolbar`) que les tests pilotent par `matchMedia`.
 */
import { act, cleanup, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { COMPACT_TOOLBAR_QUERY, useCompactToolbar } from "../lib/use-compact-toolbar";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  cleanup();
  fake?.uninstall();
  fake = null;
  vi.unstubAllGlobals();
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

/** `matchMedia` pilotable : seule la requête de la barre répond `compact`, le reste dit « non ». */
function stubMedia(compact: boolean) {
  const listeners = new Set<() => void>();
  let matches = compact;
  vi.stubGlobal("matchMedia", (query: string) => ({
    get matches() {
      return query === COMPACT_TOOLBAR_QUERY ? matches : false;
    },
    media: query,
    addEventListener: (_: string, listener: () => void) => listeners.add(listener),
    removeEventListener: (_: string, listener: () => void) => listeners.delete(listener),
  }));
  return (next: boolean) => {
    matches = next;
    for (const listener of listeners) listener();
  };
}

async function openWorkspace() {
  fake = new FakeService({
    projects: [
      { id: "p1", name: "app-v1", size: 1000, sha256: "a".repeat(64), status: "ready", engine: "ghidra", createdAt: "2026-01-01T10:00:00.000Z", timeoutMs: 1800000, elapsedMs: 10 },
      { id: "p2", name: "app-v2", size: 1000, sha256: "b".repeat(64), status: "ready", engine: "ghidra", createdAt: "2026-01-01T10:00:00.000Z", timeoutMs: 1800000, elapsedMs: 10 },
    ],
    functionCount: 3,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await screen.findByRole("button", { name: "Export" });
  return view;
}

const actionsOf = (container: HTMLElement) => container.querySelector('[data-topbar-block="actions"]') as HTMLElement;

describe("barre d'actions : mise en page sans débordement", () => {
  it("la colonne de droite suit son contenu et le bloc d'actions ne se resserre plus sous ses boutons", async () => {
    const view = await openWorkspace();
    const header = view.container.querySelector("[data-topbar]") as HTMLElement;
    // 3e colonne = `auto` (largeur des vues + actions), pas une part `1fr` égale à l'identité
    expect(header.className).toContain("min-[1000px]:grid-cols-[minmax(0,1fr)_minmax(120px,24vw)_auto]");
    expect(header.className).not.toMatch(/_minmax\(0,1fr\)\]/);
    // `min-w-0` / `max-w-full` laissaient le bloc plus étroit que ses boutons `shrink-0`
    const actions = actionsOf(view.container);
    expect(actions.className).not.toContain("min-w-0");
    expect(actions.className).not.toContain("max-w-full");
    expect(actions.parentElement!.className).not.toContain("min-w-0");
  });
});

describe("barre d'actions : fenêtre large (≥ 1280 px)", () => {
  it("Analysis, Scripts, Export et Compare restent en ligne, sans menu More", async () => {
    stubMedia(false);
    const view = await openWorkspace();
    const actions = actionsOf(view.container);
    for (const name of ["Analysis", "Scripts", "Export", "Compare"]) {
      expect(within(actions).getByRole("button", { name })).toBeTruthy();
    }
    expect(screen.queryByRole("button", { name: "More" })).toBeNull();
  });
});

describe("barre d'actions : fenêtre étroite (< 1280 px)", () => {
  it("Analysis, Scripts et Compare quittent la barre pour le menu More ; Export reste (c'est déjà un menu)", async () => {
    stubMedia(true);
    const view = await openWorkspace();
    const actions = actionsOf(view.container);
    expect(within(actions).queryByRole("button", { name: "Analysis" })).toBeNull();
    expect(within(actions).queryByRole("button", { name: "Scripts" })).toBeNull();
    expect(within(actions).queryByRole("button", { name: "Compare" })).toBeNull();
    expect(within(actions).getByRole("button", { name: "Export" })).toBeTruthy();
    // Undo, Redo, fond animé et réglages gardent leur nom accessible
    for (const name of ["Undo", "Redo", "Animated background", "Settings"]) {
      expect(within(actions).getByRole("button", { name })).toBeTruthy();
    }
    const more = within(actions).getByRole("button", { name: "More" });
    expect(more.getAttribute("aria-haspopup")).toBe("menu");
    expect(more.getAttribute("aria-expanded")).toBe("false");
  });

  it("les actions masquées s'atteignent au clavier : ↓ ouvre, flèches, Échap rend le focus", async () => {
    stubMedia(true);
    await openWorkspace();
    const user = userEvent.setup();
    const more = screen.getByRole("button", { name: "More" });
    more.focus();
    await user.keyboard("{ArrowDown}");
    const menu = await screen.findByRole("menu", { name: "More" });
    const items = [...menu.querySelectorAll<HTMLElement>('[role^="menuitem"]')];
    expect(items.map((item) => item.textContent)).toEqual(["Analysis", "Scripts", "Compare"]);
    expect(document.activeElement).toBe(items[0]);
    await user.keyboard("{ArrowDown}");
    expect(document.activeElement).toBe(items[1]);
    await user.keyboard("{End}");
    expect(document.activeElement).toBe(items[2]);
    await user.keyboard("{ArrowDown}");
    expect(document.activeElement).toBe(items[0]);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("menu", { name: "More" })).toBeNull();
    expect(document.activeElement).toBe(more);
  });

  it("Compare ouvre l'écran Compare, Scripts bascule le tiroir et se coche", async () => {
    stubMedia(true);
    await openWorkspace();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "More" }));
    await user.click(await screen.findByRole("menuitem", { name: "Compare" }));
    expect(screen.queryByRole("menu", { name: "More" })).toBeNull();
    await screen.findByRole("dialog", { name: "Compare" });
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Compare" })).toBeNull());

    await user.click(screen.getByRole("button", { name: "More" }));
    await user.click(await screen.findByRole("menuitemcheckbox", { name: /^Scripts/ }));
    await screen.findByRole("dialog", { name: /Scripts/ });
    await user.click(screen.getByRole("button", { name: "More" }));
    expect((await screen.findByRole("menuitemcheckbox", { name: /^Scripts/ })).getAttribute("aria-checked")).toBe("true");
  });

  it("un clic ailleurs ferme le menu", async () => {
    stubMedia(true);
    await openWorkspace();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "More" }));
    await screen.findByRole("menu", { name: "More" });
    await user.click(document.body);
    expect(screen.queryByRole("menu", { name: "More" })).toBeNull();
  });

  it("le seuil suit la fenêtre : passer sous 1280 px (ou au-dessus) change la barre sans rechargement", async () => {
    const resize = stubMedia(false);
    const view = await openWorkspace();
    expect(screen.queryByRole("button", { name: "More" })).toBeNull();
    act(() => resize(true));
    await screen.findByRole("button", { name: "More" });
    expect(within(actionsOf(view.container)).queryByRole("button", { name: "Scripts" })).toBeNull();
    act(() => resize(false));
    await waitFor(() => expect(screen.queryByRole("button", { name: "More" })).toBeNull());
    expect(within(actionsOf(view.container)).getByRole("button", { name: "Scripts" })).toBeTruthy();
  });
});

describe("useCompactToolbar", () => {
  it("reste faux sans matchMedia (jsdom) : la barre complète est le comportement par défaut", () => {
    vi.stubGlobal("matchMedia", undefined);
    expect(renderHook(() => useCompactToolbar()).result.current).toBe(false);
  });
});
