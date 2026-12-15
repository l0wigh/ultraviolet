/**
 * L1 : un clic sur une xref (panneau « Xrefs », fenêtre Callers) garde la vue courante
 * (C, ASM, Split, Graphe) au lieu de basculer sur le désassemblage.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { SPLIT_KEY } from "./Workspace";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const FUNCTION = '[data-span-target^="/function/"][data-span-target$=":Code_x86_64"]';

async function openC(options: { split?: boolean } = {}) {
  if (options.split) window.localStorage.setItem(SPLIT_KEY, "1");
  fake = new FakeService({
    projects: [
      {
        id: "p1", name: "ls", size: 1000, sha256: "a".repeat(64), status: "ready" as const,
        engine: "ghidra" as const, createdAt: "2026-01-01T10:00:00.000Z", timeoutMs: 30 * 60 * 1000, elapsedMs: 10,
      },
    ],
    functionCount: 3,
    artifactDelayMs: 0,
    addressRefs: {
      "0x1000": [{ kind: "call", function: "/function/0x1010:Code_x86_64", address: "0x1018", text: "call 0x1000" }],
    },
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy(), { timeout: 5000 });
  return { view, user };
}

/** Menu contextuel du nom de fonction → « Show references » → clic sur la première xref. */
async function clickFirstXref(view: ReturnType<typeof render>, viaKey = false) {
  if (viaKey) {
    await userEvent.setup().keyboard("x");
    const asmList = await screen.findByLabelText("Xrefs list");
    fireEvent.click(await within(asmList).findByRole("button", { name: /call 0x1018/ }));
    return;
  }
  const name = await waitFor(() => {
    const el = view.container.querySelector(FUNCTION) as HTMLElement | null;
    expect(el).toBeTruthy();
    return el!;
  });
  fireEvent.contextMenu(name, { clientX: 40, clientY: 60 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  fireEvent.click(await within(menu).findByRole("menuitem", { name: "Show references" }));
  const list = await screen.findByLabelText("Xrefs list");
  fireEvent.click(await within(list).findByRole("button", { name: /call 0x1018/ }));
}

describe("L1 : une xref garde la vue courante", () => {
  it("en C : l'adresse est ouverte, le C reste affiché (pas de bascule en ASM)", async () => {
    const { view } = await openC();
    await clickFirstXref(view);
    await waitFor(() => expect(window.location.hash).toContain("/at/0x1018"));
    await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy());
    expect(view.container.querySelector('[data-pane="asm"]')).toBeNull();
    expect(view.container.querySelector("[data-ref-mark='true']")).toBeTruthy();
  });

  it("en Split : les deux volets restent, le réglage Split n'est pas modifié", async () => {
    const { view } = await openC({ split: true });
    await waitFor(() => expect(document.querySelector(".split-view")).toBeTruthy());
    await clickFirstXref(view);
    await waitFor(() => expect(window.location.hash).toContain("/at/0x1018"));
    expect(document.querySelector(".split-view")).toBeTruthy();
    expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy();
    expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy();
    expect(window.localStorage.getItem(SPLIT_KEY)).toBe("1");
    // la vue active reste « Split » : pas de bascule sur l'onglet ASM
    expect(screen.getByRole("button", { name: "Split" }).getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("false");
  });

  it("en ASM : la vue ASM reste et l'instruction est sélectionnée", async () => {
    const { view, user } = await openC();
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeTruthy());
    await clickFirstXref(view, true);
    await waitFor(() => expect(window.location.hash).toContain("/at/0x1018"));
    expect(view.container.querySelector('[data-pane="c"]')).toBeNull();
    await waitFor(() => expect(view.container.querySelector("[data-row][data-selected='true']")).toBeTruthy());
  });
});
