/**
 * Onglet Strings : bouton « N refs », tiroir des références, saut vers l'ASM.
 * Les nombres viennent des données du service (`refs`), le détail de
 * `/api/uv/xrefs/address`.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { SPLIT_KEY } from "./Workspace";
import { FakeService } from "../test/fake-service";
import type { AddressRef, StringEntry } from "../api/types";
import { setIndexPollMsForTests } from "../lib/useIndex";

let fake: FakeService | null = null;

afterEach(() => {
  setIndexPollMsForTests(null);
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const REFS = [
  { kind: "data" as const, function: "/function/0x1000:Code_x86_64", address: "0x1004", text: "lea rdi, [0x4120a8]" },
  { kind: "data" as const, function: "/function/0x1010:Code_x86_64", address: "0x1018", text: "mov rsi, 0x4120a8" },
];

async function openStrings(
  strings: StringEntry[],
  options: { engine?: "rizin"; refs?: AddressRef[]; fail?: boolean } = {},
) {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "ls",
        size: 1000,
        sha256: "a".repeat(64),
        status: "ready" as const,
        ...(options.engine ? { engine: options.engine } : {}),
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
    ],
    functionCount: 3,
    artifactDelayMs: 0,
    index: { strings },
    addressRefs: { "0x4120a8": options.refs ?? REFS },
    addressRefsFail: options.fail ?? false,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await waitFor(() => expect(view.container.querySelector("header[data-epoch]:not([data-epoch=''])")).toBeTruthy(), { timeout: 5000 });
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: /strings/i }));
  return { user, view };
}

const total = { address: "0x4120a8", fileOffset: 73768, section: ".rodata", encoding: "ascii" as const, value: "total %d", length: 8 };

describe("Strings : bouton N refs", () => {
  it("affiche le nombre des données du service", async () => {
    await openStrings([{ ...total, refs: 2 }]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    expect(within(row).getByRole("button", { name: "2 refs" })).toBeTruthy();
  });

  it("0 ref : bouton désactivé « 0 refs », pas de tiroir", async () => {
    const { user } = await openStrings([{ ...total, refs: 0 }]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    const button = within(row).getByRole("button", { name: "0 refs" }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    await user.click(button);
    expect(screen.queryByRole("region", { name: "String references" })).toBeNull();
  });

  it("sans refs dans les données : « refs » sans nombre, le détail se charge au clic", async () => {
    const { user } = await openStrings([total]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "refs" }));
    expect(await screen.findByRole("region", { name: "String references" })).toBeTruthy();
    expect(await within(row).findByRole("button", { name: "2 refs" })).toBeTruthy();
  });

  it("le clic ouvre le tiroir : fonction, adresse, instruction", async () => {
    const { user } = await openStrings([{ ...total, refs: 2 }]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "2 refs" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    const items = await within(drawer).findAllByRole("option");
    expect(items).toHaveLength(2);
    expect(items[0]!.textContent).toContain("0x1004");
    expect(items[0]!.textContent).toContain("lea rdi, [0x4120a8]");
    expect(items[0]!.textContent).toContain("demo_entry");
    // le clic sur « N refs » n'a pas déclenché l'activation de la ligne (hex)
    expect(window.location.hash).not.toContain("/at/");
  });

  it("Échap et le bouton Close ferment le tiroir", async () => {
    const { user } = await openStrings([{ ...total, refs: 2 }]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "2 refs" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    await within(drawer).findAllByRole("option");
    fireEvent.keyDown(drawer, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("region", { name: "String references" })).toBeNull());

    await user.click(within(row).getByRole("button", { name: "2 refs" }));
    const again = await screen.findByRole("region", { name: "String references" });
    await user.click(within(again).getByRole("button", { name: "Close references" }));
    await waitFor(() => expect(screen.queryByRole("region", { name: "String references" })).toBeNull());
  });
});

describe("Strings : saut vers l'ASM", () => {
  it("un clic sur une ref ouvre la fonction appelante sur /at/0x… avec le split actif", async () => {
    const { user } = await openStrings([{ ...total, refs: 2 }]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "2 refs" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    const items = await within(drawer).findAllByRole("option");
    await user.click(items[1]!);
    await waitFor(() =>
      expect(window.location.hash).toBe(`#/project/p1/fn/${encodeURIComponent("/function/0x1010:Code_x86_64")}/at/0x1018`),
    );
    expect(await screen.findByLabelText("Split view")).toBeTruthy();
  });

  it("le split est transitoire : le réglage de l'utilisateur n'est pas modifié", async () => {
    window.localStorage.setItem(SPLIT_KEY, "0");
    const { user } = await openStrings([{ ...total, refs: 2 }]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "2 refs" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    await user.click((await within(drawer).findAllByRole("option"))[1]!);
    await screen.findByLabelText("Split view");
    expect(window.localStorage.getItem(SPLIT_KEY)).toBe("0");
  });

  it("une ref sans fonction contenante n'est pas navigable et le dit", async () => {
    const { user } = await openStrings([{ ...total, refs: 1 }], {
      refs: [{ kind: "data", function: "0x140003fba", address: "0x140003fba", text: "lea rcx, [0x4120a8]" }],
    });
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "1 ref" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    const [item] = await within(drawer).findAllByRole("option");
    expect(item!.getAttribute("aria-disabled")).toBe("true");
    expect(item!.textContent).toContain("no function");
    const before = window.location.hash;
    await user.click(item!);
    fireEvent.keyDown(within(drawer).getByRole("listbox"), { key: "Enter" });
    expect(window.location.hash).toBe(before);
  });

  it("↓ puis Entrée ouvre la deuxième ref", async () => {
    const { user } = await openStrings([{ ...total, refs: 2 }]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "2 refs" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    await within(drawer).findAllByRole("option");
    const list = within(drawer).getByRole("listbox");
    fireEvent.keyDown(list, { key: "ArrowDown" });
    fireEvent.keyDown(list, { key: "Enter" });
    await waitFor(() => expect(window.location.hash).toContain("/at/0x1018"));
  });
});

describe("Strings : focus du tiroir", () => {
  it("la fermeture rend le focus au bouton « N refs »", async () => {
    const { user } = await openStrings([{ ...total, refs: 2 }]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    const button = within(row).getByRole("button", { name: "2 refs" });
    await user.click(button);
    const drawer = await screen.findByRole("region", { name: "String references" });
    await within(drawer).findAllByRole("option");
    fireEvent.keyDown(drawer, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("region", { name: "String references" })).toBeNull());
    expect(document.activeElement).toBe(within(row).getByRole("button", { name: "2 refs" }));
  });

  it("Échap ferme aussi une liste vide", async () => {
    const { user } = await openStrings([{ ...total, refs: 1 }], { refs: [] });
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "1 ref" }));
    await screen.findByText("No references");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("region", { name: "String references" })).toBeNull());
  });
});

describe("Strings : suivi (relecture)", () => {
  it("une erreur de chargement laisse la valeur en titre et le message en dessous", async () => {
    const { user } = await openStrings([{ ...total, refs: 2 }], { fail: true });
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "2 refs" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    await within(drawer).findByRole("alert");
    expect(within(drawer).queryByText(/Loading…/)).toBeNull();
    // la valeur est le titre, jamais collée à un statut « Error »
    expect(drawer.querySelector("[data-string-refs-value]")?.textContent).toBe("total %d");
    expect(drawer.textContent ?? "").not.toContain("Error ·");
  });

  it("0 ref découvert au détail : la fermeture rend le focus à un élément focusable", async () => {
    const { user } = await openStrings([total], { refs: [] });
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "refs" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    await screen.findByText("No references");
    fireEvent.keyDown(drawer, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("region", { name: "String references" })).toBeNull());
    const active = document.activeElement as HTMLElement;
    expect(active).not.toBe(document.body);
    expect((active as HTMLButtonElement).disabled).not.toBe(true);
    expect(screen.getByRole("listbox", { name: "String list" }).contains(active)).toBe(true);
  });

  it("le split ouvert par une ref revient au réglage mémorisé en changeant de navigation", async () => {
    window.localStorage.setItem(SPLIT_KEY, "0");
    const { user } = await openStrings([{ ...total, refs: 2 }]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "2 refs" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    await user.click((await within(drawer).findAllByRole("option"))[1]!);
    await screen.findByLabelText("Split view");
    window.location.hash = `#/project/p1/fn/${encodeURIComponent("/function/0x1000:Code_x86_64")}`;
    await waitFor(() => expect(screen.queryByLabelText("Split view")).toBeNull());
    expect(window.localStorage.getItem(SPLIT_KEY)).toBe("0");
  });
});

describe("Strings : split transitoire fermé par le bouton et le raccourci", () => {
  async function openTransientSplit() {
    window.localStorage.setItem(SPLIT_KEY, "0");
    const { user } = await openStrings([{ ...total, refs: 2 }]);
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "2 refs" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    await user.click((await within(drawer).findAllByRole("option"))[1]!);
    await screen.findByLabelText("Split view");
    return user;
  }

  it("le bouton Split le ferme sans écrire dans localStorage", async () => {
    const user = await openTransientSplit();
    await user.click(screen.getByRole("button", { name: /^Split/ }));
    await waitFor(() => expect(screen.queryByLabelText("Split view")).toBeNull());
    expect(window.localStorage.getItem(SPLIT_KEY)).toBe("0");
  });

  it("Ctrl+Shift+S le ferme sans écrire dans localStorage", async () => {
    await openTransientSplit();
    fireEvent.keyDown(window, { key: "S", ctrlKey: true, shiftKey: true });
    await waitFor(() => expect(screen.queryByLabelText("Split view")).toBeNull());
    expect(window.localStorage.getItem(SPLIT_KEY)).toBe("0");
  });
});

describe("Strings : ligne C en Rizin", () => {
  it("après un clic sur une ref, la ligne C de l'instruction est surlignée", async () => {
    const { user } = await openStrings([{ ...total, refs: 1 }], {
      engine: "rizin",
      refs: [{ kind: "data", function: "/function/0x1000:Code_x86_64", address: "0x1008", text: "lea rdi, [0x4120a8]" }],
    });
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "1 ref" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    await user.click((await within(drawer).findAllByRole("option"))[0]!);
    const pane = await screen.findByLabelText("Rizin C");
    await waitFor(() => {
      const line = pane.querySelector('[data-c-line="3"]') as HTMLElement | null;
      expect(line?.className).toContain("bg-ultraviolet-core/30");
    });
  });

  it("une instruction sans ligne C propre prend la ligne mappée précédente", async () => {
    const { user } = await openStrings([{ ...total, refs: 1 }], {
      engine: "rizin",
      refs: [{ kind: "data", function: "/function/0x1000:Code_x86_64", address: "0x100c", text: "ret" }],
    });
    const row = (await screen.findByText("total %d")).closest('[role="option"]') as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "1 ref" }));
    const drawer = await screen.findByRole("region", { name: "String references" });
    await user.click((await within(drawer).findAllByRole("option"))[0]!);
    const pane = await screen.findByLabelText("Rizin C");
    await waitFor(() => {
      const line = pane.querySelector('[data-c-line="3"]') as HTMLElement | null;
      expect(line?.className).toContain("bg-ultraviolet-core/30");
    });
  });
});
