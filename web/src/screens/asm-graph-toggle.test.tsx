/**
 * B4/B5 — vue graphe activable depuis la vue ASM.
 *
 * Le graphe n'est **jamais** affiché par défaut : l'état est local, non
 * persisté, et chaque remontage repart en vue linéaire. Couvre
 * `Workspace` avec une source injectée et la vue de fonction via le faux service.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Workspace } from "./Workspace";
import type { CodeSource } from "../api/code";
import type { FunctionSummary } from "../api/types";

const DISASM = JSON.parse(
  readFileSync(resolve(__dirname, "../test/fixtures/code/disasm-main.json"), "utf8"),
);
const DECOMPILE = JSON.parse(
  readFileSync(resolve(__dirname, "../test/fixtures/code/decompile-main.json"), "utf8"),
);
const DISASM_HEAD = { ...DISASM, instructions: (DISASM.instructions as unknown[]).slice(0, 200) };
const DECOMPILE_HEAD = {
  ...DECOMPILE,
  code: (DECOMPILE.code as string).split("\n").slice(0, 120).join("\n"),
  lines: (DECOMPILE.lines as unknown[]).slice(0, 120),
  spans: [],
};

const FUNCTION_ID = "/function/0x404d10:Code_x86_64";

const source: CodeSource = {
  disasm: async () => DISASM_HEAD,
  decompile: async () => DECOMPILE_HEAD,
  comment: async (address, text) => ({ address, text }),
  rename: async (functionId, name) => ({ function: functionId, name }),
};

const functions = [
  { id: FUNCTION_ID, name: "main", address: "0x404d10" } as unknown as FunctionSummary,
];

beforeEach(() => {
  window.localStorage.clear();
  window.location.hash = "#/";
});

afterEach(() => {
  vi.restoreAllMocks();
  window.localStorage.clear();
});

async function openAsm() {
  const view = render(
    <Workspace
      projectId="p1"
      projectName="sample"
      index={{
        functions: () => ({ status: "ready", value: [] }),
        strings: () => ({ status: "ready", value: [] }),
      } as never}
      source={source}
      functions={functions}
      selectedId={FUNCTION_ID}
      status={{ kind: "index", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );
  const user = userEvent.setup();
  // onglet Disassembly
  await user.click(await screen.findByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector("[data-asm-scroller]")).toBeTruthy());
  return { view, user };
}

it("par défaut : vue linéaire, aucun graphe", async () => {
  const { view } = await openAsm();
  expect(view.container.querySelector("[data-asm-graph]")).toBeNull();
  expect(view.container.querySelector("[data-asm-scroller]")).toBeTruthy();
});

it("la case Graph view affiche un bloc par bloc de base", async () => {
  const { view, user } = await openAsm();
  await user.click(screen.getByRole("button", { name: "CFG" }));

  const graph = await waitFor(() => {
    const element = view.container.querySelector("[data-asm-graph]");
    expect(element).toBeTruthy();
    return element!;
  });
  const blocks = graph.querySelectorAll("[data-graph-block]");
  expect(blocks.length).toBeGreaterThan(1);
  expect(graph.querySelectorAll("polyline").length).toBeGreaterThan(0);
  // la gouttière de flèches cède la place aux arêtes
  expect(view.container.querySelector("[data-asm-scroller]:not([data-asm-graph])")).toBeNull();
});

it("Espace bascule, mais pas depuis un champ de saisie", async () => {
  const { view, user } = await openAsm();
  const scroller = view.container.querySelector("[data-asm-scroller]") as HTMLElement;
  scroller.focus();
  await user.keyboard(" ");
  await waitFor(() => expect(view.container.querySelector("[data-asm-graph]")).toBeTruthy());

  await user.keyboard(" ");
  await waitFor(() => expect(view.container.querySelector("[data-asm-graph]")).toBeNull());

  // dans un champ : le raccourci appartient au champ
  const input = document.createElement("input");
  document.body.append(input);
  input.focus();
  await user.keyboard(" ");
  expect(view.container.querySelector("[data-asm-graph]")).toBeNull();
  input.remove();
});

it("le mode n'est pas mémorisé : un remontage repart en vue linéaire", async () => {
  const first = await openAsm();
  await first.user.click(screen.getByRole("button", { name: "CFG" }));
  await waitFor(() => expect(first.view.container.querySelector("[data-asm-graph]")).toBeTruthy());
  first.view.unmount();

  const second = await openAsm();
  expect(second.view.container.querySelector("[data-asm-graph]")).toBeNull();
  // aucune trace persistée du mode graphe (la mise en page, elle, est mémorisée)
  const keys = Object.keys(window.localStorage);
  expect(keys.filter((key) => key.toLowerCase().includes("graph"))).toEqual([]);
});

describe("L4 : glisser le fond du graphe déplace la vue", () => {
  const openGraph = async () => {
    const { view, user } = await openAsm();
    await user.click(screen.getByRole("button", { name: "CFG" }));
    const graph = (await waitFor(() => {
      const element = view.container.querySelector("[data-asm-graph]");
      expect(element).toBeTruthy();
      return element!;
    })) as HTMLElement;
    graph.scrollLeft = 200;
    graph.scrollTop = 200;
    return { graph, user };
  };
  // jsdom n'a pas PointerEvent : on passe par des événements `pointer*` portant les coordonnées
  const pointer = (target: Element, type: string, x: number, y: number) => {
    const event = new Event(type, { bubbles: true, cancelable: true });
    Object.assign(event, { button: 0, clientX: x, clientY: y, pointerId: 1 });
    fireEvent(target, event);
  };

  it("glisser le fond défile la vue", async () => {
    const { graph } = await openGraph();
    pointer(graph, "pointerdown", 300, 300);
    pointer(graph, "pointermove", 250, 270);
    expect(graph.scrollLeft).toBe(250);
    expect(graph.scrollTop).toBe(230);
    pointer(graph, "pointerup", 250, 270);
    pointer(graph, "pointermove", 100, 100);
    expect(graph.scrollLeft).toBe(250); // plus de glissé après le relâchement
  });

  it("un simple clic (moins de 3 px) ne déplace rien", async () => {
    const { graph } = await openGraph();
    pointer(graph, "pointerdown", 300, 300);
    pointer(graph, "pointermove", 301, 301);
    expect(graph.scrollLeft).toBe(200);
    expect(graph.scrollTop).toBe(200);
    pointer(graph, "pointerup", 301, 301);
  });

  it("partir d'un bloc ne glisse pas la vue (sélection de texte, clic sur ligne)", async () => {
    const { graph } = await openGraph();
    const line = graph.querySelector("[data-graph-line]") as HTMLElement;
    pointer(line, "pointerdown", 300, 300);
    pointer(line, "pointermove", 100, 100);
    expect(graph.scrollLeft).toBe(200);
    expect(graph.scrollTop).toBe(200);
    pointer(line, "pointerup", 100, 100);
    // le clic sur une ligne sélectionne toujours
    fireEvent.click(line);
    await waitFor(() => expect(line.className).toContain("bg-glass-white-04"));
  });

  it("le curseur indique le glissé", async () => {
    const { graph } = await openGraph();
    expect(graph.className).toContain("cursor-grab");
    pointer(graph, "pointerdown", 300, 300);
    pointer(graph, "pointermove", 280, 280);
    await waitFor(() => expect(graph.getAttribute("data-panning")).toBe("true"));
    pointer(graph, "pointerup", 280, 280);
    await waitFor(() => expect(graph.getAttribute("data-panning")).toBeNull());
  });
});
