/**
 * B4/B5 — vue graphe activable depuis la vue ASM.
 *
 * Le graphe n'est **jamais** affiché par défaut : l'état est local, non
 * persisté, et chaque remontage repart en vue linéaire. Couvre rizin
 * (`Workspace` + source injectée) et rev.ng (`DisasmView` via le faux service).
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { Workspace } from "./Workspace";
import type { RizinSource } from "../api/rizin";
import type { FunctionSummary } from "../api/types";

const DISASM = JSON.parse(
  readFileSync(resolve(__dirname, "../test/fixtures/rizin/rz-disasm-main.json"), "utf8"),
);
const DECOMPILE = JSON.parse(
  readFileSync(resolve(__dirname, "../test/fixtures/rizin/rz-decompile-main.json"), "utf8"),
);
const DISASM_HEAD = { ...DISASM, instructions: (DISASM.instructions as unknown[]).slice(0, 200) };
const DECOMPILE_HEAD = {
  ...DECOMPILE,
  code: (DECOMPILE.code as string).split("\n").slice(0, 120).join("\n"),
  lines: (DECOMPILE.lines as unknown[]).slice(0, 120),
  spans: [],
};

const FUNCTION_ID = "/function/0x404d10:Code_x86_64";

const rizin: RizinSource = {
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
      engine="rizin"
      index={{
        functions: () => ({ status: "ready", value: [] }),
        strings: () => ({ status: "ready", value: [] }),
      } as never}
      rizin={rizin}
      functions={functions}
      selectedId={FUNCTION_ID}
      source={{} as never}
      status={{ kind: "daemon", label: "Local engine", detail: "", ok: true, binary: "ls", epoch: 7 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );
  const user = userEvent.setup();
  // onglet Disassembly
  await user.click(await screen.findByRole("button", { name: "Disassembly" }));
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
  await user.click(screen.getByRole("checkbox", { name: "Graph view" }));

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
  await first.user.click(screen.getByRole("checkbox", { name: "Graph view" }));
  await waitFor(() => expect(first.view.container.querySelector("[data-asm-graph]")).toBeTruthy());
  first.view.unmount();

  const second = await openAsm();
  expect(second.view.container.querySelector("[data-asm-graph]")).toBeNull();
  // aucune trace persistée du mode graphe (la mise en page, elle, est mémorisée)
  const keys = Object.keys(window.localStorage);
  expect(keys.filter((key) => key.toLowerCase().includes("graph"))).toEqual([]);
});
