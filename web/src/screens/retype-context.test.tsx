/**
 * « Change type… » au clic droit sur les **valeurs** du C et de l'asm.
 *
 *  - C : le jeton de **type** d'une déclaration (`int32_t` de `int32_t var_4`) retype la variable qu'il
 *    déclare ; un cast, lui, n'ouvre aucun menu.
 *  - ASM : un opérande **mémoire** qui désigne une variable de pile (`[esp + 0x20]`) ou une donnée
 *    (`[0x428418]`) propose « Change type… » / « Apply type… » sur *cette* cible et garde le groupe
 *    « Patch ». Un registre nu et un immédiat n'en proposent pas (l'immédiat garde son menu de format).
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { overlayFetch } from "../components/function-panel-fetch";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;
let restore: (() => void) | null = null;

afterEach(() => {
  restore?.();
  restore = null;
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

const project = {
  id: "g1",
  name: "crackme",
  size: 1000,
  sha256: "b".repeat(64),
  status: "ready" as const,
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

/* ------------------------------------------------------------------ *
 * C simulé : déclarations, cast, signature
 * ------------------------------------------------------------------ */
const CODE = [
  "void main(char *param_3)",
  "{",
  "  int iVar1;",
  "  char *pcVar2;",
  "  iVar1 = (int)pcVar2;",
  "}",
];
const LINES = CODE.map(() => ({ addresses: [] as string[] }));

function spanOf(id: string, line: number, text: string, occurrence: number, extra: Record<string, unknown>) {
  let from = -1;
  for (let count = 0; count <= occurrence; count += 1) from = CODE[line]!.indexOf(text, from + 1);
  return { id, line, start: from, end: from + text.length, ...extra };
}

const SPANS = [
  spanOf("t0", 0, "void", 0, { token: "c.type" }),
  spanOf("t1", 0, "main", 0, { token: "c.function", target: "/function/0x1000:Code_x86_64" }),
  spanOf("t2", 0, "char", 0, { token: "c.type" }),
  spanOf("t3", 0, "*", 0, { token: "c.operator" }),
  spanOf("t4", 0, "param_3", 0, { token: "c.function_parameter", target: "/function/0x1000/local/param_3" }),
  spanOf("t5", 2, "int", 0, { token: "c.type" }),
  spanOf("t6", 2, "iVar1", 0, { token: "c.variable", target: "/function/0x1000/local/iVar1" }),
  spanOf("t7", 3, "char", 0, { token: "c.type" }),
  spanOf("t8", 3, "*", 0, { token: "c.operator" }),
  spanOf("t9", 3, "pcVar2", 0, { token: "c.variable", target: "/function/0x1000/local/pcVar2" }),
  spanOf("t10", 4, "iVar1", 0, { token: "c.variable", target: "/function/0x1000/local/iVar1" }),
  spanOf("t11", 4, "int", 0, { token: "c.type" }),
  spanOf("t12", 4, "pcVar2", 0, { token: "c.variable", target: "/function/0x1000/local/pcVar2" }),
];

/* ------------------------------------------------------------------ *
 * ASM simulé : pile, donnée, registre, immédiat
 * ------------------------------------------------------------------ */
const ASM = [
  {
    address: "0x1000",
    bytes: "8b742420",
    mnemonic: "mov",
    operands: "esi,dword ptr [esp + 0x20]",
    kind: "other" as const,
    tokens: [
      { text: "mov", token: "asm.mnemonic" },
      { text: " ", token: "" },
      { text: "esi", token: "asm.register" },
      { text: ",", token: "" },
      { text: "dword", token: "asm.helper" },
      { text: " ", token: "" },
      { text: "ptr", token: "asm.helper" },
      { text: " ", token: "" },
      { text: "[esp + 0x20]", token: "asm.memory-operand", target: "/function/0x1000/param/0" },
    ],
  },
  {
    address: "0x1004",
    bytes: "a118842400",
    mnemonic: "mov",
    operands: "eax,dword ptr [0x428418]",
    kind: "other" as const,
    tokens: [
      { text: "mov", token: "asm.mnemonic" },
      { text: " ", token: "" },
      { text: "eax", token: "asm.register" },
      { text: ",", token: "" },
      { text: "dword", token: "asm.helper" },
      { text: " ", token: "" },
      { text: "ptr", token: "asm.helper" },
      { text: " ", token: "" },
      { text: "[0x428418]", token: "asm.memory-operand", target: "/global/0x428418" },
    ],
  },
  {
    address: "0x1009",
    bytes: "bf28000000",
    mnemonic: "mov",
    operands: "edi,0x28",
    kind: "other" as const,
    tokens: [
      { text: "mov", token: "asm.mnemonic" },
      { text: " ", token: "" },
      { text: "edi", token: "asm.register" },
      { text: ",", token: "" },
      { text: "0x28", token: "asm.immediate-value" },
    ],
  },
  {
    address: "0x100e",
    bytes: "50",
    mnemonic: "push",
    operands: "eax",
    kind: "other" as const,
    tokens: [
      { text: "push", token: "asm.mnemonic" },
      { text: " ", token: "" },
      { text: "eax", token: "asm.register" },
    ],
  },
];

async function open(view: "c" | "asm") {
  fake = new FakeService({ projects: [project], functionCount: 2 }).install();
  const overlay = overlayFetch((call) => {
    const url = new URL(call.url, "http://uv.test");
    if (call.method === "GET" && url.pathname === "/api/uv/code/decompile") {
      return { body: { function: url.searchParams.get("function"), code: CODE.join("\n"), lines: LINES, spans: SPANS } };
    }
    if (call.method === "GET" && url.pathname === "/api/uv/code/disasm") {
      return { body: { function: url.searchParams.get("function"), name: "main", instructions: ASM } };
    }
    return undefined;
  });
  restore = overlay.restore;
  window.location.hash = "#/project/g1";
  const rendered = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(rendered.container.querySelector('[data-token-id="t5"]')).toBeTruthy(), { timeout: 5000 });
  if (view === "asm") {
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await waitFor(() => expect(rendered.container.querySelector('[data-row="0x1004"]')).toBeTruthy());
  }
  return { view: rendered, user };
}

const tokenById = (container: HTMLElement, id: string) => container.querySelector(`[data-token-id="${id}"]`) as HTMLElement;
const menuItems = (menu: HTMLElement) => within(menu).queryAllByRole("menuitem").map((item) => item.textContent ?? "");

describe("C : le type d'une déclaration retype la variable", () => {
  it("`int` de `int iVar1;` → Change type… / Apply type…, sans Rename", async () => {
    const { view } = await open("c");
    fireEvent.contextMenu(tokenById(view.container, "t5"), { clientX: 40, clientY: 60 });
    const menu = await screen.findByRole("menu", { name: "Edit" });
    const items = menuItems(menu);
    expect(items.some((text) => text.startsWith("Change type…"))).toBe(true);
    expect(items.some((text) => text.startsWith("Apply type…"))).toBe(true);
    expect(items.some((text) => text.startsWith("Rename"))).toBe(false);
  });

  it("Change type… poste retype sur la variable déclarée, pas sur le jeton de type", async () => {
    const { view, user } = await open("c");
    fireEvent.contextMenu(tokenById(view.container, "t5"), { clientX: 40, clientY: 60 });
    await user.click(await screen.findByRole("menuitem", { name: /^Change type…/ }));
    const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
    fireEvent.change(field, { target: { value: "long" } });
    fireEvent.keyDown(field, { key: "Enter" });
    await waitFor(() => {
      const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
      expect(call).toBeTruthy();
      expect(JSON.parse(String(call!.body))).toEqual({ action: "retype", target: "/function/0x1000/local/iVar1", value: "long" });
    });
  });

  it("`char` de `char *pcVar2;` et de la signature `char *param_3` : la variable après le `*`", async () => {
    const { view } = await open("c");
    for (const id of ["t7", "t2"]) {
      fireEvent.contextMenu(tokenById(view.container, id), { clientX: 40, clientY: 60 });
      const menu = await screen.findByRole("menu", { name: "Edit" });
      expect(menuItems(menu).some((text) => text.startsWith("Change type…")), id).toBe(true);
      fireEvent.keyDown(document, { key: "Escape" });
      await waitFor(() => expect(screen.queryByRole("menu", { name: "Edit" })).toBeNull());
    }
  });

  it("un cast `(int)pcVar2` et le type de retour d'un nom de fonction n'ouvrent aucun menu", async () => {
    const { view } = await open("c");
    for (const id of ["t11", "t0"]) {
      fireEvent.contextMenu(tokenById(view.container, id), { clientX: 40, clientY: 60 });
      expect(screen.queryByRole("menu", { name: "Edit" }), id).toBeNull();
    }
  });
});

describe("ASM : un opérande mémoire retype la variable ou la donnée visée", () => {
  const operand = (container: HTMLElement, address: string) =>
    container.querySelector(`[data-row="${address}"] [data-asm-target]`) as HTMLElement;

  it("[esp + 0x20] → Change type… et Apply type…, avec le groupe Patch conservé", async () => {
    const { view } = await open("asm");
    fireEvent.contextMenu(operand(view.container, "0x1000"), { clientX: 60, clientY: 80 });
    const menu = await screen.findByRole("menu", { name: "Edit" });
    const items = menuItems(menu);
    expect(items.some((text) => text.startsWith("Change type…"))).toBe(true);
    expect(items.some((text) => text.startsWith("Apply type…"))).toBe(true);
    expect(items).toContain("NOP instruction");
    expect(items.some((text) => text.startsWith("Rename"))).toBe(false);
  });

  it("Change type… sur la pile poste retype sur /param/0 et ne montre pas le chemin brut", async () => {
    const { view, user } = await open("asm");
    fireEvent.contextMenu(operand(view.container, "0x1000"), { clientX: 60, clientY: 80 });
    await user.click(await screen.findByRole("menuitem", { name: /^Change type…/ }));
    const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
    expect(document.body.textContent).toContain("param_1");
    expect(document.body.textContent).not.toContain("/function/0x1000/param/0");
    fireEvent.change(field, { target: { value: "char *" } });
    fireEvent.keyDown(field, { key: "Enter" });
    await waitFor(() => {
      const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
      expect(call).toBeTruthy();
      expect(JSON.parse(String(call!.body))).toEqual({ action: "retype", target: "/function/0x1000/param/0", value: "char *" });
    });
  });

  it("[0x428418] → retype sur /global/0x428418 (le type de la donnée à cette adresse)", async () => {
    const { view, user } = await open("asm");
    fireEvent.contextMenu(operand(view.container, "0x1004"), { clientX: 60, clientY: 80 });
    await user.click(await screen.findByRole("menuitem", { name: /^Change type…/ }));
    const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
    fireEvent.change(field, { target: { value: "long" } });
    fireEvent.keyDown(field, { key: "Enter" });
    await waitFor(() => {
      const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
      expect(call).toBeTruthy();
      expect(JSON.parse(String(call!.body))).toEqual({ action: "retype", target: "/global/0x428418", value: "long" });
    });
  });

  it("un registre nu n'a pas de Change type… (menu de la ligne) ; un immédiat garde son menu de format", async () => {
    const { view } = await open("asm");
    const register = view.container.querySelector('[data-row="0x100e"] [data-register="eax"]') as HTMLElement;
    fireEvent.contextMenu(register, { clientX: 60, clientY: 80 });
    const menu = await screen.findByRole("menu", { name: "Edit" });
    expect(menuItems(menu).some((text) => text.startsWith("Change type…"))).toBe(false);
    // la ligne n'est pas une donnée : « Apply type… » sur l'adresse de l'instruction serait refusé par Ghidra
    expect(menuItems(menu).some((text) => text.startsWith("Apply type…"))).toBe(false);
    expect(menuItems(menu)).toContain("NOP instruction");
    fireEvent.keyDown(document, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("menu", { name: "Edit" })).toBeNull());

    const immediate = view.container.querySelector('[data-row="0x1009"] [data-number-key]') as HTMLElement;
    fireEvent.contextMenu(immediate, { clientX: 60, clientY: 80 });
    expect(await screen.findByRole("menu", { name: /Number format|Convert constant/ })).toBeTruthy();
    expect(screen.queryByRole("menuitem", { name: /^Change type…/ })).toBeNull();
  });

  it("un opérande sans cible (pas de variable ni de donnée) garde le menu de la ligne", async () => {
    const { view } = await open("asm");
    const row = view.container.querySelector('[data-row="0x1009"] [data-asm-body]') as HTMLElement;
    fireEvent.contextMenu(row, { clientX: 60, clientY: 80 });
    const menu = await screen.findByRole("menu", { name: "Edit" });
    expect(menuItems(menu).some((text) => text.startsWith("Change type…"))).toBe(false);
    expect(menuItems(menu).some((text) => text.startsWith("Apply type…"))).toBe(false);
  });
});

describe("Listing : une ligne de données propose le type de la donnée", () => {
  async function openListing() {
    fake = new FakeService({
      projects: [project],
      functionCount: 2,
      artifactDelayMs: 0,
      resolveTo: { "0x10017c0": { kind: "data", address: "0x10017c0" } },
    }).install();
    fake.linearLines = [
      { address: "0x10017c0", section: ".data", bytes: "00000000", disasm: "dd 0x0", function: null, kind: "data" },
      { address: "0x10017c4", section: ".text", bytes: "90", disasm: "nop", function: null, kind: "code" },
    ];
    window.location.hash = "#/project/g1";
    const view = render(<App />);
    const user = userEvent.setup();
    await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
    await user.click(screen.getByRole("button", { name: "ASM" }));
    await waitFor(() => expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy(), { timeout: 5000 });
    fireEvent.keyDown(window, { key: "g" });
    const field = (await screen.findByLabelText("Jump to address or name")) as HTMLInputElement;
    await user.clear(field);
    await user.type(field, "0x10017c0{Enter}");
    await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x10017c0"]')).toBeTruthy());
    return { view, user };
  }

  it("donnée : Change type… ouvre l'éditeur de `d <adresse> <type>`, Apply type… le popover de types", async () => {
    const { view, user } = await openListing();
    fireEvent.contextMenu(view.container.querySelector('[data-linear-row="0x10017c0"]') as HTMLElement, { clientX: 30, clientY: 40 });
    const menu = await screen.findByRole("menu", { name: "Function" });
    expect(within(menu).getByRole("menuitem", { name: /^Apply type…/ })).toBeTruthy();
    await user.click(within(menu).getByRole("menuitem", { name: /^Change type…/ }));
    const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
    fireEvent.change(field, { target: { value: "dword" } });
    fireEvent.keyDown(field, { key: "Enter" });
    await waitFor(() => {
      const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/command");
      expect(call).toBeTruthy();
      expect(JSON.parse(String(call!.body)).line).toBe("d 0x10017c0 dword");
    });
  });

  it("une ligne de code du Listing n'a ni Change type… ni Apply type…", async () => {
    const { view } = await openListing();
    fireEvent.contextMenu(view.container.querySelector('[data-linear-row="0x10017c4"]') as HTMLElement, { clientX: 30, clientY: 40 });
    const menu = await screen.findByRole("menu", { name: "Function" });
    expect(within(menu).queryByRole("menuitem", { name: /^Change type…/ })).toBeNull();
    expect(within(menu).queryByRole("menuitem", { name: /^Apply type…/ })).toBeNull();
  });
});
