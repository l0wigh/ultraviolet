/**
 * G7-C : menu contextuel Ghidra (convention d'appel, noreturn, Create function here…, repli Delete),
 * touche F et rechargement du C sur `uv:function-changed`. Les routes `/functions/…` sont simulées par
 * `function-panel-fetch` ; le reste vient du `FakeService`.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { notifyFunctionChanged } from "../api/ghidra-function";
import { functionInfo, functionService, overlayFetch } from "../components/function-panel-fetch";
import type { Capabilities } from "../lib/capabilities";
import { CAPABILITIES_FIXTURE, FakeService } from "../test/fake-service";
import { pressKey } from "../test/keys";

let fake: FakeService | null = null;
let restore: (() => void) | null = null;

afterEach(() => {
  restore?.();
  restore = null;
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const project = {
  id: "p1",
  name: "sample",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

const NEW_ACTIONS = ["set-cc", "noreturn", "clear-noreturn", "inline", "varargs", "attributes", "frame", "edit-frame"];
const withG7 = (...skip: string[]): Capabilities => ({
  engine: "ghidra",
  actions: {
    ...CAPABILITIES_FIXTURE.ghidra.actions,
    function: [
      ...CAPABILITIES_FIXTURE.ghidra.actions.function!.filter((action) => !NEW_ACTIONS.includes(action)),
      ...NEW_ACTIONS.filter((action) => !skip.includes(action)),
    ],
  },
});

const FUNCTION = '[data-span-target^="/function/"][data-span-target$=":Code_x86_64"]';

async function openC(capabilities: Capabilities, info = functionInfo({ address: "0x1000", name: "entry" })) {
  const service = functionService({ info });
  fake = new FakeService({ projects: [project], functionCount: 3, artifactDelayMs: 0, capabilities }).install();
  // posé après `install()` : les routes `/functions/…` passent d'abord, le reste va au FakeService
  const overlay = overlayFetch(service.handler);
  restore = overlay.restore;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  return { view, user: userEvent.setup(), state: service.state, calls: overlay.calls };
}

const span = (view: ReturnType<typeof render>, selector: string) =>
  waitFor(() => {
    const element = view.container.querySelector(selector) as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });

async function menuOn(view: ReturnType<typeof render>, selector = FUNCTION) {
  fireEvent.contextMenu(await span(view, selector), { clientX: 40, clientY: 60 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await within(menu).findByRole("menuitem", { name: /Rename/ });
  return menu;
}

describe("menu d'une fonction Ghidra (C)", () => {
  it("propose convention d'appel, noreturn et le panneau, lus par /attributes", async () => {
    const { view, user, calls } = await openC(withG7());
    const menu = await menuOn(view);
    await within(menu).findByRole("menuitem", { name: "Mark as noreturn" });
    expect(calls.some((call) => call.url.endsWith("/attributes"))).toBe(true);
    expect(within(menu).getByRole("menuitem", { name: "Function attributes…" })).toBeTruthy();

    await user.click(within(menu).getByRole("menuitem", { name: /Calling convention/ }));
    const radios = within(menu).getAllByRole("menuitemradio");
    expect(radios.map((item) => item.textContent)).toContain("✓ __cdecl");
    await user.click(within(menu).getByRole("menuitemradio", { name: "__stdcall" }));
    await waitFor(() => expect(calls.some((call) => call.method === "POST" && call.url === "/api/uv/edits")).toBe(true));
    const post = calls.find((call) => call.method === "POST" && call.url === "/api/uv/edits")!;
    expect(post.body).toMatchObject({ action: "set-cc", value: "__stdcall" });
    expect(String((post.body as { target: string }).target)).toMatch(/^\/(function|address)\/0x1000/);
  });

  it("une fonction déjà noreturn propose « Clear noreturn »", async () => {
    const { view, user, calls } = await openC(withG7(), functionInfo({ address: "0x1000", noReturn: true }));
    const menu = await menuOn(view);
    await user.click(await within(menu).findByRole("menuitem", { name: "Clear noreturn" }));
    await waitFor(() => expect(calls.some((call) => call.method === "POST")).toBe(true));
    expect(calls.find((call) => call.method === "POST")!.body).toMatchObject({ action: "clear-noreturn", value: "" });
  });

  it("sans les capacités G7, aucune entrée nouvelle et aucune requête /functions", async () => {
    const { view, calls } = await openC(withG7(...NEW_ACTIONS));
    const menu = await menuOn(view);
    for (const absent of [/noreturn/i, /Calling convention/, /Function attributes/]) {
      expect(within(menu).queryByRole("menuitem", { name: absent }), String(absent)).toBeNull();
    }
    expect(calls).toHaveLength(0);
  });

  it("capacité par capacité : sans set-cc, plus de convention ; sans attributes, plus de panneau", async () => {
    const { view } = await openC(withG7("set-cc", "noreturn", "clear-noreturn"));
    const menu = await menuOn(view);
    await within(menu).findByRole("menuitem", { name: "Function attributes…" });
    expect(within(menu).queryByRole("menuitem", { name: /Calling convention/ })).toBeNull();
    expect(within(menu).queryByRole("menuitem", { name: /noreturn/i })).toBeNull();
  });

  it("Delete function… reste proposé sur la cible /function/0x…, repli sans rizin/function", async () => {
    const { view } = await openC(withG7());
    const menu = await menuOn(view);
    expect(await within(menu).findByRole("menuitem", { name: /Delete function/ })).toBeTruthy();
    expect(fake!.calls.some((call) => call.url.startsWith("/api/uv/rizin/function"))).toBe(false);
  });
});

describe("touche F", () => {
  it("ouvre le panneau de la fonction courante ; Échap le ferme", async () => {
    const { view } = await openC(withG7());
    await span(view, FUNCTION);
    await pressKey("f");
    const dialog = await screen.findByRole("dialog", { name: /^Function / });
    expect(dialog).toBeTruthy();
    await within(dialog).findByRole("combobox", { name: "Calling convention" });
    fireEvent.keyDown(dialog, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /^Function / })).toBeNull());
    await pressKey("F");
    expect(await screen.findByRole("dialog", { name: /^Function / })).toBeTruthy();
  });

  it("est ignorée quand le focus est dans un champ", async () => {
    const { view } = await openC(withG7());
    await span(view, FUNCTION);
    const field = document.createElement("input");
    document.body.appendChild(field);
    field.focus();
    fireEvent.keyDown(field, { key: "f" });
    fireEvent.keyDown(window, { key: "f" });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("dialog", { name: /^Function / })).toBeNull();
    field.remove();
  });

  it("est ignorée sans capacité `attributes`", async () => {
    const { view } = await openC(withG7("attributes"));
    await span(view, FUNCTION);
    await pressKey("f");
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("dialog", { name: /^Function / })).toBeNull();
  });
});

describe("rechargement du C", () => {
  it("`uv:function-changed` relit le décompilé de la fonction", async () => {
    const { view } = await openC(withG7());
    await span(view, FUNCTION);
    const decompiles = () => fake!.calls.filter((call) => call.url.includes("/decompile")).length;
    await waitFor(() => expect(decompiles()).toBeGreaterThan(0));
    const before = decompiles();
    notifyFunctionChanged();
    await waitFor(() => expect(decompiles()).toBeGreaterThan(before));
  });
});

describe("ASM Ghidra : Create function here…", () => {
  async function openAsm() {
    const opened = await openC(withG7());
    await opened.user.click(screen.getByRole("button", { name: "ASM" }));
    await waitFor(() => expect(opened.view.container.querySelector("[data-row]")).toBeTruthy(), { timeout: 5000 });
    return opened;
  }
  const rowMenu = async (row: HTMLElement) => {
    fireEvent.contextMenu(row, { clientX: 60, clientY: 80 });
    return screen.findByRole("menu", { name: "Edit" });
  };

  it("une adresse qui n'est pas une entrée de fonction l'offre, sans rizin/function", async () => {
    const { view, user } = await openAsm();
    const rows = [...view.container.querySelectorAll("[data-row]")] as HTMLElement[];
    const inside = rows.find((row) => BigInt(row.getAttribute("data-row")!) !== 0x1000n);
    expect(inside).toBeTruthy();
    // l'adresse n'est pas l'entrée : `/attributes` la rattache à une fonction (info.address ≠ adresse)
    const menu = await rowMenu(inside!);
    await user.click(await within(menu).findByRole("menuitem", { name: "Create function here…" }));
    const field = (await screen.findByLabelText("Function name")) as HTMLInputElement;
    expect(field.value).toMatch(/^fcn\./);
    expect(field.getAttribute("autocomplete")).toBe("off");
    expect(fake!.calls.some((call) => call.url.startsWith("/api/uv/rizin/function"))).toBe(false);
  });

  it("l'entrée d'une fonction propose les attributs, pas Create function here…", async () => {
    const { view } = await openAsm();
    const entry = (await waitFor(() => {
      const row = [...view.container.querySelectorAll("[data-row]")].find((element) => BigInt(element.getAttribute("data-row")!) === 0x1000n);
      expect(row).toBeTruthy();
      return row;
    })) as HTMLElement;
    const menu = await rowMenu(entry);
    await within(menu).findByRole("menuitem", { name: "Function attributes…" });
    expect(within(menu).queryByRole("menuitem", { name: /Create function here/ })).toBeNull();
  });
});
