/**
 * G6 (sous-agent D) : actions de type dans le C — « Auto create structure », touche `T` (popover)
 * et glisser-déposer d'un type sur une variable. Le faux service du projet répond à tout sauf aux routes
 * `/api/uv/types*`, qu'un `fetch` intercalé simule ici (le fichier partagé `fake-service.ts` n'est pas touché).
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { TYPES_CHANGED_EVENT, TYPE_DRAG_MIME } from "../api/ghidra-types";
import type { Capabilities } from "../lib/capabilities";
import {
  describeAutoStructError,
  functionAddressOfTarget,
  isApplyTypeTarget,
  isVariableTarget,
  variableNameOfTarget,
} from "../lib/type-actions";
import { CAPABILITIES_FIXTURE, FakeService } from "../test/fake-service";
import { pressKey } from "../test/keys";

let fake: FakeService | null = null;
const typeCalls: Array<{ method: string; url: string; body: unknown }> = [];
let autoStructReply: { status: number; body: unknown } | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  typeCalls.length = 0;
  autoStructReply = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const EDIT = { epoch: 9, undo: "Edit type", redo: null, canUndo: true, canRedo: false };
const CTX = {
  name: "ctx_t",
  kind: "struct",
  size: 8,
  path: "/auto/ctx_t",
  category: "/auto",
  archive: "program",
  cDeclaration: "struct ctx_t {\n  undefined8 field_0x0;\n};",
  members: [{ index: 0, offset: 0, name: "field_0x0", type: "undefined8", size: 8, comment: "", padding: false }],
};

/** Table ghidra + les actions de G6 (la fixture partagée sera mise à jour par le service). */
const withTypeActions = (actions: string[]): Capabilities => ({
  engine: "ghidra",
  actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, type: actions },
});

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

async function openC(capabilities?: Capabilities) {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "sample",
        size: 1000,
        sha256: "a".repeat(64),
        status: "ready" as const,
        engine: "ghidra" as const,
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
    ],
    functionCount: 3,
    artifactDelayMs: 0,
    ...(capabilities ? { capabilities } : {}),
  }).install();
  const base = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (!url.startsWith("/api/uv/types")) return base(input, init);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    typeCalls.push({ method, url, body });
    if (url === "/api/uv/types/auto-struct") {
      if (autoStructReply) return json(autoStructReply.status, autoStructReply.body);
      return json(200, { type: CTX, variable: body.variable, before: "undefined8", after: "ctx_t *", snapshot: {}, ...EDIT });
    }
    if (url === "/api/uv/types/apply") {
      return json(200, { target: body.target, before: "undefined8", after: body.type, changedFunctions: ["0x1000"], ...EDIT });
    }
    if (url === "/api/uv/types/auto/ctx_t") return json(200, CTX);
    if (url.startsWith("/api/uv/types")) {
      return json(200, {
        epoch: 1,
        engine: "ghidra",
        categories: [],
        types: [
          { name: "ctx_t", kind: "struct", size: 8, path: "/auto/ctx_t", category: "/auto", archive: "program" },
          { name: "size_t", kind: "typedef", size: 8, path: "/generic_clib/size_t", category: "/generic_clib", archive: "generic_clib" },
        ],
      });
    }
    return json(404, { error: { code: "not-found", message: "not found" } });
  }) as typeof fetch;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  return { view, user };
}

const PARAM = '[data-span-target*="/param/0"]';
const span = (view: ReturnType<typeof render>, selector: string) =>
  waitFor(() => {
    const element = view.container.querySelector(selector) as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });

async function menuFor(view: ReturnType<typeof render>) {
  fireEvent.contextMenu(await span(view, PARAM), { clientX: 40, clientY: 60 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await within(menu).findByRole("menuitem", { name: /Rename/ });
  return menu;
}

/** Sélectionne le span d'un clic droit (un clic navigue vers la cible) puis referme le menu. */
async function selectSpan(view: ReturnType<typeof render>, element: HTMLElement) {
  fireEvent.contextMenu(element, { clientX: 40, clientY: 60 });
  await screen.findByRole("menu", { name: "Edit" });
  fireEvent.pointerDown(document.body);
  await waitFor(() => expect(screen.queryByRole("menu", { name: "Edit" })).toBeNull());
  expect(view.container.querySelector(PARAM)).toBeTruthy();
}

const ALL = ["list", "get", "create-type", "edit-type", "delete-type", "apply-type", "auto-struct", "import-header", "archives"];

describe("fonctions pures (lib/type-actions)", () => {
  it("cibles : application, variable, adresse de fonction, nom de variable", () => {
    expect(isApplyTypeTarget("/function/0x1000:Code_x86_64/param/0")).toBe(true);
    expect(isApplyTypeTarget("/function/0x1000/return")).toBe(true);
    expect(isApplyTypeTarget("/global/0x427288")).toBe(true);
    expect(isApplyTypeTarget("/address/0x406920")).toBe(true);
    expect(isApplyTypeTarget("/function/0x1000:Code_x86_64")).toBe(false);
    expect(isApplyTypeTarget("/segment/0x1000")).toBe(false);
    expect(isVariableTarget("/function/0x1000/local/var_4")).toBe(true);
    expect(isVariableTarget("/global/0x427288")).toBe(false);
    expect(functionAddressOfTarget("/function/0x1000:Code_x86_64/param/0")).toBe("0x1000");
    expect(variableNameOfTarget("/function/0x1000/local/var_4", "")).toBe("var_4");
    expect(variableNameOfTarget("/function/0x1000/param/0", "param_1")).toBe("param_1");
    expect(describeAutoStructError({ code: "auto-struct-empty", message: "x" })).toMatch(/No field accesses/);
  });
});

describe("Auto create structure", () => {
  it("absent sans la capacité `type`/`auto-struct`", async () => {
    const { view } = await openC(withTypeActions(["list", "get"]));
    const menu = await menuFor(view);
    expect(within(menu).queryByRole("menuitem", { name: "Auto create structure" })).toBeNull();
    expect(within(menu).queryByRole("menuitem", { name: /Apply type/ })).toBeNull();
  });

  it("menu → POST /types/auto-struct → ouverture de l'éditeur sur la struct créée, le C est rechargé", async () => {
    const { view } = await openC(withTypeActions(ALL));
    const text = (await span(view, PARAM)).textContent!.trim();
    const decompilesBefore = fake!.calls.filter((call) => call.url.includes("decompile")).length;
    const events: unknown[] = [];
    const listener = (event: Event) => events.push((event as CustomEvent).detail);
    window.addEventListener(TYPES_CHANGED_EVENT, listener);
    const menu = await menuFor(view);
    fireEvent.click(within(menu).getByRole("menuitem", { name: "Auto create structure" }));
    expect(await screen.findByRole("dialog", { name: "Edit struct ctx_t" })).toBeTruthy();
    window.removeEventListener(TYPES_CHANGED_EVENT, listener);
    const call = typeCalls.find((entry) => entry.url === "/api/uv/types/auto-struct")!;
    expect(call.method).toBe("POST");
    expect(call.body).toEqual({ function: "0x1000", variable: text });
    expect(events).toContainEqual({ paths: ["/auto/ctx_t"], functions: ["0x1000"] });
    await waitFor(() => expect(fake!.calls.filter((entry) => entry.url.includes("decompile")).length).toBeGreaterThan(decompilesBefore));
  });

  it("`auto-struct-empty` : message anglais dans la zone de notice, aucun éditeur", async () => {
    autoStructReply = { status: 409, body: { error: { code: "auto-struct-empty", message: "No accesses found" } } };
    const { view } = await openC(withTypeActions(ALL));
    const menu = await menuFor(view);
    fireEvent.click(within(menu).getByRole("menuitem", { name: "Auto create structure" }));
    expect(await screen.findByText(/No field accesses found/)).toBeTruthy();
    expect(screen.queryByRole("dialog", { name: /Edit struct/ })).toBeNull();
  });
});

describe("touche T et popover d'application", () => {
  it("T sur une variable sélectionnée ouvre le popover ; filtre + Entrée → POST /types/apply, le C est rechargé", async () => {
    const { view, user } = await openC(withTypeActions(ALL));
    const button = await span(view, PARAM);
    const text = button.textContent!.trim();
    await selectSpan(view, button);
    const decompilesBefore = fake!.calls.filter((call) => call.url.includes("decompile")).length;
    await pressKey("t");
    const dialog = await screen.findByRole("dialog", { name: `Apply type to ${text}` });
    await waitFor(() => expect(within(dialog).getAllByRole("option")).toHaveLength(2));
    await user.type(within(dialog).getByRole("combobox"), "size");
    await waitFor(() => expect(within(dialog).getAllByRole("option")).toHaveLength(1));
    await user.keyboard("{Enter}");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Apply type to/ })).toBeNull());
    const apply = typeCalls.find((entry) => entry.url === "/api/uv/types/apply")!;
    expect(apply.body).toEqual({ target: expect.stringMatching(/^\/function\/0x1000(:[\w.$-]+)?\/param\/0$/), type: "/generic_clib/size_t" });
    await waitFor(() => expect(fake!.calls.filter((entry) => entry.url.includes("decompile")).length).toBeGreaterThan(decompilesBefore));
  });

  it("l'entrée de menu « Apply type… » ouvre le même popover", async () => {
    const { view } = await openC(withTypeActions(ALL));
    const menu = await menuFor(view);
    fireEvent.click(within(menu).getByRole("menuitem", { name: /Apply type/ }));
    expect(await screen.findByRole("dialog", { name: /Apply type to/ })).toBeTruthy();
  });

  it("sans la capacité `apply-type`, T ne fait rien", async () => {
    const { view } = await openC(withTypeActions(["list", "get"]));
    await selectSpan(view, await span(view, PARAM));
    await pressKey("t");
    expect(screen.queryByRole("dialog", { name: /Apply type to/ })).toBeNull();
  });
});

describe("glisser-déposer d'un type sur une cible du C", () => {
  const transfer = (path: string) => ({
    types: [TYPE_DRAG_MIME],
    getData: (mime: string) => (mime === TYPE_DRAG_MIME ? path : ""),
    dropEffect: "none",
  });

  it("surbrillance au survol, puis POST /types/apply au dépôt", async () => {
    const { view } = await openC(withTypeActions(ALL));
    const button = await span(view, PARAM);
    fireEvent.dragEnter(button, { dataTransfer: transfer("/auto/ctx_t") });
    fireEvent.dragOver(button, { dataTransfer: transfer("/auto/ctx_t") });
    expect(button.className).toContain("outline-horizon-glow");
    expect(button.className).toContain("bg-horizon-glow/15");
    fireEvent.drop(button, { dataTransfer: transfer("/auto/ctx_t") });
    await waitFor(() => expect(typeCalls.some((entry) => entry.url === "/api/uv/types/apply")).toBe(true));
    const apply = typeCalls.find((entry) => entry.url === "/api/uv/types/apply")!;
    expect(apply.body).toEqual({ target: expect.stringMatching(/\/param\/0$/), type: "/auto/ctx_t" });
    await waitFor(() => expect((view.container.querySelector(PARAM) as HTMLElement).className).not.toContain("outline-horizon-glow"));
  });

  it("un autre glisser-déposer (fichier, texte) n'est pas accepté ; sans capacité, rien", async () => {
    const { view } = await openC(withTypeActions(["list", "get"]));
    const button = await span(view, PARAM);
    fireEvent.dragOver(button, { dataTransfer: transfer("/auto/ctx_t") });
    fireEvent.drop(button, { dataTransfer: transfer("/auto/ctx_t") });
    expect(button.className).not.toContain("outline-horizon-glow");
    expect(typeCalls.some((entry) => entry.url === "/api/uv/types/apply")).toBe(false);
  });
});
