/**
 * G7-D : « Edit type… » dans le menu contextuel du C Ghidra. La cible est résolue par
 * `GET /api/uv/types/target?target=…` (mocké ici) ; l'entrée n'existe que si le type est éditable.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { TYPES_CHANGED_EVENT } from "../api/ghidra-types";
import type { Capabilities } from "../lib/capabilities";
import { isTargetTypeTarget } from "../components/types-target-actions";
import { CAPABILITIES_FIXTURE, FakeService } from "../test/fake-service";

let fake: FakeService | null = null;
const typeCalls: Array<{ method: string; url: string }> = [];
let targetReply: { status: number; body: unknown } = { status: 200, body: {} };

afterEach(() => {
  fake?.uninstall();
  fake = null;
  typeCalls.length = 0;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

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
const EDITABLE = { path: "/auto/ctx_t", name: "ctx_t", kind: "struct", text: "ctx_t *", editable: true };

const withTypeActions = (actions: string[]): Capabilities => ({
  engine: "ghidra",
  actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, type: actions },
});
const ALL = ["list", "get", "create-type", "edit-type", "delete-type", "apply-type", "auto-struct", "import-header", "archives", "target-type"];

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

async function openC(capabilities: Capabilities) {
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
    capabilities,
  }).install();
  const base = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (!url.startsWith("/api/uv/types")) return base(input, init);
    typeCalls.push({ method: init?.method ?? "GET", url });
    if (url.startsWith("/api/uv/types/target?")) return json(targetReply.status, targetReply.body);
    if (url === "/api/uv/types/auto/ctx_t") return json(200, CTX);
    return json(200, { epoch: 1, engine: "ghidra", categories: [], types: [] });
  }) as typeof fetch;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  return view;
}

const PARAM = '[data-span-target*="/param/0"]';
async function openMenu(view: ReturnType<typeof render>) {
  const element = await waitFor(() => {
    const found = view.container.querySelector(PARAM) as HTMLElement | null;
    expect(found).toBeTruthy();
    return found!;
  });
  fireEvent.contextMenu(element, { clientX: 40, clientY: 60 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await within(menu).findByRole("menuitem", { name: /Rename/ });
  return menu;
}

const targetCalls = () => typeCalls.filter((call) => call.url.startsWith("/api/uv/types/target?"));

describe("Edit type… (menu du C)", () => {
  it("cible éditable : l'entrée ouvre l'éditeur du type résolu", async () => {
    targetReply = { status: 200, body: EDITABLE };
    const view = await openC(withTypeActions(ALL));
    const menu = await openMenu(view);
    const item = await within(menu).findByRole("menuitem", { name: "Edit type…" });
    expect(targetCalls()).toHaveLength(1);
    expect(decodeURIComponent(targetCalls()[0].url.split("target=")[1])).toMatch(/^\/function\/0x1000(:[\w.$-]+)?\/param\/0$/);
    fireEvent.click(item);
    expect(await screen.findByRole("dialog", { name: "Edit struct ctx_t" })).toBeTruthy();
    expect(typeCalls.some((call) => call.url === "/api/uv/types/auto/ctx_t")).toBe(true);
    expect(screen.queryByRole("menu", { name: "Edit" })).toBeNull();
  });

  it("le cache évite un second aller-retour tant que rien n'a changé, `uv:types-changed` le vide", async () => {
    targetReply = { status: 200, body: EDITABLE };
    const view = await openC(withTypeActions(ALL));
    const menu = await openMenu(view);
    await within(menu).findByRole("menuitem", { name: "Edit type…" });
    fireEvent.pointerDown(document.body);
    await waitFor(() => expect(screen.queryByRole("menu", { name: "Edit" })).toBeNull());
    const again = await openMenu(view);
    await within(again).findByRole("menuitem", { name: "Edit type…" });
    expect(targetCalls()).toHaveLength(1);
    fireEvent.pointerDown(document.body);
    await waitFor(() => expect(screen.queryByRole("menu", { name: "Edit" })).toBeNull());
    window.dispatchEvent(new CustomEvent(TYPES_CHANGED_EVENT, { detail: {} }));
    const third = await openMenu(view);
    await within(third).findByRole("menuitem", { name: "Edit type…" });
    await waitFor(() => expect(targetCalls().length).toBeGreaterThanOrEqual(2));
  });

  it("type non éditable (primitif) : entrée absente", async () => {
    targetReply = { status: 200, body: { path: "/int", name: "int", kind: "primitive", text: "int", editable: false } };
    const view = await openC(withTypeActions(ALL));
    const menu = await openMenu(view);
    await waitFor(() => expect(targetCalls()).toHaveLength(1));
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(within(menu).queryByRole("menuitem", { name: "Edit type…" })).toBeNull();
    expect(within(menu).getByRole("menuitem", { name: /Apply type/ })).toBeTruthy();
  });

  it("`type-not-found` (404) : entrée absente", async () => {
    targetReply = { status: 404, body: { error: { code: "type-not-found", message: "No usable type" } } };
    const view = await openC(withTypeActions(ALL));
    const menu = await openMenu(view);
    await waitFor(() => expect(targetCalls()).toHaveLength(1));
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(within(menu).queryByRole("menuitem", { name: "Edit type…" })).toBeNull();
  });

  it("sans `target-type` : aucun appel, aucune entrée", async () => {
    targetReply = { status: 200, body: EDITABLE };
    const view = await openC(withTypeActions(ALL.filter((action) => action !== "target-type")));
    const menu = await openMenu(view);
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(within(menu).queryByRole("menuitem", { name: "Edit type…" })).toBeNull();
    expect(targetCalls()).toHaveLength(0);
  });

  it("sans `edit-type` : aucun appel, aucune entrée", async () => {
    targetReply = { status: 200, body: EDITABLE };
    const view = await openC(withTypeActions(ALL.filter((action) => action !== "edit-type")));
    const menu = await openMenu(view);
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(within(menu).queryByRole("menuitem", { name: "Edit type…" })).toBeNull();
    expect(targetCalls()).toHaveLength(0);
  });
});

describe("isTargetTypeTarget", () => {
  it("variables, paramètre, retour, global, adresse et champ de type", () => {
    expect(isTargetTypeTarget("/function/0x1000:ram/local/var_4")).toBe(true);
    expect(isTargetTypeTarget("/function/0x1000/return")).toBe(true);
    expect(isTargetTypeTarget("/global/0x427288")).toBe(true);
    expect(isTargetTypeTarget("/address/0x406920")).toBe(true);
    expect(isTargetTypeTarget("/type/ctx_t/field/2")).toBe(true);
    expect(isTargetTypeTarget("/function/0x1000:ram")).toBe(false);
    expect(isTargetTypeTarget(null)).toBe(false);
  });
});
