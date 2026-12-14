/**
 * G7-D : touche `T` et glisser-déposer d'un type sur une ligne de **données** du Listing ASM (cible
 * `/address/0x…`). Les lignes d'instruction ne sont jamais une cible. `fetch` simule `/api/uv/types*`.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { TYPES_CHANGED_EVENT, TYPE_DRAG_MIME } from "../api/ghidra-types";
import type { LinearLine } from "../api/types";
import type { CapabilityGate } from "../lib/capabilities";
import { LinearListing } from "./LinearListing";
import { isDataLine, replaceLinesRange } from "./types-target-actions";

const LINES: LinearLine[] = [
  { address: "0x1000", section: ".text", bytes: "55", disasm: "push rbp", function: "fcn.1000", kind: "code" },
  { address: "0x2000", section: ".data", bytes: "00 00 00 00 00 00 00 00", disasm: "dq 0x0", function: null, kind: "data" },
  { address: "0x2008", section: ".data", bytes: "00 00 00 00", disasm: "dd 0x0", function: null, kind: "data" },
  { address: "0x3000", section: ".junk", bytes: "ff", disasm: "db 0xff", function: null, kind: "undefined" },
];

const gate = (actions: string[]): CapabilityGate => ({ can: (family, action) => family === "type" && actions.includes(action) });
const ALL = gate(["list", "get", "apply-type", "edit-type", "target-type"]);

const calls: Array<{ method: string; url: string; body: unknown }> = [];
const realFetch = globalThis.fetch;
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

beforeEach(() => {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    calls.push({ method: init?.method ?? "GET", url, body });
    if (url === "/api/uv/types/apply") {
      return json(200, { target: body.target, before: "undefined8", after: "ctx_t", changedFunctions: [], epoch: 3, undo: "x", redo: null, canUndo: true, canRedo: false });
    }
    return json(200, {
      epoch: 1,
      engine: "ghidra",
      categories: [],
      types: [
        { name: "ctx_t", kind: "struct", size: 8, path: "/auto/ctx_t", category: "/auto", archive: "program" },
        { name: "size_t", kind: "typedef", size: 8, path: "/generic_clib/size_t", category: "/generic_clib", archive: "generic_clib" },
      ],
    });
  }) as typeof fetch;
});

afterEach(() => {
  globalThis.fetch = realFetch;
  calls.length = 0;
});

let loads = 0;
async function openListing(capabilities: CapabilityGate = ALL) {
  loads = 0;
  const view = render(
    <LinearListing
      address="0x1000"
      capabilities={capabilities}
      onOpenFunction={() => undefined}
      onCommand={async () => undefined}
      load={async () => {
        loads += 1;
        return LINES;
      }}
    />,
  );
  await waitFor(() => expect(view.container.querySelector('[data-linear-row="0x2000"]')).toBeTruthy());
  return view;
}

const row = (view: ReturnType<typeof render>, address: string) =>
  view.container.querySelector(`[data-linear-row="${address}"]`) as HTMLElement;

const select = (view: ReturnType<typeof render>, address: string) =>
  fireEvent.click(view.container.querySelector(`[data-row="${address}"]`) as HTMLElement);

const transfer = (path: string) => ({
  types: [TYPE_DRAG_MIME],
  getData: (mime: string) => (mime === TYPE_DRAG_MIME ? path : ""),
  dropEffect: "none",
});

const applies = () => calls.filter((call) => call.url === "/api/uv/types/apply");

describe("T sur le Listing ASM", () => {
  it("sur une ligne de données : popover, filtre + Entrée → POST /types/apply avec /address/0x…", async () => {
    const view = await openListing();
    select(view, "0x2000");
    fireEvent.keyDown(window, { key: "t" });
    const dialog = await screen.findByRole("dialog", { name: "Apply type to 0x2000" });
    await waitFor(() => expect(within(dialog).getAllByRole("option")).toHaveLength(2));
    fireEvent.change(within(dialog).getByRole("combobox"), { target: { value: "ctx" } });
    await waitFor(() => expect(within(dialog).getAllByRole("option")).toHaveLength(1));
    fireEvent.keyDown(within(dialog).getByRole("combobox"), { key: "Enter" });
    await waitFor(() => expect(applies()).toHaveLength(1));
    expect(applies()[0].body).toEqual({ target: "/address/0x2000", type: "/auto/ctx_t" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Apply type to/ })).toBeNull());
    // le Listing relit les lignes touchées
    await waitFor(() => expect(loads).toBeGreaterThan(1));
    expect(await screen.findByText("Applied ctx_t")).toBeTruthy();
  });

  it("sur une instruction : aucun popover, message en anglais", async () => {
    const view = await openListing();
    select(view, "0x1000");
    fireEvent.keyDown(window, { key: "T" });
    expect(await screen.findByText("Select a data line first.")).toBeTruthy();
    expect(screen.queryByRole("dialog", { name: /Apply type to/ })).toBeNull();
  });

  it("sans la capacité `apply-type`, T ne fait rien", async () => {
    const view = await openListing(gate(["list", "get"]));
    select(view, "0x2000");
    fireEvent.keyDown(window, { key: "t" });
    expect(screen.queryByRole("dialog", { name: /Apply type to/ })).toBeNull();
    expect(screen.queryByText("Select a data line first.")).toBeNull();
  });
});

describe("glisser-déposer d'un type sur le Listing ASM", () => {
  it("ligne de données : surbrillance au survol, puis POST /types/apply au dépôt", async () => {
    const view = await openListing();
    const target = row(view, "0x2008");
    fireEvent.dragEnter(target, { dataTransfer: transfer("/auto/ctx_t") });
    fireEvent.dragOver(target, { dataTransfer: transfer("/auto/ctx_t") });
    expect(target.className).toContain("outline-horizon-glow");
    expect(target.className).toContain("bg-horizon-glow/15");
    const events: unknown[] = [];
    const listener = (event: Event) => events.push((event as CustomEvent).detail);
    window.addEventListener(TYPES_CHANGED_EVENT, listener);
    fireEvent.drop(target, { dataTransfer: transfer("/auto/ctx_t") });
    await waitFor(() => expect(applies()).toHaveLength(1));
    window.removeEventListener(TYPES_CHANGED_EVENT, listener);
    expect(applies()[0].body).toEqual({ target: "/address/0x2008", type: "/auto/ctx_t" });
    expect(events).toHaveLength(1);
    await waitFor(() => expect(target.className).not.toContain("outline-horizon-glow"));
  });

  it("ligne d'instruction ou non définie : ni surbrillance ni dépôt", async () => {
    const view = await openListing();
    for (const address of ["0x1000", "0x3000"]) {
      const target = row(view, address);
      fireEvent.dragOver(target, { dataTransfer: transfer("/auto/ctx_t") });
      expect(target.className).not.toContain("outline-horizon-glow");
      fireEvent.drop(target, { dataTransfer: transfer("/auto/ctx_t") });
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(applies()).toHaveLength(0);
  });

  it("autre glisser-déposer, ou sans capacité `apply-type` : rien", async () => {
    const view = await openListing();
    const target = row(view, "0x2000");
    fireEvent.dragOver(target, { dataTransfer: { types: ["Files"], getData: () => "", dropEffect: "none" } });
    expect(target.className).not.toContain("outline-horizon-glow");
    const denied = await openListing(gate(["list", "get"]));
    const other = denied.container.querySelector('[data-linear-row="0x2000"]') as HTMLElement;
    fireEvent.dragOver(other, { dataTransfer: transfer("/auto/ctx_t") });
    fireEvent.drop(other, { dataTransfer: transfer("/auto/ctx_t") });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(applies()).toHaveLength(0);
  });

  it("une erreur du service s'affiche en anglais", async () => {
    const view = await openListing();
    const inner = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "/api/uv/types/apply") return json(409, { error: { code: "type-conflict", message: "Data overlaps an existing item" } });
      return inner(input, init);
    }) as typeof fetch;
    fireEvent.drop(row(view, "0x2000"), { dataTransfer: transfer("/auto/ctx_t") });
    expect(await screen.findByText("Data overlaps an existing item")).toBeTruthy();
  });
});

describe("fonctions pures", () => {
  it("isDataLine et replaceLinesRange", () => {
    expect(isDataLine(LINES[1])).toBe(true);
    expect(isDataLine(LINES[0])).toBe(false);
    expect(isDataLine(null)).toBe(false);
    const fresh: LinearLine[] = [
      { ...LINES[1], disasm: "struct ctx_t" },
      { address: "0x2008", section: ".data", bytes: "", disasm: "pad", function: null, kind: "data" },
    ];
    const merged = replaceLinesRange(LINES, fresh);
    expect(merged.map((line) => line.address)).toEqual(["0x1000", "0x2000", "0x2008", "0x3000"]);
    expect(merged[1].disasm).toBe("struct ctx_t");
    expect(replaceLinesRange(LINES, [])).toBe(LINES);
  });
});
