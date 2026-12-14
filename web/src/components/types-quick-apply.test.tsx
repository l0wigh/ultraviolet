import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { TYPES_CHANGED_EVENT } from "../api/ghidra-types";
import { QuickApplyTypePopover, fuzzyRank } from "./QuickApplyTypePopover";
import { EDIT_STATE, installFetch, type Handler } from "./types-struct-fetch";

const TYPES = [
  { name: "ctx_t", kind: "struct", size: 40, path: "/auto/ctx_t", category: "/auto", archive: "program" },
  { name: "size_t", kind: "typedef", size: 8, path: "/generic_clib/size_t", category: "/generic_clib", archive: "generic_clib" },
  { name: "int", kind: "primitive", size: 4, path: "/int", category: "/", archive: "BuiltInTypes" },
  { name: "mode_t", kind: "enum", size: 4, path: "/net/mode_t", category: "/net", archive: "program" },
];

let restore: (() => void) | null = null;
afterEach(() => {
  cleanup();
  restore?.();
  restore = null;
});

function boot(extra: Handler = () => undefined) {
  const mock = installFetch((call) => {
    const custom = extra(call);
    if (custom) return custom;
    if (call.method === "GET" && call.url.startsWith("/api/uv/types")) {
      const q = new URL(call.url, "http://x").searchParams.get("q");
      return { body: { epoch: 1, engine: "ghidra", types: TYPES.filter((t) => !q || t.name.includes(q)), categories: [] } };
    }
    if (call.method === "POST" && call.url === "/api/uv/types/apply") {
      const body = call.body as { target: string; type: string };
      return { body: { target: body.target, before: "undefined8", after: body.type, changedFunctions: ["0x401136"], ...EDIT_STATE } };
    }
    return undefined;
  });
  restore = mock.restore;
  return mock.calls;
}

function mount() {
  const onClose = vi.fn();
  const onApplied = vi.fn();
  render(<QuickApplyTypePopover target="/function/0x401136/param/1" targetName="param_1" onClose={onClose} onApplied={onApplied} />);
  return { onClose, onApplied };
}

const options = () => screen.getAllByRole("option");

describe("QuickApplyTypePopover", () => {
  it("affiche « Apply type to <cible> », la recherche a le focus et la liste est chargée", async () => {
    boot();
    mount();
    expect(screen.getByRole("dialog", { name: "Apply type to param_1" })).toBeTruthy();
    expect(screen.getByText("Apply type to")).toBeTruthy();
    expect(screen.getByText("param_1")).toBeTruthy();
    const search = screen.getByRole("combobox", { name: "Search types" });
    expect(document.activeElement).toBe(search);
    await waitFor(() => expect(options()).toHaveLength(4));
    expect(within(options()[0]!).getByText("struct")).toBeTruthy();
    expect(within(options()[0]!).getByText("ctx_t")).toBeTruthy();
    expect(within(options()[0]!).getByText("40")).toBeTruthy();
    expect(options()[0]!.getAttribute("aria-selected")).toBe("true");
  });

  it("filtre en flou (sous-séquence) et classe les débuts de nom en premier", async () => {
    boot();
    mount();
    await waitFor(() => expect(options()).toHaveLength(4));
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "t_t" } });
    // `ctx_t`, `size_t` et `mode_t` contiennent la sous-séquence t…_…t ; `int` non
    await waitFor(() => expect(options().map((option) => option.textContent)).toEqual(expect.arrayContaining([expect.stringContaining("ctx_t")])));
    expect(options().some((option) => /\bint\b/.test(option.textContent ?? ""))).toBe(false);
  });

  it("fuzzyRank : préfixe < sous-chaîne < sous-séquence, sinon exclu", () => {
    expect(fuzzyRank("ctx_t", "ctx")!).toBeLessThan(fuzzyRank("ctx_t", "tx_")!);
    expect(fuzzyRank("ctx_t", "tx_")!).toBeLessThan(fuzzyRank("ctx_t", "cxt")!);
    expect(fuzzyRank("ctx_t", "zzz")).toBeNull();
    expect(fuzzyRank("ctx_t", "")).toBe(0);
  });

  it("sans résultat : « No matching types »", async () => {
    boot();
    mount();
    await waitFor(() => expect(options()).toHaveLength(4));
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "zzzz" } });
    expect(await screen.findByText("No matching types")).toBeTruthy();
  });

  it("↑/↓ déplacent l'élément actif, Entrée applique via POST /types/apply", async () => {
    const calls = boot();
    const { onApplied, onClose } = mount();
    await waitFor(() => expect(options()).toHaveLength(4));
    const search = screen.getByRole("combobox");
    fireEvent.keyDown(search, { key: "ArrowDown" });
    expect(options()[1]!.getAttribute("aria-selected")).toBe("true");
    fireEvent.keyDown(search, { key: "ArrowDown" });
    fireEvent.keyDown(search, { key: "ArrowUp" });
    expect(options()[1]!.getAttribute("aria-selected")).toBe("true");
    const events: unknown[] = [];
    const listener = (event: Event) => events.push((event as CustomEvent).detail);
    window.addEventListener(TYPES_CHANGED_EVENT, listener);
    fireEvent.keyDown(search, { key: "Enter" });
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    window.removeEventListener(TYPES_CHANGED_EVENT, listener);
    const apply = calls.find((call) => call.url === "/api/uv/types/apply")!;
    expect(apply.body).toEqual({ target: "/function/0x401136/param/1", type: "/generic_clib/size_t" });
    expect(events).toEqual([{ functions: ["0x401136"] }]);
    expect(onApplied).toHaveBeenCalledWith(expect.objectContaining({ after: "/generic_clib/size_t", changedFunctions: ["0x401136"] }));
  });

  it("un clic sur une ligne applique ce type", async () => {
    const calls = boot();
    const { onClose } = mount();
    await waitFor(() => expect(options()).toHaveLength(4));
    fireEvent.click(options()[3]!);
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect((calls.find((call) => call.url === "/api/uv/types/apply")!.body as { type: string }).type).toBe("/net/mode_t");
  });

  it("Échap ferme sans rien appliquer", async () => {
    const calls = boot();
    const { onClose } = mount();
    await waitFor(() => expect(options()).toHaveLength(4));
    fireEvent.keyDown(screen.getByRole("combobox"), { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(calls.some((call) => call.method === "POST")).toBe(false);
  });

  it("pendant l'application : « Applying… » ; en cas d'erreur, alerte en ligne et le popover reste ouvert", async () => {
    boot((call) =>
      call.url === "/api/uv/types/apply"
        ? { status: 409, body: { error: { code: "type-conflict", message: "Type does not fit: overlaps data at 0x406928" } } }
        : undefined,
    );
    const { onClose } = mount();
    await waitFor(() => expect(options()).toHaveLength(4));
    fireEvent.keyDown(screen.getByRole("combobox"), { key: "Enter" });
    expect(await screen.findByText("Applying…")).toBeTruthy();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Type does not fit: overlaps data at 0x406928");
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.queryByText("Applying…")).toBeNull();
  });

  it("une erreur de chargement de la liste s'affiche en alerte", async () => {
    boot((call) =>
      call.method === "GET" ? { status: 500, body: { error: { code: "boom", message: "list failed" } } } : undefined,
    );
    mount();
    expect((await screen.findByRole("alert")).textContent).toBe("list failed");
  });

  it("une touche tapée dans la recherche ne remonte pas aux raccourcis du C", async () => {
    boot();
    mount();
    const leaked = vi.fn();
    window.addEventListener("keydown", leaked);
    fireEvent.keyDown(screen.getByRole("combobox"), { key: "n" });
    window.removeEventListener("keydown", leaked);
    expect(leaked).not.toHaveBeenCalled();
  });
});
