/** Popover Ctrl+D : formulaire, erreurs, raccourci clavier, flash (G9). */
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BookmarkPopover } from "./BookmarkPopover";
import { BookmarkQuickAdd } from "./BookmarkQuickAdd";
import { flashRow } from "../lib/use-bookmark-shortcut";
import type { Bookmark } from "../api/ghidra-symbols";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
  document.body.innerHTML = "";
});

describe("BookmarkPopover", () => {
  it("champs, types Note | Warning | Error, boutons ; sans signet, pas de Remove", () => {
    const onSave = vi.fn();
    render(<BookmarkPopover address="0x401000" onSave={onSave} onCancel={() => {}} />);
    expect(screen.getByLabelText("Category…")).toBeTruthy();
    expect(screen.getByLabelText("Note…")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Remove" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Analysis" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Error" }));
    fireEvent.change(screen.getByLabelText("Category…"), { target: { value: " crash " } });
    fireEvent.change(screen.getByLabelText("Note…"), { target: { value: "bad deref" } });
    fireEvent.click(screen.getByRole("button", { name: "Save bookmark" }));
    expect(onSave).toHaveBeenCalledWith({ type: "Error", category: "crash", comment: "bad deref" });
  });

  it("signet existant : préremplit, Remove présent ; Échap annule", () => {
    const existing: Bookmark = { id: "b1", type: "Warning", category: "todo", address: "0x401000", comment: "check", readOnly: false };
    const onRemove = vi.fn();
    const onCancel = vi.fn();
    render(<BookmarkPopover address="0x401000" existing={existing} onSave={() => {}} onRemove={onRemove} onCancel={onCancel} />);
    expect((screen.getByLabelText("Note…") as HTMLInputElement).value).toBe("check");
    expect(screen.getByRole("button", { name: "Warning" }).getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(onRemove).toHaveBeenCalled();
    fireEvent.keyDown(screen.getByLabelText("Note…"), { key: "Escape" });
    expect(onCancel).toHaveBeenCalled();
  });

  it("enregistrement : « Saving… » désactive le bouton ; l'erreur s'affiche en bannière", () => {
    const { rerender } = render(<BookmarkPopover address="0x1" saving onSave={() => {}} onCancel={() => {}} />);
    const button = screen.getByRole("button", { name: "Saving…" }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    rerender(<BookmarkPopover address="0x1" error="Address 0x1 is not mapped" onSave={() => {}} onCancel={() => {}} />);
    expect(screen.getByRole("alert").textContent).toBe("Address 0x1 is not mapped");
  });
});

/** Fenêtre d'ASM minimale : une ligne sélectionnée dans le volet `asm`. */
function mountAsm() {
  document.body.innerHTML = `
    <div data-pane="asm" tabindex="0" id="pane">
      <div data-row="0x401000" data-selected="false">a</div>
      <div data-row="0x401004" data-selected="true">b</div>
    </div>`;
  (document.getElementById("pane") as HTMLElement).focus();
}

function mockService(posts: unknown[], failWith?: string) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.method === "POST") {
        if (failWith) return new Response(JSON.stringify({ error: { code: "address-not-mapped", message: failWith } }), { status: 422 });
        posts.push(JSON.parse(String(init.body)));
        return new Response(JSON.stringify({ bookmark: { id: "b9" } }), { status: 200 });
      }
      return new Response(JSON.stringify({ epoch: 1, engine: "ghidra", bookmarks: [], counts: {} }), { status: 200 });
    }),
  );
}

const ctrlD = (init: KeyboardEventInit = {}) => {
  const event = new KeyboardEvent("keydown", { key: "d", ctrlKey: true, bubbles: true, cancelable: true, ...init });
  act(() => {
    document.getElementById("pane")?.dispatchEvent(event);
  });
  return event;
};

describe("Ctrl+D", () => {
  it("ouvre le popover sur la ligne sélectionnée, bloque le favori du navigateur, enregistre", async () => {
    const posts: unknown[] = [];
    mockService(posts);
    mountAsm();
    render(<BookmarkQuickAdd engine="ghidra" />);
    const event = ctrlD();
    expect(event.defaultPrevented).toBe(true);
    expect(await screen.findByRole("dialog", { name: "Bookmark" })).toBeTruthy();
    expect(screen.getByText("0x401004")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Note…"), { target: { value: "hello" } });
    fireEvent.click(screen.getByRole("button", { name: "Save bookmark" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(posts).toEqual([{ address: "0x401004", type: "Note", comment: "hello" }]);
    expect(document.querySelector('[data-row="0x401004"]')!.getAttribute("data-uv-flash")).toBe("on");
  });

  it("erreur du service : message précis, popover ouvert", async () => {
    mockService([], "Address 0x401004 is not mapped");
    mountAsm();
    render(<BookmarkQuickAdd engine="ghidra" />);
    ctrlD();
    fireEvent.click(await screen.findByRole("button", { name: "Save bookmark" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Address 0x401004 is not mapped");
    expect(screen.getByRole("dialog")).toBeTruthy();
  });

  it("`d` seul, Ctrl+Maj+D, et la saisie dans un champ ne l'ouvrent pas ; Rizin non plus", async () => {
    mockService([]);
    mountAsm();
    render(<BookmarkQuickAdd engine="ghidra" />);
    const plain = ctrlD({ ctrlKey: false });
    expect(plain.defaultPrevented).toBe(false);
    expect(ctrlD({ shiftKey: true }).defaultPrevented).toBe(false);
    const input = document.createElement("input");
    document.body.appendChild(input);
    input.focus();
    const typed = new KeyboardEvent("keydown", { key: "d", ctrlKey: true, bubbles: true, cancelable: true });
    input.dispatchEvent(typed);
    expect(typed.defaultPrevented).toBe(false);
    expect(screen.queryByRole("dialog")).toBeNull();
    cleanup();
    mountAsm();
    render(<BookmarkQuickAdd engine="rizin" />);
    expect(ctrlD().defaultPrevented).toBe(false);
  });
});

describe("flash de confirmation", () => {
  it("400 ms plein puis fondu 450 ms, puis l'attribut disparaît", () => {
    vi.useFakeTimers();
    mountAsm();
    flashRow("0x401004");
    const row = document.querySelector('[data-row="0x401004"]')!;
    expect(row.getAttribute("data-uv-flash")).toBe("on");
    vi.advanceTimersByTime(399);
    expect(row.getAttribute("data-uv-flash")).toBe("on");
    vi.advanceTimersByTime(2);
    expect(row.getAttribute("data-uv-flash")).toBe("fade");
    vi.advanceTimersByTime(450);
    expect(row.hasAttribute("data-uv-flash")).toBe(false);
  });
});
