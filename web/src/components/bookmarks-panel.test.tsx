/** Onglet Bookmarks : filtre, type, précédent / suivant, suppression, états (G9). */
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BookmarksPanel } from "./BookmarksPanel";
import { BookmarkGutter } from "./BookmarkGutter";
import { SidePanel } from "./SidePanel";
import { inertIndex } from "../test/inert-index";
import { CapabilityStore, createCapabilityGate } from "../lib/capabilities";
import { nextBookmarkAddress, prevBookmarkAddress, normalizeAddress, mostSevere } from "../lib/use-bookmarks";
import { notifySymbolsChanged, type Bookmark } from "../api/ghidra-symbols";

const B = (id: string, type: Bookmark["type"], address: string, category: string, comment: string, readOnly = false): Bookmark => ({
  id,
  type,
  address,
  category,
  comment,
  readOnly,
});

const LIST: Bookmark[] = [
  B("b1", "Note", "0x401000", "triage", "entry point"),
  B("b2", "Error", "0x401200", "crash", "bad deref"),
  B("b3", "Analysis", "0x401400", "Analysis", "switch table", true),
  B("b4", "Warning", "0x401800", "todo", "check size"),
];

interface Host {
  bookmarks: Bookmark[];
  calls: { url: string; method: string }[];
  deleteFails?: boolean;
}

function mockBookmarks(host: Host) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      host.calls.push({ url: String(url), method });
      if (method === "DELETE") {
        if (host.deleteFails) return new Response(JSON.stringify({ error: { code: "bookmark-not-found", message: "Bookmark b1 no longer exists" } }), { status: 404 });
        const id = new URL(String(url), "http://x").searchParams.get("id");
        const removed = host.bookmarks.find((entry) => entry.id === id);
        host.bookmarks = host.bookmarks.filter((entry) => entry.id !== id);
        return new Response(JSON.stringify({ bookmark: removed }), { status: 200 });
      }
      return new Response(JSON.stringify({ epoch: 1, engine: "ghidra", bookmarks: host.bookmarks, counts: {} }), { status: 200 });
    }),
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("helpers de signets", () => {
  it("précédent / suivant : strictement autour de l'adresse, avec bouclage", () => {
    expect(nextBookmarkAddress(LIST, "0x401000")).toBe("0x401200");
    expect(nextBookmarkAddress(LIST, "0x401800")).toBe("0x401000");
    expect(nextBookmarkAddress(LIST, "0x401300")).toBe("0x401400");
    expect(prevBookmarkAddress(LIST, "0x401000")).toBe("0x401800");
    expect(prevBookmarkAddress(LIST, "0x401300")).toBe("0x401200");
    expect(nextBookmarkAddress([], "0x1")).toBeNull();
    expect(nextBookmarkAddress(LIST)).toBe("0x401000");
    expect(prevBookmarkAddress(LIST)).toBe("0x401800");
  });

  it("adresses normalisées et type le plus grave", () => {
    expect(normalizeAddress("0x00401A")).toBe("0x401a");
    expect(mostSevere(["Note", "Error", "Warning"])).toBe("Error");
    expect(mostSevere([])).toBeUndefined();
  });
});

describe("BookmarksPanel", () => {
  it("liste : badge de type, adresse, catégorie, note ; compteur remonté", async () => {
    mockBookmarks({ bookmarks: LIST, calls: [] });
    const onCount = vi.fn();
    render(<BookmarksPanel epochToken="p:1:0" onGoToAddress={() => {}} onCount={onCount} />);
    const row = await screen.findByText("bad deref");
    expect(row).toBeTruthy();
    const first = document.querySelector('[data-bookmark-row="b2"]')!;
    expect(first.textContent).toContain("Error");
    expect(first.textContent).toContain("0x401200");
    expect(first.textContent).toContain("crash");
    await waitFor(() => expect(onCount).toHaveBeenLastCalledWith(4));
  });

  it("état vide : texte exact de la SPEC", async () => {
    mockBookmarks({ bookmarks: [], calls: [] });
    render(<BookmarksPanel epochToken="p:1:0" onGoToAddress={() => {}} />);
    expect(await screen.findByText("No bookmarks yet. Press Ctrl+D on any line.")).toBeTruthy();
  });

  it("filtre par type (Segmented) et par texte", async () => {
    mockBookmarks({ bookmarks: LIST, calls: [] });
    render(<BookmarksPanel epochToken="p:1:0" onGoToAddress={() => {}} />);
    await screen.findByText("entry point");
    fireEvent.click(screen.getByRole("button", { name: "Warning" }));
    expect(document.querySelectorAll("[data-bookmark-row]")).toHaveLength(1);
    expect(screen.getByText("check size")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "All" }));
    fireEvent.change(screen.getByLabelText("Filter bookmarks…"), { target: { value: "switch" } });
    expect(document.querySelectorAll("[data-bookmark-row]")).toHaveLength(1);
    expect(screen.getByText("switch table")).toBeTruthy();
  });

  it("clic = navigation ; ↓ / ↑ parcourent les signets à partir du courant", async () => {
    mockBookmarks({ bookmarks: LIST, calls: [] });
    const goTo = vi.fn();
    render(<BookmarksPanel epochToken="p:1:0" onGoToAddress={goTo} />);
    fireEvent.click(await screen.findByText("entry point"));
    expect(goTo).toHaveBeenLastCalledWith("0x401000");
    fireEvent.click(screen.getByRole("button", { name: "Next bookmark" }));
    expect(goTo).toHaveBeenLastCalledWith("0x401200");
    fireEvent.click(screen.getByRole("button", { name: "Previous bookmark" }));
    fireEvent.click(screen.getByRole("button", { name: "Previous bookmark" }));
    expect(goTo).toHaveBeenLastCalledWith("0x401800");
    expect(document.querySelector('[data-bookmark-row="b4"]')!.getAttribute("aria-selected")).toBe("true");
  });

  it("un signet readOnly n'a pas de suppression ; l'autre se supprime puis la liste se relit", async () => {
    const host: Host = { bookmarks: [...LIST], calls: [] };
    mockBookmarks(host);
    render(<BookmarksPanel epochToken="p:1:0" onGoToAddress={() => {}} />);
    await screen.findByText("entry point");
    expect(screen.queryByLabelText("Remove bookmark at 0x401400")).toBeNull();
    fireEvent.click(screen.getByLabelText("Remove bookmark at 0x401000"));
    await waitFor(() => expect(host.calls.some((call) => call.method === "DELETE" && call.url.includes("id=b1"))).toBe(true));
    await waitFor(() => expect(screen.queryByText("entry point")).toBeNull());
  });

  it("échec de suppression : message précis du service, la ligne reste", async () => {
    mockBookmarks({ bookmarks: [...LIST], calls: [], deleteFails: true });
    render(<BookmarksPanel epochToken="p:1:0" onGoToAddress={() => {}} />);
    await screen.findByText("entry point");
    fireEvent.click(screen.getByLabelText("Remove bookmark at 0x401000"));
    expect((await screen.findByRole("alert")).textContent).toBe("Bookmark b1 no longer exists");
    expect(screen.getByText("entry point")).toBeTruthy();
  });

  it("se relit sur SYMBOLS_CHANGED_EVENT", async () => {
    const host: Host = { bookmarks: [LIST[0]], calls: [] };
    mockBookmarks(host);
    render(<BookmarksPanel epochToken="p:1:0" onGoToAddress={() => {}} />);
    await screen.findByText("entry point");
    host.bookmarks = LIST;
    act(() => notifySymbolsChanged());
    expect(await screen.findByText("bad deref")).toBeTruthy();
  });
});

describe("onglet Bookmarks du panneau latéral", () => {
  const nav = {
    xrefsFrom: async (functionId: string) => ({ epoch: 0, function: functionId, callees: [], data: [] }),
    callGraph: async (functionId: string) => ({ epoch: 0, root: { target: functionId, name: "root", kind: "function" as const } }),
    names: async () => ({ epoch: 0, names: [] }),
    exports: async () => ({ epoch: 0, exports: [] }),
    segments: async () => ({ epoch: 0, segments: [] }),
  };
  const render_ = (engine: "ghidra" | "rizin", actions: string[]) =>
    render(
      <SidePanel
        engine={engine}
        capabilities={createCapabilityGate({ engine, actions: { symbols: actions } }, new CapabilityStore())}
        functions={[]}
        selectedId={null}
        onSelect={() => {}}
        index={inertIndex}
        epochToken="p1:1:0"
        onCopyString={() => {}}
        onShowInHex={() => {}}
        nav={nav}
        onOpenName={() => {}}
        onOpenSegment={() => {}}
        loadingFunctions={false}
        errorFunctions={null}
      />,
    );

  it("absent en Rizin ou sans capacité `bookmarks`", () => {
    mockBookmarks({ bookmarks: LIST, calls: [] });
    render_("rizin", ["bookmarks"]);
    expect(document.querySelector('[data-side-tab="bookmarks"]')).toBeNull();
    cleanup();
    render_("ghidra", ["tree"]);
    expect(document.querySelector('[data-side-tab="bookmarks"]')).toBeNull();
  });

  it("présent pour Ghidra : icône 16×16, ouvre le panneau, badge de comptage", async () => {
    mockBookmarks({ bookmarks: LIST, calls: [] });
    render_("ghidra", ["tree", "bookmarks"]);
    const tab = document.querySelector<HTMLButtonElement>('[data-side-tab="bookmarks"]')!;
    expect(tab.querySelector("svg")!.getAttribute("width")).toBe("16");
    fireEvent.click(tab);
    await screen.findByText("entry point");
    await waitFor(() => expect(tab.querySelector("[data-tab-count]")?.textContent).toBe("4"));
  });
});

describe("BookmarkGutter", () => {
  it("colonne de 18 px toujours réservée ; une icône 10×10 par type", () => {
    const { container, rerender } = render(<BookmarkGutter />);
    const slot = () => container.querySelector("[data-bookmark-gutter]") as HTMLElement;
    expect(slot().className).toContain("w-[18px]");
    expect(slot().querySelector("svg")).toBeNull();
    for (const type of ["Note", "Analysis", "Warning", "Error"] as const) {
      rerender(<BookmarkGutter type={type} title={`${type} — x`} />);
      const svg = slot().querySelector("svg")!;
      expect(svg.getAttribute("width")).toBe("10");
      expect(svg.getAttribute("height")).toBe("10");
      expect(slot().getAttribute("title")).toBe(`${type} — x`);
    }
  });
});
