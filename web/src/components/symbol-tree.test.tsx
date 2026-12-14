/** Mode Tree du panneau Functions : arbre des symboles, filtre, navigation, rechargement (G9). */
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SymbolTree, buildSymbolRows } from "./SymbolTree";
import { SidePanel } from "./SidePanel";
import { inertIndex } from "../test/inert-index";
import { CapabilityStore, createCapabilityGate, type Capabilities } from "../lib/capabilities";
import { notifySymbolsChanged, type SymbolNode } from "../api/ghidra-symbols";
import type { NavSource } from "../api/nav";

const ROOT: SymbolNode = {
  kind: "global",
  name: "Global",
  count: 4,
  children: [
    {
      kind: "namespace",
      name: "std",
      count: 2,
      children: [
        { kind: "class", name: "string", count: 1, children: [{ kind: "method", name: "string::size", address: "0x401200" }] },
        { kind: "function", name: "std::swap", address: "0x401100" },
      ],
    },
    { kind: "function", name: "main", address: "0x401000" },
    { kind: "label", name: "loop_start", address: "0x401010" },
  ],
};

function mockTree(root: SymbolNode = ROOT, calls: string[] = []) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      calls.push(String(url));
      return new Response(JSON.stringify({ epoch: 1, engine: "ghidra", root, truncated: false }), { status: 200 });
    }),
  );
  return calls;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("buildSymbolRows", () => {
  it("racine ouverte, enfants fermés ; le filtre ouvre les branches qui portent un résultat", () => {
    const closed = buildSymbolRows(ROOT, "", {}, {});
    expect(closed.map((row) => (row.kind === "node" ? row.node.name : "…"))).toEqual(["Global", "std", "main", "loop_start"]);
    const filtered = buildSymbolRows(ROOT, "size", {}, {});
    expect(filtered.map((row) => (row.kind === "node" ? row.node.name : "…"))).toEqual(["Global", "std", "string", "string::size"]);
  });

  it("pagine les gros espaces de noms (« Show N more »)", () => {
    const big: SymbolNode = {
      kind: "global",
      name: "Global",
      children: Array.from({ length: 250 }, (_, index) => ({ kind: "function" as const, name: `f${index}`, address: `0x${(0x1000 + index).toString(16)}` })),
    };
    const rows = buildSymbolRows(big, "", {}, {});
    expect(rows).toHaveLength(202);
    expect(rows[201]).toMatchObject({ kind: "more", hidden: 50 });
  });
});

describe("SymbolTree", () => {
  it("affiche badges, noms et compteurs ; ▸ ouvre une branche ; un clic sur une fonction navigue", async () => {
    mockTree();
    const goTo = vi.fn();
    render(<SymbolTree epochToken="p:1:0" query="" onGoToAddress={goTo} />);
    await screen.findByText("main");
    const std = document.querySelector('[data-tree-row$=":namespace:std"]') as HTMLElement;
    expect(std.getAttribute("aria-expanded")).toBe("false");
    expect(std.textContent).toContain("ns");
    expect(std.textContent).toContain("2");
    fireEvent.click(std);
    expect(std.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByText("std::swap")).toBeTruthy();
    fireEvent.click(screen.getByText("main"));
    expect(goTo).toHaveBeenLastCalledWith("0x401000");
    fireEvent.click(screen.getByText("loop_start"));
    expect(goTo).toHaveBeenLastCalledWith("0x401010");
    // un espace de noms ne navigue pas
    expect(goTo).toHaveBeenCalledTimes(2);
    expect(document.querySelector('[data-tree-kind="function"][aria-selected="true"], [data-tree-kind="label"][aria-selected="true"]')).not.toBeNull();
  });

  it("le filtre « symbols » retient la méthode et ses parents", async () => {
    mockTree();
    const goTo = vi.fn();
    render(<SymbolTree epochToken="p:1:0" query="size" onGoToAddress={goTo} />);
    const method = await screen.findByText("string::size");
    fireEvent.click(method);
    expect(goTo).toHaveBeenCalledWith("0x401200");
    expect(screen.queryByText("main")).toBeNull();
  });

  it("le clavier : flèche droite ouvre, flèche bas descend, Entrée navigue", async () => {
    mockTree();
    const goTo = vi.fn();
    render(<SymbolTree epochToken="p:1:0" query="" onGoToAddress={goTo} />);
    await screen.findByText("main");
    const rows = () => [...document.querySelectorAll<HTMLElement>("[data-tree-row]")];
    rows()[1].focus();
    fireEvent.keyDown(rows()[1], { key: "ArrowRight" });
    expect(rows()[1].getAttribute("aria-expanded")).toBe("true");
    fireEvent.keyDown(rows()[1], { key: "ArrowDown" });
    expect(document.activeElement).toBe(rows()[2]);
    const main = rows().find((row) => row.textContent?.includes("main"))!;
    main.focus();
    fireEvent.keyDown(main, { key: "Enter" });
    expect(goTo).toHaveBeenCalledWith("0x401000");
  });

  it("se recharge sur SYMBOLS_CHANGED_EVENT", async () => {
    const calls = mockTree();
    render(<SymbolTree epochToken="p:1:0" query="" onGoToAddress={() => {}} />);
    await screen.findByText("main");
    const before = calls.length;
    act(() => notifySymbolsChanged());
    await waitFor(() => expect(calls.length).toBe(before + 1));
    expect(calls[0]).toContain("/symbols/tree");
  });

  it("erreur du service : message précis", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: { code: "x", message: "Tree unavailable" } }), { status: 500 })));
    render(<SymbolTree epochToken="p:1:0" query="" onGoToAddress={() => {}} />);
    expect(await screen.findByText("Tree unavailable")).toBeTruthy();
  });
});

const nav: NavSource = {
  xrefsFrom: async (functionId) => ({ epoch: 0, function: functionId, callees: [], data: [] }),
  callGraph: async (functionId) => ({ epoch: 0, root: { target: functionId, name: "root", kind: "function" } }),
  names: async () => ({ epoch: 0, names: [] }),
  exports: async () => ({ epoch: 0, exports: [] }),
  segments: async () => ({ epoch: 0, segments: [] }),
};

function renderPanel(engine: "ghidra" | "rizin", actions: string[], onGoToAddress = vi.fn(), onSelect = vi.fn()) {
  const table: Capabilities = { engine, actions: { symbols: actions } };
  render(
    <SidePanel
      engine={engine}
      capabilities={createCapabilityGate(table, new CapabilityStore())}
      functions={[{ id: "/function/0x401000", name: "main", address: "0x401000", size: 16, kind: "function" }]}
      selectedId={null}
      onSelect={onSelect}
      index={inertIndex}
      epochToken="p1:1:0"
      onCopyString={() => {}}
      onShowInHex={() => {}}
      nav={nav}
      onOpenName={() => {}}
      onOpenSegment={() => {}}
      onGoToAddress={onGoToAddress}
      loadingFunctions={false}
      errorFunctions={null}
    />,
  );
  return { onGoToAddress, onSelect };
}

describe("panneau Functions : List | Tree", () => {
  it("Rizin ou sans capacité `tree` : pas de bascule, la liste reste seule", () => {
    mockTree();
    renderPanel("rizin", []);
    expect(screen.queryByRole("button", { name: "Tree" })).toBeNull();
    expect(screen.getByLabelText("Filter functions")).toBeTruthy();
  });

  it("Ghidra : Tree charge l'arbre, le filtre devient « Filter symbols… », clic fonction = navigation", async () => {
    const calls = mockTree();
    const { onSelect, onGoToAddress } = renderPanel("ghidra", ["tree", "bookmarks"]);
    expect(calls).toHaveLength(0); // List par défaut : aucune requête d'arbre
    fireEvent.click(screen.getByRole("button", { name: "Tree" }));
    expect(screen.getByLabelText("Filter symbols…")).toBeTruthy();
    fireEvent.click(await screen.findByText("main"));
    expect(onSelect).toHaveBeenCalledWith("/function/0x401000");
    fireEvent.click(screen.getByText("loop_start"));
    expect(onGoToAddress).toHaveBeenCalledWith("0x401010");
    fireEvent.click(screen.getByRole("button", { name: "List" }));
    expect(screen.getByLabelText("Filter functions")).toBeTruthy();
  });
});
