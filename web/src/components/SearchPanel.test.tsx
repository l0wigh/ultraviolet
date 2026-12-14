/** Panneau Search (G10) : 5 modes Ghidra, validation, historique, partial / truncated, clavier, navigation, repli Rizin. */
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi, type Mock, type MockInstance } from "vitest";
import { GhidraSearchError, ghidraSearch, type SearchRequest, type SearchResponse, type SearchResult } from "../api/ghidra-search";
import type { SearchHit } from "../api/types";
import { CapabilityStore, createCapabilityGate } from "../lib/capabilities";
import { searchHistoryKey } from "../lib/search-history";
import { inertIndex } from "../test/inert-index";
import { SearchPanel } from "./SearchPanel";

const result = (address: string, preview: string, extra: Partial<SearchResult> = {}): SearchResult => ({
  address,
  function: "parse_packet",
  preview,
  kind: "bytes",
  ...extra,
});

const response = (results: SearchResult[], extra: Partial<SearchResponse> = {}): SearchResponse => ({
  mode: "bytes",
  engine: "ghidra",
  query: "",
  results,
  truncated: false,
  partial: false,
  ...extra,
});

const HITS = [
  result("0x104218", "48 8b 44 24 24  ; mov rax, [rsp+0x24]", { functionId: "/function/0x104210:ram", match: { start: 0, length: 14 } }),
  result("0x10459c", "48 8b 4c 24 18", { function: "verify_hmac", functionId: "/function/0x104590:ram" }),
  result("0x104910", "48 8b 54 24 08", { function: "init_session" }),
];

let run: MockInstance<typeof ghidraSearch.run>;

interface Handlers {
  onClose: Mock<() => void>;
  onSelectFunction: Mock<(functionId: string) => void>;
  onGotoAddress: Mock<(address: string) => void>;
  onOpenHit: Mock<(hit: SearchHit) => void>;
}

function mount(props: Partial<React.ComponentProps<typeof SearchPanel>> = {}): Handlers {
  const handlers: Handlers = { onClose: vi.fn(), onSelectFunction: vi.fn(), onGotoAddress: vi.fn(), onOpenHit: vi.fn() };
  render(<SearchPanel index={inertIndex} epochToken="1" projectId="p1" engine="ghidra" {...handlers} {...props} />);
  return handlers;
}

const input = () => screen.getByLabelText("Search query") as HTMLInputElement;
const type = (text: string) => fireEvent.change(input(), { target: { value: text } });
const searchButton = () => screen.getByRole("button", { name: "Search" });
const mode = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
const lastRequest = (): SearchRequest => run.mock.calls[run.mock.calls.length - 1]![0];

async function search(text: string) {
  type(text);
  fireEvent.click(searchButton());
  await waitFor(() => expect(screen.queryByText("Searching…")).toBeNull());
}

beforeEach(() => {
  window.localStorage.clear();
  run = vi.spyOn(ghidraSearch, "run").mockResolvedValue(response(HITS));
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("SearchPanel Ghidra : modes et filtres", () => {
  it("propose les 5 modes et les filtres du mode courant", () => {
    mount();
    const modes = within(screen.getByRole("group", { name: "Search mode" })).getAllByRole("button");
    expect(modes.map((button) => button.textContent)).toEqual(["Bytes", "Instruction", "Scalar", "Text", "Strings"]);
    expect(screen.getByRole("dialog", { name: "Search" })).toBeTruthy();
    expect(screen.getByText("Close")).toBeTruthy();
    expect(input().placeholder).toBe("Hex bytes with ?? wildcards (e.g. 48 8b ?? 24)");
    expect(screen.queryByText("Regex")).toBeNull();

    mode("Instruction");
    expect(input().placeholder).toBe("Assembly wildcard pattern (e.g. mov ?, [rsp+?])");
    mode("Scalar");
    expect(input().placeholder).toBe("Value or range (e.g. 0x1000 or 0x100..0x200)");
    expect(screen.getByRole("button", { name: "Hex" }).getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByRole("button", { name: "Dec" })).toBeTruthy();
    mode("Text");
    expect(input().placeholder).toBe("Search in decompiled C, comments, labels, listing");
    expect(screen.getByRole("checkbox", { name: "Regex" })).toBeTruthy();
    mode("Strings");
    expect(input().placeholder).toBe("Filter strings…");
    expect((screen.getByLabelText("Min len") as HTMLInputElement).value).toBe("4");
    for (const name of ["ASCII", "UTF-8", "UTF-16"]) expect(screen.getByRole("button", { name })).toBeTruthy();
    expect(screen.getByRole("checkbox", { name: "Referenced only" })).toBeTruthy();
    expect(screen.queryByRole("checkbox", { name: "Regex" })).toBeNull();
  });

  it("n'offre que les modes accordés par la table de capacités", () => {
    const gate = createCapabilityGate({ engine: "ghidra", actions: { search: ["bytes", "text"] } }, new CapabilityStore());
    mount({ capabilities: gate });
    const modes = within(screen.getByRole("group", { name: "Search mode" })).getAllByRole("button");
    expect(modes.map((button) => button.textContent)).toEqual(["Bytes", "Text"]);
  });

  it("appelle ghidraSearch.run avec les bons paramètres pour chaque mode", async () => {
    mount();
    await search("48 8b ?? 24");
    expect(run).toHaveBeenCalledTimes(1);
    expect(lastRequest()).toEqual({ mode: "bytes", query: "48 8b ?? 24" });
    expect(run.mock.calls[0]![1]).toBeInstanceOf(AbortSignal);

    mode("Instruction");
    await search("mov ?, [rsp+?]");
    expect(lastRequest()).toEqual({ mode: "instruction", query: "mov ?, [rsp+?]" });

    mode("Scalar");
    await search("0x100..0x200");
    expect(lastRequest()).toEqual({ mode: "scalar", query: "0x100..0x200", base: "hex" });
    mode("Dec");
    fireEvent.click(searchButton());
    await waitFor(() => expect(lastRequest()).toEqual({ mode: "scalar", query: "0x100..0x200", base: "dec" }));

    mode("Text");
    type("HMAC_verify");
    fireEvent.click(screen.getByRole("checkbox", { name: "Regex" }));
    fireEvent.click(searchButton());
    await waitFor(() => expect(lastRequest()).toEqual({ mode: "text", query: "HMAC_verify", regex: true }));

    mode("Strings");
    type("password");
    fireEvent.change(screen.getByLabelText("Min len"), { target: { value: "6" } });
    fireEvent.click(screen.getByRole("button", { name: "UTF-16" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Referenced only" }));
    fireEvent.click(searchButton());
    await waitFor(() =>
      expect(lastRequest()).toEqual({ mode: "strings", query: "password", minLength: 6, encoding: "utf16", referencedOnly: true }),
    );
  });

  it("Strings : une requête vide est permise, Min len hors 1..4096 bloque l'envoi", async () => {
    mount();
    mode("Strings");
    expect((searchButton() as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(searchButton());
    await waitFor(() => expect(run).toHaveBeenCalledTimes(1));
    expect(lastRequest()).toEqual({ mode: "strings", query: "", minLength: 4, encoding: "ascii", referencedOnly: false });

    fireEvent.change(screen.getByLabelText("Min len"), { target: { value: "5000" } });
    expect((searchButton() as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByRole("alert").textContent).toBe("Min length must be between 1 and 4096");
  });

  it("un mode autre que Strings refuse la requête vide", () => {
    mount();
    expect((searchButton() as HTMLButtonElement).disabled).toBe(true);
    fireEvent.keyDown(input(), { key: "Enter" });
    expect(run).not.toHaveBeenCalled();
  });
});

describe("SearchPanel Ghidra : résultats et états", () => {
  it("liste adresse | fonction | extrait, correspondance surlignée dans <mark>", async () => {
    mount();
    await search("48 8b 44");
    const rows = screen.getAllByRole("option");
    expect(rows).toHaveLength(3);
    expect(rows[0]!.textContent).toContain("0x104218");
    expect(rows[0]!.textContent).toContain("parse_packet");
    const mark = rows[0]!.querySelector("mark")!;
    expect(mark.textContent).toBe("48 8b 44 24 24");
    expect(rows[1]!.querySelector("mark")).toBeNull();
    expect(rows[0]!.getAttribute("aria-selected")).toBe("true");
    expect(rows[0]!.className).toContain("h-[28px]");
    expect(screen.getByText("3 results")).toBeTruthy();
  });

  it("Searching… pendant la requête, No match. si la liste est vide", async () => {
    let resolve!: (value: SearchResponse) => void;
    run.mockImplementationOnce(() => new Promise((done) => (resolve = done)));
    mount();
    type("48 8b");
    fireEvent.click(searchButton());
    expect(await screen.findByText("Searching…")).toBeTruthy();
    await act(async () => resolve(response([])));
    expect(await screen.findByText("No match.")).toBeTruthy();
    expect(screen.queryByText("Searching…")).toBeNull();
  });

  it("partial : bandeau « Partial results — done / total functions decompiled »", async () => {
    run.mockResolvedValue(response(HITS, { mode: "text", partial: true, decompiledDone: 312, decompiledTotal: 840 }));
    mount();
    mode("Text");
    await search("HMAC");
    expect(screen.getByRole("status").textContent).toBe("Partial results — 312 / 840 functions decompiled");
  });

  it("truncated : « Showing first N results (truncated) » et Load more avec le cursor, résultats ajoutés", async () => {
    run.mockResolvedValueOnce(response(HITS, { truncated: true, nextCursor: "c1" }));
    mount();
    await search("48 8b");
    expect(screen.getByText("Showing first 3 results (truncated)")).toBeTruthy();
    run.mockResolvedValueOnce(response([result("0x105000", "48 8b 05 00")], { truncated: false }));
    fireEvent.click(screen.getByRole("button", { name: "Load more" }));
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(4));
    expect(lastRequest()).toEqual({ mode: "bytes", query: "48 8b", cursor: "c1" });
    expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
    expect(screen.getByText("4 results")).toBeTruthy();
  });

  it("truncated sans nextCursor (plafond global) : pas de Load more", async () => {
    run.mockResolvedValueOnce(response(HITS, { truncated: true }));
    mount();
    await search("48 8b");
    expect(screen.getByText("Showing first 3 results (truncated)")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
  });
});

describe("SearchPanel Ghidra : erreurs de motif", () => {
  it("bytes : nibbles impairs détectés avant l'envoi (bordure danger + bandeau)", () => {
    mount();
    type("48 8b ?");
    expect(screen.getByRole("alert").textContent).toBe('Invalid byte pattern "48 8b ?": odd number of hex nibbles at token 3');
    expect(input().className).toContain("border-danger");
    expect(input().getAttribute("aria-invalid")).toBe("true");
    expect((searchButton() as HTMLButtonElement).disabled).toBe(true);
    fireEvent.keyDown(input(), { key: "Enter" });
    expect(run).not.toHaveBeenCalled();

    type("48 8b ?? 24");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(input().className).not.toContain("border-danger");
    expect((searchButton() as HTMLButtonElement).disabled).toBe(false);
  });

  it("erreur du service : message dans le bandeau, bordure danger, effacée à l'édition", async () => {
    run.mockRejectedValueOnce(new GhidraSearchError(400, "invalid-regex", 'Invalid regex "(": Unclosed group'));
    mount();
    mode("Text");
    await search("(");
    expect(screen.getByRole("alert").textContent).toBe('Invalid regex "(": Unclosed group');
    expect(input().className).toContain("border-danger");
    type("(a)");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("erreur sans rapport avec le motif : bandeau seul", async () => {
    run.mockRejectedValueOnce(new GhidraSearchError(409, "no-active-project", "No active project"));
    mount();
    await search("48 8b");
    expect(screen.getByRole("alert").textContent).toBe("No active project");
    expect(input().className).not.toContain("border-danger");
  });
});

describe("SearchPanel Ghidra : historique", () => {
  it("garde les 5 dernières recherches du projet, sans doublon, dans localStorage", async () => {
    mount();
    for (const query of ["aa", "bb", "cc", "dd", "ee", "ff", "cc"]) await search(query);
    const stored = JSON.parse(window.localStorage.getItem(searchHistoryKey("p1"))!) as { mode: string; query: string }[];
    expect(searchHistoryKey("p1")).toBe("uv-search-history:p1");
    expect(stored.map((entry) => entry.query)).toEqual(["cc", "ff", "ee", "dd", "bb"]);
    const recent = screen.getAllByRole("button", { name: /^bytes: / });
    expect(recent.map((button) => button.textContent)).toEqual(["bytes: cc", "bytes: ff", "bytes: ee", "bytes: dd", "bytes: bb"]);
    expect(screen.getByText("Recent:")).toBeTruthy();
  });

  it("un clic rappelle mode, motif et options, et relance la recherche", async () => {
    mount();
    mode("Strings");
    type("password");
    fireEvent.click(screen.getByRole("button", { name: "UTF-8" }));
    fireEvent.click(searchButton());
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(3));
    mode("Bytes");
    type("");
    run.mockClear();
    fireEvent.click(screen.getByRole("button", { name: "strings: password" }));
    await waitFor(() => expect(run).toHaveBeenCalledTimes(1));
    expect(lastRequest()).toEqual({ mode: "strings", query: "password", minLength: 4, encoding: "utf8", referencedOnly: false });
    expect(input().value).toBe("password");
    expect(screen.getByRole("button", { name: "UTF-8" }).getAttribute("aria-pressed")).toBe("true");
  });

  it("relit l'historique stocké (par projet) à l'ouverture, ignore les entrées invalides", () => {
    window.localStorage.setItem(searchHistoryKey("p1"), JSON.stringify([{ mode: "text", query: "HMAC" }, { mode: "nope", query: "x" }, 3]));
    window.localStorage.setItem(searchHistoryKey("p2"), JSON.stringify([{ mode: "bytes", query: "90 90" }]));
    mount();
    expect(screen.getByRole("button", { name: "text: HMAC" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "bytes: 90 90" })).toBeNull();
  });

  it("une recherche en erreur n'entre pas dans l'historique", async () => {
    run.mockRejectedValueOnce(new GhidraSearchError(400, "invalid-pattern", "bad"));
    mount();
    await search("48 8b");
    expect(window.localStorage.getItem(searchHistoryKey("p1"))).toBeNull();
  });
});

describe("SearchPanel Ghidra : clavier", () => {
  it("Enter lance la recherche ; ↑ / ↓ déplacent la sélection ; Enter ouvre sans fermer ; Ctrl+Enter ouvre et ferme", async () => {
    const handlers = mount();
    type("48 8b");
    fireEvent.keyDown(input(), { key: "Enter" });
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(3));
    expect(run).toHaveBeenCalledTimes(1);

    const selectedIndex = () => screen.getAllByRole("option").findIndex((row) => row.getAttribute("aria-selected") === "true");
    expect(selectedIndex()).toBe(0);
    fireEvent.keyDown(input(), { key: "ArrowDown" });
    fireEvent.keyDown(input(), { key: "ArrowDown" });
    expect(selectedIndex()).toBe(2);
    fireEvent.keyDown(input(), { key: "ArrowDown" }); // borné à la fin
    expect(selectedIndex()).toBe(2);
    fireEvent.keyDown(input(), { key: "ArrowUp" });
    expect(selectedIndex()).toBe(1);

    fireEvent.keyDown(input(), { key: "Enter" }); // non modifiée : ouvre
    expect(run).toHaveBeenCalledTimes(1);
    expect(handlers.onGotoAddress).toHaveBeenLastCalledWith("0x10459c");
    expect(handlers.onClose).not.toHaveBeenCalled();

    fireEvent.keyDown(input(), { key: "Enter", ctrlKey: true });
    expect(handlers.onGotoAddress).toHaveBeenCalledTimes(2);
    expect(handlers.onClose).toHaveBeenCalledTimes(1);
  });

  it("Enter relance la recherche quand la saisie a changé depuis la dernière", async () => {
    mount();
    await search("48 8b");
    type("48 8b ??");
    fireEvent.keyDown(input(), { key: "Enter" });
    await waitFor(() => expect(run).toHaveBeenCalledTimes(2));
    expect(lastRequest()).toEqual({ mode: "bytes", query: "48 8b ??" });
  });

  it("Esc ferme, le bouton Close aussi", () => {
    const handlers = mount();
    fireEvent.keyDown(input(), { key: "Escape" });
    expect(handlers.onClose).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(handlers.onClose).toHaveBeenCalledTimes(2);
  });

  it("Alt+1..Alt+5 changent de mode", () => {
    mount();
    const pressed = () =>
      within(screen.getByRole("group", { name: "Search mode" }))
        .getAllByRole("button")
        .filter((button) => button.getAttribute("aria-pressed") === "true")
        .map((button) => button.textContent);
    const names = ["Bytes", "Instruction", "Scalar", "Text", "Strings"];
    for (const [index, name] of names.entries()) {
      fireEvent.keyDown(input(), { key: String(index + 1), altKey: true });
      expect(pressed()).toEqual([name]);
    }
    fireEvent.keyDown(input(), { key: "¡", code: "Digit1", altKey: true }); // Option+1 sous macOS
    expect(pressed()).toEqual(["Bytes"]);
  });

  it("changer de mode vide les résultats", async () => {
    mount();
    await search("48 8b");
    expect(screen.getAllByRole("option")).toHaveLength(3);
    fireEvent.keyDown(input(), { key: "2", altKey: true });
    expect(screen.queryAllByRole("option")).toHaveLength(0);
  });
});

describe("SearchPanel Ghidra : navigation", () => {
  it("clic sur un résultat : onGotoAddress (adresse) ; le panneau reste ouvert", async () => {
    const handlers = mount();
    await search("48 8b");
    fireEvent.click(screen.getAllByRole("option")[2]!); // hors fonction
    expect(handlers.onGotoAddress).toHaveBeenCalledWith("0x104910");
    fireEvent.click(screen.getAllByRole("option")[0]!); // octets dans une fonction : l'adresse, pas la fonction
    expect(handlers.onGotoAddress).toHaveBeenLastCalledWith("0x104218");
    expect(handlers.onSelectFunction).not.toHaveBeenCalled();
    expect(handlers.onClose).not.toHaveBeenCalled();
    expect(screen.getAllByRole("option")[0]!.getAttribute("aria-selected")).toBe("true");
  });

  it("résultat « c » d'une fonction connue : onSelectFunction(functionId)", async () => {
    run.mockResolvedValueOnce(
      response([result("0x104210", "if (HMAC_verify(buf))", { kind: "c", functionId: "/function/0x104210:ram", line: 12 })], { mode: "text" }),
    );
    const handlers = mount();
    mode("Text");
    await search("HMAC");
    fireEvent.click(screen.getByRole("option"));
    expect(handlers.onSelectFunction).toHaveBeenCalledWith("/function/0x104210:ram");
    expect(handlers.onGotoAddress).not.toHaveBeenCalled();
  });
});

describe("SearchPanel : repli Rizin (recherche historique)", () => {
  const hit = (line: number, text: string, fn = "/function/0x1000", name = "main"): SearchHit => ({ function: fn, name, line, text });

  it("moteur Rizin : recherche texte GET via index.search, résultats groupés par fonction", async () => {
    const searchIndex = vi.fn(async () => ({
      ready: true as const,
      epoch: 1,
      value: { results: [hit(3, "call HMAC_verify"), hit(9, "HMAC_verify(x)", "/function/0x2000", "check")], truncated: true },
    }));
    const handlers = mount({ engine: "rizin", index: { ...inertIndex, search: searchIndex } });
    expect(screen.getByRole("dialog", { name: "Search in code" })).toBeTruthy();
    expect(screen.queryByRole("group", { name: "Search mode" })).toBeNull();
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "HMAC" } });
    await waitFor(() => expect(searchIndex).toHaveBeenCalled());
    expect((searchIndex.mock.calls[0] as unknown as unknown[]).slice(0, 2)).toEqual(["HMAC", 200]);
    expect(await screen.findByText("main")).toBeTruthy();
    expect(screen.getByText("check")).toBeTruthy();
    expect(screen.getByText("Showing first 2 results")).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button")[0]!);
    expect(handlers.onOpenHit).toHaveBeenCalledWith(expect.objectContaining({ function: "/function/0x1000", line: 3 }));
    expect(run).not.toHaveBeenCalled();
  });

  it("projet sans capacité search (même Ghidra) : comportement historique", () => {
    const gate = createCapabilityGate({ engine: "ghidra", actions: { function: [] } }, new CapabilityStore());
    mount({ engine: "ghidra", capabilities: gate });
    expect(screen.getByRole("dialog", { name: "Search in code" })).toBeTruthy();
    expect(screen.queryByRole("group", { name: "Search mode" })).toBeNull();
  });

  it("sans projectId ni moteur : historique", () => {
    mount({ engine: undefined, projectId: undefined });
    expect(screen.getByRole("dialog", { name: "Search in code" })).toBeTruthy();
  });
});
