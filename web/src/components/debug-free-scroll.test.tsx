/**
 * T12 — défilement libre pendant le Debug.
 *
 * La vue ne se recentre sur `pc` qu'**une fois par arrêt** (`emuStop`), jamais
 * parce qu'un état se rafraîchit, qu'une page se charge ou qu'une ligne est
 * sélectionnée ; et un nouvel arrêt recentre même si `pc` est identique au
 * précédent (un pas sur une boucle d'une instruction).
 */
import { act, fireEvent, render, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DisasmView } from "./DisasmView";
import { LinearListing } from "./LinearListing";
import { RizinWorkspace } from "./RizinWorkspace";
import { service } from "../api/service";
import { useFollowStop } from "../lib/use-follow-stop";
import type { DisasmSource } from "../api/disasm";
import type { RizinSource } from "../api/rizin";
import type { FunctionSummary, LinearLine, Patch, ProjectSource } from "../api/types";

afterEach(() => {
  vi.restoreAllMocks();
  window.localStorage.clear();
});
beforeEach(() => window.localStorage.clear());

const addr = (index: number) => `0x${(0x1000 + index * 4).toString(16)}`;

/* --- LinearListing ---------------------------------------------------------- */

const linear = (from: number, count: number): LinearLine[] =>
  Array.from({ length: count }, (_, i) => ({
    address: addr(from + i),
    section: ".text",
    bytes: "90",
    disasm: "nop",
    function: null,
    kind: "code" as const,
  }));

type Load = NonNullable<React.ComponentProps<typeof LinearListing>["load"]>;

function renderListing(emuStop: number, emuPc: string, load: Load) {
  const props = {
    address: addr(0),
    onOpenFunction: () => {},
    onCommand: async () => {},
    load,
  };
  const view = render(<LinearListing {...props} emuPc={emuPc} emuStop={emuStop} />);
  const rerender = (stop: number, pc = emuPc) => view.rerender(<LinearListing {...props} emuPc={pc} emuStop={stop} />);
  return { view, rerender };
}

describe("listing linéaire", () => {
  it("un chargement de page (défilement infini) ne ramène pas la vue sur pc", async () => {
    const load: Load = async (at) => (at === addr(0) ? linear(0, 40) : linear(40, 40));
    const { view } = renderListing(1, addr(30), load);
    const pane = await waitFor(() => {
      const found = view.container.querySelector<HTMLElement>('[data-pane="listing"]')!;
      expect(found.querySelectorAll("[data-linear-row]").length).toBe(40);
      expect(found.scrollTop).toBeGreaterThan(0);
      return found;
    });
    const atPc = pane.scrollTop;
    // l'utilisateur défile vers le bas : la page suivante arrive
    pane.scrollTop = atPc + 900;
    fireEvent.scroll(pane);
    await waitFor(() => expect(pane.querySelectorAll("[data-linear-row]").length).toBe(80));
    expect(pane.scrollTop).toBe(atPc + 900);
  });

  it("un `load` recréé à chaque rendu du parent ne recharge pas le listing", async () => {
    const calls = vi.fn();
    const make = (): Load => async (at) => {
      calls(at);
      return linear(0, 40);
    };
    const props = { address: addr(0), onOpenFunction: () => {}, onCommand: async () => {} };
    const view = render(<LinearListing {...props} load={make()} />);
    await waitFor(() => expect(view.container.querySelectorAll("[data-linear-row]").length).toBe(40));
    const before = calls.mock.calls.length;
    view.rerender(<LinearListing {...props} load={make()} />);
    view.rerender(<LinearListing {...props} load={make()} />);
    await act(async () => {});
    expect(calls.mock.calls.length).toBe(before);
    expect(view.container.querySelectorAll("[data-linear-row]").length).toBe(40);
  });

  it("un nouvel arrêt recentre sur pc, même quand pc est identique", async () => {
    const load: Load = async (at) => (at === addr(0) ? linear(0, 40) : linear(40, 40));
    const { view, rerender } = renderListing(1, addr(30), load);
    const pane = await waitFor(() => {
      const found = view.container.querySelector<HTMLElement>('[data-pane="listing"]')!;
      expect(found.scrollTop).toBeGreaterThan(0);
      return found;
    });
    const atPc = pane.scrollTop;
    pane.scrollTop = 0; // l'utilisateur est parti ailleurs
    rerender(1); // simple rafraîchissement : même arrêt
    expect(pane.scrollTop).toBe(0);
    rerender(2); // nouvel arrêt, même pc
    await waitFor(() => expect(pane.scrollTop).toBe(atPc));
  });
});

/* --- RizinWorkspace (rizin et ghidra) ---------------------------------------- */

const INSTRUCTIONS = Array.from({ length: 200 }, (_, i) => ({
  address: addr(i),
  bytes: "90",
  mnemonic: "nop",
  operands: "",
  tokens: [{ text: "nop", token: "asm.mnemonic" }],
  kind: "other" as const,
}));
const rizin = {
  disasm: async () => ({ function: "/function/0x1000:Code_x86_64", name: "f", instructions: INSTRUCTIONS }),
  decompile: async () => ({ function: "/function/0x1000:Code_x86_64", name: "f", code: "", lines: [], spans: [] }),
} as unknown as RizinSource;
const PATCH: Patch = {
  id: "p1",
  address: addr(5),
  offset: 5,
  original: "90",
  patched: "90",
  kind: "nop",
  source: "nop",
} as Patch;

function renderRizin(emuStop: number, emuPc: string) {
  // le service rend la ligne patchée : `instructions` est alors recalculé par la vue
  vi.spyOn(service, "linearDisasm").mockResolvedValue({ lines: linear(5, 1) } as never);
  const props = {
    projectId: "p1",
    functionId: "/function/0x1000:Code_x86_64",
    functionName: "f",
    rizin,
    source: {} as ProjectSource,
    epochToken: 1,
    onNavigate: () => {},
    view: "disassembly" as const,
    patches: [PATCH],
  };
  const view = render(<RizinWorkspace {...props} emuPc={emuPc} emuStop={emuStop} />);
  const rerender = (stop: number, pc = emuPc) => view.rerender(<RizinWorkspace {...props} emuPc={pc} emuStop={stop} />);
  return { view, rerender };
}

const scroller = (container: HTMLElement) => container.querySelector<HTMLElement>("[data-asm-scroller]")!;

describe("RizinWorkspace (rizin et ghidra)", () => {
  it("cliquer une ligne pendant le Debug ne ramène pas la vue sur pc", async () => {
    const { view } = renderRizin(1, addr(150));
    await waitFor(() => {
      expect(view.container.querySelector('[data-row="' + addr(150) + '"][data-emu-pc="true"]')).toBeTruthy();
      expect(scroller(view.container).scrollTop).toBeGreaterThan(0);
    });
    await waitFor(() => expect(vi.mocked(service.linearDisasm)).toHaveBeenCalled());
    const pane = scroller(view.container);
    pane.scrollTop = 0; // l'utilisateur remonte tout en haut
    fireEvent.click(view.container.querySelector('[data-row="' + addr(2) + '"]')!);
    await act(async () => {});
    expect(pane.scrollTop).toBe(0);
    expect(view.container.querySelector('[data-row="' + addr(2) + '"]')!.getAttribute("data-selected")).toBe("true");
  });

  it("un nouvel arrêt au même pc recentre ; un simple rafraîchissement non", async () => {
    const { view, rerender } = renderRizin(1, addr(150));
    await waitFor(() => expect(scroller(view.container).scrollTop).toBeGreaterThan(0));
    const pane = scroller(view.container);
    const atPc = pane.scrollTop;
    pane.scrollTop = 0;
    rerender(1);
    await act(async () => {});
    expect(pane.scrollTop).toBe(0);
    rerender(2);
    await waitFor(() => expect(pane.scrollTop).toBe(atPc));
  });
});

/* --- rev.ng (DisasmView) ------------------------------------------------------ */

const REVNG_FN = "/function/0x404d10:Code_x86_64";
const revngRow = (address: string) =>
  `<div data-scope="asm.instruction" data-action-context-location="/instruction/${address}:Code_x86_64/${address}:Code_x86_64/${address}:Code_x86_64">` +
  `<span data-token="asm.mnemonic">nop</span></div>`;
const revngHtml = (count: number) => Array.from({ length: count }, (_, i) => revngRow(`0x${(0x404d10 + i).toString(16)}`)).join("");
const revngLines = (count: number) =>
  Array.from({ length: count }, (_, i) => ({ address: `0x${(0x404d10 + i).toString(16)}`, section: ".text", bytes: "90" }));
const revngSource = (count: number) =>
  ({
    lines: async () => ({ epoch: 1, function: REVNG_FN, lines: revngLines(count) }),
    resolve: async (q: string) => ({ q, kind: "none" }),
    xrefs: async (address: string) => ({ epoch: 1, address, refs: [] }),
    display: (async () => ({ operands: {} })) as DisasmSource["display"],
    setDisplay: (async () => ({ operands: {} })) as DisasmSource["setDisplay"],
  }) as unknown as DisasmSource;

describe("DisasmView (rev.ng)", () => {
  const PC = "0x404d18";
  const props = (count: number, stop: number) => ({
    projectId: "p1",
    html: revngHtml(count),
    functionId: REVNG_FN,
    functionName: "main",
    disasm: revngSource(count),
    functions: [{ id: REVNG_FN, name: "main", address: "0x404d10" } as unknown as FunctionSummary],
    onNavigate: () => {},
    onCommand: async () => {},
    requestedAddress: PC,
    emuPc: PC,
    emuStop: stop,
  });

  it("un recalcul des lignes ne recentre pas ; un nouvel arrêt au même pc recentre", async () => {
    const scrollIntoView = vi.fn();
    Element.prototype.scrollIntoView = scrollIntoView;
    const view = render(<DisasmView {...props(12, 1)} />);
    await waitFor(() => expect(view.container.querySelector(`[data-row="${PC}"]`)).toBeTruthy());
    await waitFor(() => expect(scrollIntoView).toHaveBeenCalled());
    // un patch ou un rafraîchissement recalcule les lignes (une de plus)
    scrollIntoView.mockClear();
    view.rerender(<DisasmView {...props(13, 1)} />);
    await waitFor(() => expect(view.container.querySelector('[data-row="0x404d1c"]')).toBeTruthy());
    await act(async () => {});
    expect(scrollIntoView).not.toHaveBeenCalled();
    // nouvel arrêt, pc identique
    view.rerender(<DisasmView {...props(13, 2)} />);
    await waitFor(() => expect(scrollIntoView).toHaveBeenCalledTimes(1));
    expect((scrollIntoView.mock.calls[0][0] as { block: string }).block).toBe("center");
  });
});

/* --- crochet ------------------------------------------------------------------ */

describe("useFollowStop", () => {
  function Probe({ stop, ready, onFollow }: { stop: number | null; ready: boolean; onFollow: () => void }) {
    useFollowStop(stop, () => {
      if (!ready) return false;
      onFollow();
      return true;
    });
    return null;
  }

  it("agit une fois par arrêt, retente tant que la ligne manque, se réarme hors pause", () => {
    const onFollow = vi.fn();
    const { rerender } = render(<Probe stop={1} ready={false} onFollow={onFollow} />);
    expect(onFollow).not.toHaveBeenCalled();
    rerender(<Probe stop={1} ready onFollow={onFollow} />);
    expect(onFollow).toHaveBeenCalledTimes(1);
    rerender(<Probe stop={1} ready onFollow={onFollow} />); // rafraîchissement
    expect(onFollow).toHaveBeenCalledTimes(1);
    rerender(<Probe stop={2} ready onFollow={onFollow} />); // nouvel arrêt
    expect(onFollow).toHaveBeenCalledTimes(2);
    rerender(<Probe stop={null} ready onFollow={onFollow} />); // reprise de l'exécution
    rerender(<Probe stop={2} ready onFollow={onFollow} />); // même numéro après réarmement
    expect(onFollow).toHaveBeenCalledTimes(3);
  });
});
