/**
 * Lot B du design v2 : barre de patch du pied (mêmes actions et mêmes règles que
 * le menu clic droit), bandeau moteur du panneau C, résultat de la barre de
 * commandes et segment Debug.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { CommandBar } from "./CommandBar";
import { DisasmView } from "./DisasmView";
import { PatchBanner, PATCH_BANNER_GHIDRA, PATCH_BANNER_REVNG } from "./PatchBanner";
import { PatchBar } from "./PatchBar";
import { Segmented } from "./Segmented";
import type { DisasmSource } from "../api/disasm";
import type { FunctionSummary, Patch } from "../api/types";
import type { PatchTarget } from "../lib/patch-target";

const FUNCTION_ID = "/function/0x404d10:Code_x86_64";
const FUNCTION = { id: FUNCTION_ID, name: "main", address: "0x404d10" } as unknown as FunctionSummary;

const row = (address: string, mnemonic: string, operand: string) =>
  `<div data-scope="asm.instruction" data-action-context-location="/instruction/${address}:Code_x86_64/${address}:Code_x86_64/${address}:Code_x86_64">` +
  `<span data-token="asm.mnemonic">${mnemonic}</span> <span data-token="asm.register">${operand}</span></div>`;
const ASM_HTML = row("0x404d10", "mov", "rax") + row("0x404d14", "je", "rbx");

function disasmSource(): DisasmSource {
  return {
    lines: async () => ({
      epoch: 9,
      function: FUNCTION_ID,
      lines: [
        { address: "0x404d10", section: ".text", bytes: "4889c0" },
        { address: "0x404d14", section: ".text", bytes: "7400" },
      ],
    }),
    resolve: async (q: string) => ({ q, kind: "none" }),
    xrefs: async (address: string) => ({ epoch: 9, address, refs: [] }),
    display: (async () => ({ operands: {} })) as DisasmSource["display"],
    setDisplay: (async () => ({ operands: {} })) as DisasmSource["setDisplay"],
  } as unknown as DisasmSource;
}


const PATCHED: Patch = {
  id: "p_1",
  address: "0x404d10",
  offset: 0x4d10,
  original: "4889c0",
  patched: "9090",
  kind: "nop",
  source: "nop",
  at: "2026-01-01T10:00:00.000Z",
};

function Harness({ onCommand, patches = [] }: { onCommand: (line: string) => Promise<void>; patches?: Patch[] }) {
  const [target, setTarget] = useState<PatchTarget | null>(null);
  return (
    <>
      <DisasmView
        projectId="p1"
        html={ASM_HTML}
        functionId={FUNCTION_ID}
        functionName="main"
        disasm={disasmSource()}
        functions={[FUNCTION]}
        onNavigate={() => {}}
        onCommand={onCommand}
        onPatchAsm={async () => {}}
        onPatchTarget={setTarget}
        patches={patches}
      />
      <PatchBar target={target} />
    </>
  );
}

const barButtons = () =>
  Array.from(screen.getByRole("toolbar", { name: "Patch instruction" }).querySelectorAll("button")).map((button) =>
    (button.textContent ?? "").replace(/Shift\+\w$/, "").trim(),
  );

async function selectRow(container: HTMLElement, address: string) {
  const mnemonic = await waitFor(() => {
    const found = container.querySelector<HTMLElement>(`[data-row="${address}"] [data-token="asm.mnemonic"]`);
    expect(found).toBeTruthy();
    return found!;
  });
  fireEvent.click(mnemonic);
}

describe("barre de patch du pied", () => {
  it("sans cible : rien", () => {
    render(<PatchBar target={null} />);
    expect(screen.queryByRole("toolbar", { name: "Patch instruction" })).toBeNull();
  });

  it("instruction ordinaire : adresse, mnémonique, Patch… et NOP, sans Invert ni Revert", async () => {
    const { container } = render(<Harness onCommand={vi.fn(async () => {})} />);
    await selectRow(container, "0x404d10");
    await waitFor(() => expect(screen.getByRole("toolbar", { name: "Patch instruction" })).toBeTruthy());
    expect(container.ownerDocument.querySelector("[data-patch-target]")?.textContent).toBe("0x404d10 mov");
    expect(barButtons()).toEqual(["Patch…", "NOP"]);
    expect(screen.queryByText("(patched)")).toBeNull();
  });

  it("saut conditionnel : Invert présent, et un clic émet la même commande que le menu", async () => {
    const onCommand = vi.fn(async () => {});
    const { container } = render(<Harness onCommand={onCommand} />);
    await selectRow(container, "0x404d14");
    await waitFor(() => expect(barButtons()).toEqual(["Patch…", "NOP", "Invert"]));
    fireEvent.click(screen.getByRole("button", { name: /^Invert/ }));
    await waitFor(() => expect(onCommand).toHaveBeenCalledWith("invert 0x404d14"));
    fireEvent.click(screen.getByRole("button", { name: /^NOP/ }));
    await waitFor(() => expect(onCommand).toHaveBeenCalledWith("nop 0x404d14"));
  });

  it("instruction patchée : (patched) en ambre et Revert", async () => {
    const onCommand = vi.fn(async () => {});
    const { container } = render(<Harness onCommand={onCommand} patches={[PATCHED]} />);
    await selectRow(container, "0x404d10");
    await waitFor(() => expect(barButtons()).toEqual(["Patch…", "NOP", "Revert"]));
    expect(screen.getByText("(patched)").className).toContain("text-patch-amber");
    fireEvent.click(screen.getByRole("button", { name: /^Revert/ }));
    await waitFor(() => expect(onCommand).toHaveBeenCalledWith("unpatch 0x404d10"));
  });
});

describe("bandeau moteur du panneau C", () => {
  const base = { patchCount: 1, stale: true, dismissed: false, onDismiss: vi.fn(), onFork: vi.fn() };

  it("rev.ng avec un patch : bandeau ambre, Fork & regen appelle forkPatched", () => {
    const onFork = vi.fn();
    const { container } = render(<PatchBanner {...base} engine="revng" onFork={onFork} />);
    const banner = container.querySelector("[data-patch-banner]");
    expect(banner?.textContent).toContain(PATCH_BANNER_REVNG);
    expect(banner?.className).toContain("text-patch-amber");
    fireEvent.click(screen.getByRole("button", { name: "Fork & regen" }));
    expect(onFork).toHaveBeenCalledTimes(1);
  });

  it("Ghidra avec un patch : rappel neutre, sans Fork", () => {
    const { container } = render(<PatchBanner {...base} engine="ghidra" stale={false} />);
    expect(container.querySelector("[data-patch-banner]")?.textContent).toContain(PATCH_BANNER_GHIDRA);
    expect(screen.queryByRole("button", { name: "Fork & regen" })).toBeNull();
  });

  it("Rizin : aucun bandeau ; sans patch : aucun bandeau", () => {
    const rizin = render(<PatchBanner {...base} engine="rizin" stale={false} />);
    expect(rizin.container.querySelector("[data-patch-banner]")).toBeNull();
    rizin.unmount();
    const none = render(<PatchBanner {...base} engine="revng" patchCount={0} />);
    expect(none.container.querySelector("[data-patch-banner]")).toBeNull();
    none.unmount();
    const live = render(<PatchBanner {...base} engine="revng" stale={false} />);
    expect(live.container.querySelector("[data-patch-banner]")).toBeNull();
  });

  it("le × ferme le bandeau", () => {
    const onDismiss = vi.fn();
    render(<PatchBanner {...base} engine="revng" onDismiss={onDismiss} />);
    fireEvent.click(screen.getByRole("button", { name: "Dismiss patch notice" }));
    expect(onDismiss).toHaveBeenCalledTimes(1);
  });
});

describe("barre de commandes : résultat et puces", () => {
  const props = { projectId: "p1", engine: "rizin" as const, onRun: vi.fn(async () => ({ ok: true as const, command: "", output: "", effects: { reload: false, functionsChanged: false, navigate: null } })), loadHelp: async () => ({ commands: [] }) as never };

  it("zone aria-live=polite : vert pour OK, rouge pour une erreur", () => {
    const ok = render(<CommandBar {...props} result={{ text: "OK", error: false }} />);
    const live = ok.container.querySelector("[data-command-result]") as HTMLElement;
    expect(live.closest('[aria-live="polite"]')).toBeTruthy();
    expect(live.getAttribute("data-command-result")).toBe("ok");
    expect(live.textContent).toContain("OK");
    expect(live.className).toContain("text-success");
    ok.unmount();
    const bad = render(<CommandBar {...props} result={{ text: "Unknown command", error: true }} />);
    const failed = bad.container.querySelector("[data-command-result]") as HTMLElement;
    expect(failed.getAttribute("data-command-result")).toBe("error");
    expect(failed.className).toContain("text-danger");
  });

  it("la zone existe avant tout résultat", () => {
    const { container } = render(<CommandBar {...props} />);
    expect(container.querySelector('[aria-live="polite"]')).toBeTruthy();
  });

  it("une puce préremplit le champ sans exécuter", () => {
    const onRun = vi.fn(props.onRun);
    render(<CommandBar {...props} onRun={onRun} />);
    fireEvent.click(screen.getByRole("button", { name: "Prefill g" }));
    expect((screen.getByLabelText("Command line") as HTMLInputElement).value).toBe("g ");
    fireEvent.click(screen.getByRole("button", { name: "Prefill help" }));
    expect((screen.getByLabelText("Command line") as HTMLInputElement).value).toBe("help");
    expect(onRun).not.toHaveBeenCalled();
  });
});

describe("sélecteur de vue en Debug", () => {
  it("un seul segment aria-pressed ; le segment Debug montre la session autrement", () => {
    render(
      <Segmented
        label="View"
        segments={[
          { id: "c", label: "C", pressed: false, onClick: () => {} },
          { id: "asm", label: "ASM", pressed: true, onClick: () => {} },
          { id: "debug", label: "Debug", ariaLabel: "Debug", live: true, onClick: () => {} },
        ]}
      />,
    );
    const group = screen.getByRole("group", { name: "View" });
    expect(group.querySelectorAll('[aria-pressed="true"]')).toHaveLength(1);
    const debug = screen.getByRole("button", { name: "Debug" });
    expect(debug.hasAttribute("aria-pressed")).toBe(false);
    expect(debug.hasAttribute("data-live")).toBe(true);
  });
});
