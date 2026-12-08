/**
 * Menu « Patch » au clic droit sur une instruction ASM, par cible :
 * saut conditionnel ou non, patché ou non — vue rev.ng (DisasmView),
 * vue Rizin/Ghidra (RizinWorkspace) et menu autonome.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DisasmView } from "./DisasmView";
import { PatchMenu } from "./PatchMenu";
import { Workspace } from "../screens/Workspace";
import type { DisasmSource } from "../api/disasm";
import type { RizinSource } from "../api/rizin";
import type { FunctionSummary, ProjectSource } from "../api/types";

const FUNCTION_ID = "/function/0x404d10:Code_x86_64";
const FUNCTION = { id: FUNCTION_ID, name: "main", address: "0x404d10" } as unknown as FunctionSummary;

const labels = () => screen.getAllByRole("menuitem").map((item) => (item.textContent ?? "").replace(/Shift\+\w$/, "").trim());

describe("PatchMenu (autonome)", () => {
  const base = { x: 5, y: 5, address: "0x401000", onNop: vi.fn(), onInvert: vi.fn(), onRevert: vi.fn(), onClose: vi.fn() };
  const cases: Array<[boolean, boolean, string[]]> = [
    [false, false, ["Patch instruction…", "NOP instruction"]],
    [true, false, ["Patch instruction…", "NOP instruction", "Invert jump"]],
    [false, true, ["Patch instruction…", "NOP instruction", "Revert patch"]],
    [true, true, ["Patch instruction…", "NOP instruction", "Invert jump", "Revert patch"]],
  ];
  for (const [conditional, patched, expected] of cases) {
    it(`conditionnel=${conditional} patché=${patched}`, () => {
      render(<PatchMenu {...base} conditional={conditional} patched={patched} onAssemble={() => {}} />);
      expect(labels()).toEqual(expected);
    });
  }
  it("sans éditeur d'assembleur : pas de « Patch instruction… »", () => {
    render(<PatchMenu {...base} conditional={false} patched={false} />);
    expect(labels()).toEqual(["NOP instruction"]);
  });
});

/* --- rev.ng ----------------------------------------------------------------- */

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

describe("rev.ng : clic droit sur une instruction", () => {
  const open = async (address: string) => {
    const onCommand = vi.fn(async () => {});
    const { container } = render(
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
      />,
    );
    const mnemonic = await waitFor(() => {
      const found = container.querySelector<HTMLElement>(`[data-row="${address}"] [data-token="asm.mnemonic"]`);
      expect(found).toBeTruthy();
      return found!;
    });
    fireEvent.contextMenu(mnemonic, { clientX: 20, clientY: 20 });
    await waitFor(() => expect(screen.getByRole("menu", { name: "Patch" })).toBeTruthy());
    return onCommand;
  };

  it("instruction ordinaire : pas d'Invert jump", async () => {
    await open("0x404d10");
    expect(labels()).toEqual(["Patch instruction…", "NOP instruction"]);
  });

  it("saut conditionnel : Invert jump, et il émet la commande", async () => {
    const onCommand = await open("0x404d14");
    expect(labels()).toEqual(["Patch instruction…", "NOP instruction", "Invert jump"]);
    const item = screen.getByText("Invert jump");
    fireEvent.mouseDown(item);
    fireEvent.click(item);
    await waitFor(() => expect(onCommand).toHaveBeenCalledWith("invert 0x404d14"));
  });
});

/* --- Rizin / Ghidra --------------------------------------------------------- */

const DISASM = JSON.parse(readFileSync(resolve(__dirname, "../test/fixtures/rizin/rz-disasm-main.json"), "utf8"));
const DECOMPILE = JSON.parse(readFileSync(resolve(__dirname, "../test/fixtures/rizin/rz-decompile-main.json"), "utf8"));
const DECOMPILE_HEAD = {
  ...DECOMPILE,
  lines: (DECOMPILE.lines as unknown[]).slice(0, 40),
  spans: (DECOMPILE.spans as { line: number }[]).filter((span) => span.line < 40),
};
const DISASM_HEAD = { ...DISASM, instructions: (DISASM.instructions as unknown[]).slice(0, 60) };

function rizinSource(): RizinSource {
  return {
    disasm: async () => DISASM_HEAD,
    decompile: async () => DECOMPILE_HEAD,
    comment: async (address: string, text: string) => ({ address, text }),
    rename: async (functionId: string, name: string) => ({ function: functionId, name }),
  } as unknown as RizinSource;
}

beforeEach(() => {
  window.localStorage.clear();
});

for (const engine of ["rizin", "ghidra"] as const) {
  describe(`${engine} : clic droit sur une ligne ASM`, () => {
    const openRow = async (address: string) => {
      const { container } = render(
        <Workspace
          projectId="p1"
          engine={engine}
          index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
          rizin={rizinSource()}
          functions={[FUNCTION]}
          selectedId={FUNCTION_ID}
          source={{} as unknown as ProjectSource}
          status={{ kind: "daemon", label: "Local", detail: "", ok: true }}
          loading={false}
          error={null}
          onSelect={() => {}}
          onHome={() => {}}
        />,
      );
      const toggle = await waitFor(() => {
        const button = screen.getAllByRole("button").find((candidate) => candidate.textContent?.trim() === "Disassembly");
        expect(button).toBeTruthy();
        return button!;
      });
      fireEvent.click(toggle);
      const line = await waitFor(() => {
        const found = container.querySelector<HTMLElement>(`[data-row="${address}"]`);
        expect(found).toBeTruthy();
        return found!;
      });
      fireEvent.contextMenu(line, { clientX: 20, clientY: 20 });
      await waitFor(() => expect(screen.getByText("NOP instruction")).toBeTruthy());
    };

    it("instruction ordinaire : Patch instruction… et NOP, sans Invert jump", async () => {
      await openRow("0x404d10");
      expect(screen.getByText("NOP instruction")).toBeTruthy();
      expect(screen.queryByText("Invert jump")).toBeNull();
      expect(screen.queryByText("Revert patch")).toBeNull();
    });

    it("saut conditionnel : Invert jump présent", async () => {
      await openRow("0x404d38");
      expect(screen.getByText("Invert jump")).toBeTruthy();
      expect(screen.getByText("NOP instruction")).toBeTruthy();
    });
  });
}
