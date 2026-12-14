/**
 * G8 (sous-bloc C) à travers `Workspace` : le tiroir « Decompiler options » et le menu
 * « Convert constant » d'un projet Ghidra rechargent le C ; Rizin ne change pas.
 */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Workspace } from "./Workspace";
import type { RizinSource } from "../api/rizin";
import type { Engine, FunctionSummary } from "../api/types";
import { CAPABILITIES_FIXTURE } from "../test/fake-service";
import { installFetch, type RecordedCall } from "../components/types-struct-fetch";

const FUNCTION_ID = "/function/0x1000:Code_x86_64";
const CODE = "int f(void)\n{\n  return 0x41;\n}";
const OPTIONS = {
  options: { simplification: "decompile", showCasts: true, eliminateUnreachable: true, respectReadonly: false, maxInstructions: 100000, commentStyle: "cpp" },
  defaults: { simplification: "decompile", showCasts: true, eliminateUnreachable: true, respectReadonly: false, maxInstructions: 100000, commentStyle: "cpp" },
  limits: { maxInstructions: { min: 1, max: 10_000_000 } },
};

function source(): { rizin: RizinSource; decompile: ReturnType<typeof vi.fn> } {
  const decompile = vi.fn(async () => ({
    function: FUNCTION_ID,
    code: CODE,
    lines: [{ addresses: ["0x1000"] }, { addresses: [] }, { addresses: ["0x1004"] }, { addresses: [] }],
    spans: [{ line: 2, start: 9, end: 13, token: "c.constant" as const }],
  }));
  const rizin = {
    disasm: async () => ({
      function: FUNCTION_ID,
      name: "f",
      instructions: [
        {
          address: "0x1004",
          bytes: "b841000000",
          mnemonic: "mov",
          operands: "eax, 0x41",
          kind: "other" as const,
          tokens: [
            { text: "mov", token: "asm.mnemonic" },
            { text: " ", token: "" },
            { text: "eax", token: "asm.register" },
            { text: ", ", token: "" },
            { text: "0x41", token: "asm.immediate-value" },
          ],
        },
      ],
    }),
    decompile,
    comment: async (address: string, text: string) => ({ address, text }),
    rename: async (functionId: string, name: string) => ({ function: functionId, name }),
  } as unknown as RizinSource;
  return { rizin, decompile };
}

let restore: (() => void) | null = null;
let calls: RecordedCall[] = [];

beforeEach(() => {
  window.localStorage.clear();
  window.location.hash = "#/";
  const mock = installFetch((call) => {
    if (call.url === "/api/uv/decompiler/options") return { body: OPTIONS };
    if (call.url.startsWith("/api/uv/types?kind=enum")) {
      return { body: { epoch: 1, engine: "ghidra", categories: [], types: [{ name: "Flags", kind: "enum", path: "/Flags", category: "/", archive: "program" }] } };
    }
    if (call.url === "/api/uv/edits" && call.method === "POST") {
      return { body: { action: "convert", target: "/address/0x1004/operand/-1", before: "", after: "{}", canUndo: true, canRedo: false, undoDepth: 1, redoDepth: 0 } };
    }
    if (call.url === "/api/uv/edits") return { body: { canUndo: false, canRedo: false, undoDepth: 0, redoDepth: 0, entries: [] } };
    return undefined;
  });
  restore = mock.restore;
  calls = mock.calls;
});

afterEach(() => {
  cleanup();
  restore?.();
  window.localStorage.clear();
});

function renderWorkspace(engine: Engine, rizin: RizinSource) {
  const functions = [{ id: FUNCTION_ID, name: "f", address: "0x1000" } as unknown as FunctionSummary];
  return render(
    <Workspace
      projectId="p1"
      engine={engine}
      capabilities={engine === "ghidra" ? CAPABILITIES_FIXTURE.ghidra : CAPABILITIES_FIXTURE.rizin}
      index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
      rizin={rizin}
      functions={functions}
      selectedId={FUNCTION_ID}
      status={{ kind: "index", label: "Local engine", detail: "", ok: true, binary: "f", epoch: 3 }}
      loading={false}
      error={null}
      onSelect={() => {}}
      onHome={() => {}}
    />,
  );
}

async function openC(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: "C" }));
  return waitFor(() => {
    const token = document.querySelector<HTMLElement>('[data-token="c.constant"]');
    expect(token).toBeTruthy();
    return token!;
  });
}

const editCalls = () => calls.filter((call) => call.method === "POST" && call.url === "/api/uv/edits");

describe("G8 C — Ghidra", () => {
  it("clic droit sur une constante du C : Convert constant ; Hexadecimal envoie convert et recharge le C", async () => {
    const { rizin, decompile } = source();
    renderWorkspace("ghidra", rizin);
    const user = userEvent.setup();
    const constant = await openC(user);
    fireEvent.contextMenu(constant);
    const menu = await screen.findByRole("menu", { name: "Convert constant" });
    expect(menu).toBeTruthy();
    const before = decompile.mock.calls.length;
    await user.click(screen.getByRole("menuitem", { name: /^Octal/ }));
    await waitFor(() => expect(editCalls()).toHaveLength(1));
    expect(editCalls()[0]!.body).toEqual({
      action: "convert",
      target: "/address/0x1004/operand/-1",
      value: "oct",
      constant: "0x41",
    });
    await waitFor(() => expect(decompile.mock.calls.length).toBeGreaterThan(before));
    await waitFor(() => expect(screen.queryByRole("menu", { name: "Convert constant" })).toBeNull());
    // aucun affichage local : la page n'écrit pas dans /api/uv/display
    expect(calls.some((call) => call.method === "PUT" && call.url.includes("/display"))).toBe(false);
  });

  it("Set equate… : le nom part en action equate sur le même opérande", async () => {
    const { rizin } = source();
    renderWorkspace("ghidra", rizin);
    const user = userEvent.setup();
    fireEvent.contextMenu(await openC(user));
    await user.click(await screen.findByRole("menuitem", { name: "Set equate…" }));
    await user.type(screen.getByRole("textbox", { name: "Equate symbol name" }), "FLAG_A{Enter}");
    await waitFor(() => expect(editCalls()).toHaveLength(1));
    expect(editCalls()[0]!.body).toEqual({
      action: "equate",
      target: "/address/0x1004/operand/-1",
      value: "FLAG_A",
      constant: "0x41",
    });
  });

  it("Enum… charge les énumérations (GET /types?kind=enum) et envoie enum:<type>", async () => {
    const { rizin } = source();
    renderWorkspace("ghidra", rizin);
    const user = userEvent.setup();
    fireEvent.contextMenu(await openC(user));
    await user.click(await screen.findByRole("menuitem", { name: "Enum…" }));
    await user.click(await screen.findByRole("option", { name: "Flags" }));
    await waitFor(() => expect(editCalls()).toHaveLength(1));
    expect((editCalls()[0]!.body as { value: string }).value).toBe("enum:Flags");
  });

  it("immédiat du désassemblage : même action, adresse de l'instruction", async () => {
    const { rizin } = source();
    renderWorkspace("ghidra", rizin);
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "ASM" }));
    const immediate = await waitFor(() => {
      const token = document.querySelector<HTMLElement>('[data-token="asm.immediate-value"]');
      expect(token).toBeTruthy();
      return token!;
    });
    fireEvent.contextMenu(immediate);
    await user.click(await screen.findByRole("menuitem", { name: /^Binary/ }));
    await waitFor(() => expect(editCalls()).toHaveLength(1));
    expect(editCalls()[0]!.body).toEqual({
      action: "convert",
      target: "/address/0x1004/operand/-1",
      value: "bin",
      constant: "0x41",
    });
  });

  it("bouton Decompiler options : tiroir replié par défaut, Apply recharge le C", async () => {
    const { rizin, decompile } = source();
    renderWorkspace("ghidra", rizin);
    const user = userEvent.setup();
    await openC(user);
    expect(screen.queryByRole("region", { name: "Decompiler options" })).toBeNull();
    const toggle = screen.getByRole("button", { name: "Decompiler options" });
    await user.click(toggle);
    expect(toggle.getAttribute("aria-pressed")).toBe("true");
    await screen.findByRole("combobox", { name: "Simplification" });
    await user.click(screen.getByRole("checkbox", { name: "Show casts" }));
    const before = decompile.mock.calls.length;
    await user.click(screen.getByRole("button", { name: "Apply" }));
    await screen.findByText("Applied — function re-decompiled.");
    await waitFor(() => expect(decompile.mock.calls.length).toBeGreaterThan(before));
    await user.click(toggle);
    expect(screen.queryByRole("region", { name: "Decompiler options" })).toBeNull();
  });

  it("sans la capacité decompiler/options : pas de bouton", async () => {
    const { rizin } = source();
    const table = { engine: "ghidra", actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, decompiler: [] } };
    const functions = [{ id: FUNCTION_ID, name: "f", address: "0x1000" } as unknown as FunctionSummary];
    render(
      <Workspace
        projectId="p1"
        engine="ghidra"
        capabilities={table}
        index={{ functions: () => ({ status: "ready", value: [] }), strings: () => ({ status: "ready", value: [] }) } as never}
        rizin={rizin}
        functions={functions}
        selectedId={FUNCTION_ID}
        status={{ kind: "index", label: "Local engine", detail: "", ok: true, binary: "f", epoch: 3 }}
        loading={false}
        error={null}
        onSelect={() => {}}
        onHome={() => {}}
      />,
    );
    const user = userEvent.setup();
    await openC(user);
    expect(screen.queryByRole("button", { name: "Decompiler options" })).toBeNull();
  });
});

describe("G8 C — Rizin inchangé", () => {
  it("menu Number format (display), pas de tiroir ni d'equate", async () => {
    const { rizin } = source();
    renderWorkspace("rizin", rizin);
    const user = userEvent.setup();
    fireEvent.contextMenu(await openC(user));
    expect(await screen.findByRole("menu", { name: "Number format" })).toBeTruthy();
    expect(screen.queryByRole("menuitem", { name: "Set equate…" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Decompiler options" })).toBeNull();
    expect(editCalls()).toHaveLength(0);
  });
});
