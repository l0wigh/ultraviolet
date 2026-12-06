import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { DisasmLineRow } from "./DisasmLineRow";
import type { DisasmRow } from "../lib/disasm";

const row = (address: string): DisasmRow => ({
  location: "", address, section: ".text", bytes: "90", comment: null,
  html: "nop", text: "nop", tokens: [], operands: [], reference: null,
});

describe("EmuGutter : la ligne pc ne se décale pas", () => {
  it("chaque ligne commence par une gouttière de même classe, marqueurs dedans", () => {
    const { container } = render(
      <div>
        <DisasmLineRow row={row("0x1000")} />
        <DisasmLineRow row={row("0x1001")} emuPc />
        <DisasmLineRow row={row("0x1002")} emuBp emuCovered />
      </div>,
    );
    const rows = [...container.querySelectorAll<HTMLElement>("[data-row]")];
    const gutters = rows.map((r) => r.querySelector<HTMLElement>(":scope > [data-emu-gutter]"));
    expect(gutters.every(Boolean)).toBe(true);
    expect(new Set(gutters.map((g) => g!.className)).size).toBe(1);
    // aucun marqueur hors de la gouttière
    for (const r of rows) {
      for (const sel of ["[data-emu-pc-marker]", "[data-emu-bp-pip]", "[data-emu-cov]"]) {
        const el = r.querySelector(sel);
        if (el) expect(el.closest("[data-emu-gutter]")).not.toBeNull();
      }
    }
    expect(rows[1].querySelector("[data-emu-pc-marker]")).not.toBeNull();
  });
});

describe("EmuBranchBadge : saut pris ou non sur la ligne pc", () => {
  it("affiche taken / not taken, et rien sans la ligne pc", () => {
    const taken = render(<DisasmLineRow row={row("0x1001")} emuPc emuBranch="taken" />);
    const badge = taken.container.querySelector("[data-emu-branch]") as HTMLElement;
    expect(badge.getAttribute("data-emu-branch")).toBe("taken");
    expect(badge.textContent).toBe("taken");
    taken.unmount();

    const fallthrough = render(<DisasmLineRow row={row("0x1001")} emuPc emuBranch="not-taken" />);
    expect(fallthrough.container.querySelector("[data-emu-branch]")?.textContent).toBe("not taken");
    fallthrough.unmount();

    const withoutPc = render(<DisasmLineRow row={row("0x1001")} emuBranch="taken" />);
    expect(withoutPc.container.querySelector("[data-emu-branch]")).toBeNull();
    withoutPc.unmount();
  });
});
