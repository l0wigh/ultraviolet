import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { TargetPreview } from "./TargetPreview";
import { previewFromLines } from "../lib/preview";
import { useTargetPreview } from "../lib/use-target-preview";
import type { AsmLine } from "../lib/branch";

const line = (address: string, kind: AsmLine["kind"] = "other", target: string | null = null): AsmLine => ({
  mnemonic: "",
  address,
  kind,
  target,
  targetFunction: null,
});

const LINES = [
  line("0x1001846", "cjump", "0x100196f"),
  line("0x100196f"),
  line("0x1001975"),
  line("0x100197a"),
];

/** Banc : une cible, le hook et la bulle. */
function Harness({ loadExternal }: { loadExternal?: (address: string) => Promise<{ address: string; text: string }[]> }) {
  const { preview, enter, close } = useTargetPreview({
    lines: LINES,
    textOf: (entry) => `insn at ${entry.address}`,
    loadExternal,
  });
  return (
    <div>
      <button
        type="button"
        onMouseEnter={(event) => enter("0x100196f", "loc_100196f", { x: event.clientX, y: event.clientY })}
        onMouseLeave={close}
      >
        hover internal
      </button>
      <button
        type="button"
        onMouseEnter={(event) => enter("0x999", "sub_999", { x: event.clientX, y: event.clientY })}
        onMouseLeave={close}
      >
        hover external
      </button>
      {preview ? (
        <TargetPreview
          title={preview.title}
          address={preview.address}
          lines={preview.lines}
          loading={preview.loading}
          x={preview.x}
          y={preview.y}
        />
      ) : null}
    </div>
  );
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("position de la bulle", () => {
  it("reste dans la fenêtre : jamais sur le dock en bas", () => {
    Object.defineProperty(window, "innerHeight", { value: 600, configurable: true });
    render(<Harness />);
    fireEvent.mouseEnter(screen.getByText("hover internal"), { clientX: 40, clientY: 590 });
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    const top = Number.parseInt((screen.getByRole("tooltip") as HTMLElement).style.top, 10);
    expect(top + 256).toBeLessThanOrEqual(600);
  });
});

describe("previewFromLines", () => {
  it("prend 8 instructions au plus à partir de la cible", () => {
    const many = Array.from({ length: 12 }, (_, index) => line(`0x${(0x10 + index).toString(16)}`));
    const preview = previewFromLines("0x10", many, (entry) => entry.address);
    expect(preview).toHaveLength(8);
    expect(preview?.[0].address).toBe("0x10");
  });

  it("renvoie null quand la cible n'est pas dans la vue", () => {
    expect(previewFromLines("0x999", LINES, (entry) => entry.address)).toBeNull();
  });
});

describe("TargetPreview", () => {
  it("s'affiche après le délai, avec les instructions de la cible interne", async () => {
    render(<Harness />);
    const button = screen.getByRole("button", { name: "hover internal" });
    act(() => {
      fireEvent.mouseEnter(button);
    });
    // avant le délai : rien
    expect(screen.queryByRole("tooltip")).toBeNull();

    await act(async () => {
      vi.advanceTimersByTime(400);
    });
    const bubble = screen.getByRole("tooltip");
    expect(bubble.textContent).toContain("loc_100196f");
    expect(bubble.querySelectorAll("li").length).toBe(3);
  });

  it("disparaît au mouseleave", async () => {
    render(<Harness />);
    const button = screen.getByRole("button", { name: "hover internal" });
    act(() => {
      fireEvent.mouseEnter(button);
    });
    await act(async () => {
      vi.advanceTimersByTime(400);
    });
    expect(screen.queryByRole("tooltip")).not.toBeNull();

    act(() => {
      fireEvent.mouseLeave(button);
    });
    expect(screen.queryByRole("tooltip")).toBeNull();
  });

  it("ne fait aucun appel réseau pour une cible interne", async () => {
    const loadExternal = vi.fn(async () => []);
    render(<Harness loadExternal={loadExternal} />);
    act(() => {
      fireEvent.mouseEnter(screen.getByRole("button", { name: "hover internal" }));
    });
    await act(async () => {
      vi.advanceTimersByTime(400);
    });
    expect(loadExternal).not.toHaveBeenCalled();
  });

  it("charge une cible externe, puis la garde en cache", async () => {
    const loadExternal = vi.fn(async (address: string) => [{ address, text: "from listing" }]);
    render(<Harness loadExternal={loadExternal} />);
    const button = screen.getByRole("button", { name: "hover external" });

    act(() => {
      fireEvent.mouseEnter(button);
    });
    await act(async () => {
      vi.advanceTimersByTime(400);
    });
    await act(async () => {
      await Promise.resolve();
    });
    expect(loadExternal).toHaveBeenCalledWith("0x999");
    expect(screen.getByRole("tooltip").textContent).toContain("from listing");

    act(() => {
      fireEvent.mouseLeave(button);
    });
    act(() => {
      fireEvent.mouseEnter(button);
    });
    await act(async () => {
      vi.advanceTimersByTime(400);
    });
    expect(loadExternal).toHaveBeenCalledTimes(1);
  });
});
