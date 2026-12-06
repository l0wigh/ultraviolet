import { render } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { AsmGraph } from "./AsmGraph";
import type { AsmLine } from "../lib/branch";

const L = (
  address: string,
  kind: AsmLine["kind"] = "other",
  target: string | null = null,
  mnemonic = "mov",
): AsmLine => ({ address, kind, target, targetFunction: null, mnemonic });

const LINES: AsmLine[] = [
  L("0x10"),
  L("0x12", "cjump", "0x20", "jne"),
  L("0x18"),
  L("0x1a", "ret", null, "ret"),
  L("0x20"),
  L("0x22", "ret", null, "ret"),
];

const METRICS = { charWidth: 8, rowHeight: 18 };

function graph(node: React.ReactElement) {
  return render(node, { container: document.body });
}

const mount = (props: Partial<React.ComponentProps<typeof AsmGraph>> = {}) =>
  graph(
    <AsmGraph
      lines={LINES}
      renderLine={(address) => <span data-line={address}>{address}</span>}
      maxChars={(blockLines) => Math.max(...blockLines.map((line) => line.length + 20))}
      selected={null}
      focusAddress={null}
      onSelect={() => {}}
      metrics={METRICS}
      {...props}
    />,
  );

describe("AsmGraph", () => {
  it("un bloc par bloc de base, chaque adresse rendue une fois", () => {
    const { container } = mount();
    const blocks = container.querySelectorAll("[data-graph-block]");
    // 0x10 (0x10,0x12) · 0x18 (0x18,0x1a) · 0x20 (0x20,0x22)
    expect(blocks).toHaveLength(3);
    for (const address of ["0x10", "0x12", "0x18", "0x1a", "0x20", "0x22"]) {
      const line = container.querySelectorAll(`[data-graph-line="${address}"]`);
      expect(line).toHaveLength(1);
      // rendu une seule fois dans le graphe (l'échantillon de mesure est hors écran)
      expect(line[0].textContent).toBe(address);
    }
    const measurer = container.querySelector<HTMLElement>("[data-measure]")?.parentElement;
    expect(measurer?.getAttribute("aria-hidden")).toBe("true");
    expect(measurer?.style.visibility).toBe("hidden");
    // le bloc d'entrée n'a pas de label `loc_`, les autres oui
    expect(container.querySelector('[data-graph-block="0x10"] [data-graph-label]')).toBeNull();
    expect(container.querySelector('[data-graph-block="0x18"] [data-graph-label]')?.textContent).toBe(
      "loc_0x18",
    );
  });

  it("dessine une arête taken et une fallthrough pour un saut conditionnel local", () => {
    const { container } = mount();
    const taken = container.querySelectorAll('polyline[data-edge-kind="taken"]');
    const fallthrough = container.querySelectorAll('polyline[data-edge-kind="fallthrough"]');
    expect(taken).toHaveLength(1);
    expect(fallthrough).toHaveLength(1);
    expect(taken[0].getAttribute("data-edge-from")).toBe("0x10");
    expect(taken[0].getAttribute("data-edge-to")).toBe("0x20");
    expect(fallthrough[0].getAttribute("data-edge-to")).toBe("0x18");
    expect(taken[0].getAttribute("points")).toMatch(/^\d+(\.\d+)?,\d+/);
  });

  it("met en avant l'arête suivie quand takenEdge est fourni", () => {
    const { container } = mount({ takenEdge: { from: "0x10", outcome: "taken" } });
    const activeEdges = container.querySelectorAll('[data-edge-active="true"]');
    expect(activeEdges).toHaveLength(1);
    expect(activeEdges[0].getAttribute("data-edge-kind")).toBe("taken");
    const fallthrough = container.querySelector('polyline[data-edge-kind="fallthrough"]');
    expect(fallthrough?.getAttribute("opacity")).toBe("0.4");
  });

  it("signale le clic sur une ligne", async () => {
    const onSelect = vi.fn();
    const { container } = mount({ onSelect });
    const user = userEvent.setup();
    await user.click(container.querySelector('[data-graph-line="0x1a"]') as HTMLElement);
    expect(onSelect).toHaveBeenCalledWith("0x1a");
  });
});
