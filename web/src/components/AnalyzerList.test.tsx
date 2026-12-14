/** Liste d'analyseurs partagée (G11) : lignes, filtre, cases, compteur, état désactivé. */
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AnalyzerOption } from "../api/ghidra-analysis";
import { AnalyzerList } from "./AnalyzerList";

afterEach(cleanup);

const ANALYZERS: AnalyzerOption[] = [
  { name: "ASCII Strings", enabled: true, defaultEnabled: true, description: "Finds ASCII strings in the program." },
  { name: "Decompiler Parameter ID", enabled: false, defaultEnabled: false, description: "Names parameters from the decompiler output." },
  { name: "DWARF", enabled: true, defaultEnabled: true, description: "Reads DWARF debug sections." },
];

function mount(extra: Partial<React.ComponentProps<typeof AnalyzerList>> = {}) {
  const onToggle = vi.fn();
  const view = render(<AnalyzerList analyzers={ANALYZERS} isChecked={(entry) => entry.enabled} onToggle={onToggle} {...extra} />);
  return { onToggle, view };
}

describe("AnalyzerList", () => {
  it("affiche une ligne par analyseur : case, nom tel quel et description", () => {
    mount();
    const list = screen.getByRole("list", { name: "Analyzers" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(3);
    expect(within(list).getByText("Decompiler Parameter ID")).toBeTruthy();
    expect(within(list).getByText("Finds ASCII strings in the program.")).toBeTruthy();
    expect((screen.getByRole("checkbox", { name: "ASCII Strings" }) as HTMLInputElement).checked).toBe(true);
    expect((screen.getByRole("checkbox", { name: "Decompiler Parameter ID" }) as HTMLInputElement).checked).toBe(false);
  });

  it("utilise les classes existantes : case en uv-solid, description en t2, filtre en bg-well", () => {
    mount();
    expect(screen.getByRole("checkbox", { name: "DWARF" }).className).toContain("h-3 w-3");
    expect(screen.getByRole("checkbox", { name: "DWARF" }).className).toContain("accent-[var(--color-uv-solid)]");
    expect(screen.getByText("Reads DWARF debug sections.").className).toContain("text-t2");
    expect(screen.getByRole("searchbox", { name: "Filter analyzers" }).className).toContain("bg-well");
  });

  it("le filtre cherche dans le nom et la description, sans casse", () => {
    mount();
    const filter = screen.getByRole("searchbox", { name: "Filter analyzers" });
    fireEvent.change(filter, { target: { value: "dwarf" } });
    expect(screen.getAllByRole("listitem").map((item) => item.getAttribute("data-analyzer"))).toEqual(["DWARF"]);
    fireEvent.change(filter, { target: { value: "parameters" } });
    expect(screen.getAllByRole("listitem").map((item) => item.getAttribute("data-analyzer"))).toEqual(["Decompiler Parameter ID"]);
    fireEvent.change(filter, { target: { value: "zzz" } });
    expect(screen.getByText("No analyzer matches this filter")).toBeTruthy();
  });

  it("une case signale le changement (nom, état demandé)", () => {
    const { onToggle } = mount();
    fireEvent.click(screen.getByRole("checkbox", { name: "Decompiler Parameter ID" }));
    expect(onToggle).toHaveBeenCalledWith(ANALYZERS[1], true);
    fireEvent.click(screen.getByRole("checkbox", { name: "ASCII Strings" }));
    expect(onToggle).toHaveBeenLastCalledWith(ANALYZERS[0], false);
  });

  it("compte les analyseurs actifs puis les résultats du filtre", () => {
    mount();
    expect(document.querySelector("[data-analyzer-count]")!.textContent).toBe("2 of 3 on");
    fireEvent.change(screen.getByRole("searchbox", { name: "Filter analyzers" }), { target: { value: "ascii" } });
    expect(document.querySelector("[data-analyzer-count]")!.textContent).toBe("1 of 3");
  });

  it("désactive les cases quand `disabled`", () => {
    mount({ disabled: true });
    for (const box of screen.getAllByRole("checkbox")) expect((box as HTMLInputElement).disabled).toBe(true);
  });

  it("la liste est bornée : zone qui défile", () => {
    mount({ maxHeightClass: "max-h-[200px]" });
    const list = screen.getByRole("list", { name: "Analyzers" });
    expect(list.className).toContain("overflow-y-auto");
    expect(list.className).toContain("max-h-[200px]");
  });
});
