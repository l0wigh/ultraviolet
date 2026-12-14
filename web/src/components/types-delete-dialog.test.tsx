/** Dialogue de suppression d'un type utilisé (SPEC § 2, « Suppression type utilisé »). */
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { TypeDeleteDialog, describeUsages } from "./TypeDeleteDialog";
import type { TypeUsage } from "../api/ghidra-types";

const usages: TypeUsage[] = [
  { address: "0x401136", function: "main", kind: "local" },
  { address: "0x401200", function: "parse", kind: "param" },
  { address: null, function: null, kind: "field", owner: "/auto/outer_t" },
  { address: "0x404000", function: null, kind: "global" },
];

describe("TypeDeleteDialog", () => {
  it("affiche le titre, l'avertissement avec le nombre d'usages et la liste", () => {
    render(<TypeDeleteDialog name="ctx_t" usageCount={4} usages={usages} onCancel={() => {}} onConfirm={() => {}} />);
    expect(screen.getByRole("alertdialog", { name: "Delete ctx_t?" })).toBeTruthy();
    const warning = screen.getByRole("alert").textContent ?? "";
    expect(warning).toContain("Referenced in 4 places (");
    expect(warning).toContain("main (local)");
    expect(warning).toContain("parse (param)");
    expect(warning).toContain("Deleting it reverts those to undefined *.");
  });

  it("limite la liste à 3 usages et indique le reste", () => {
    expect(describeUsages(usages, 4)).toBe("main (local), parse (param), outer_t field, +1 more");
    expect(describeUsages([], 5)).toBe("");
  });

  it("Cancel et Delete anyway appellent leurs rappels ; Échap annule", () => {
    const onCancel = vi.fn();
    const onConfirm = vi.fn();
    render(<TypeDeleteDialog name="ctx_t" usageCount={1} usages={usages.slice(0, 1)} onCancel={onCancel} onConfirm={onConfirm} />);
    expect(screen.getByRole("alert").textContent).toContain("Referenced in 1 place (main (local))");
    fireEvent.click(screen.getByRole("button", { name: "Delete anyway" }));
    expect(onConfirm).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledTimes(2);
  });

  it("montre l'échec de la suppression forcée et désactive pendant l'attente", () => {
    const { rerender } = render(
      <TypeDeleteDialog name="ctx_t" usageCount={1} usages={[]} failure="boom" onCancel={() => {}} onConfirm={() => {}} />,
    );
    expect(screen.getByText("boom")).toBeTruthy();
    rerender(<TypeDeleteDialog name="ctx_t" usageCount={1} usages={[]} busy onCancel={() => {}} onConfirm={() => {}} />);
    expect((screen.getByRole("button", { name: "Deleting…" }) as HTMLButtonElement).disabled).toBe(true);
  });
});
