// Popover des références G9 : auto / manual, suppression, ajout (adresse ou symbole), erreurs.
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { Reference } from "../api/ghidra-symbols";
import { ReferencePopover, invalidAddressMessage } from "./ReferencePopover";

const AUTO: Reference = { from: "0x401000", to: "0x402000", type: "data", operandIndex: 0, source: "auto" };
const MANUAL: Reference = { from: "0x401000", to: "0x403000", type: "call", operandIndex: 1, source: "manual" };

function setup(props: Partial<React.ComponentProps<typeof ReferencePopover>> = {}) {
  const add = vi.fn().mockImplementation(async (reference) => ({ ...reference, source: "manual" }));
  const remove = vi.fn().mockResolvedValue(undefined);
  const onClose = vi.fn();
  const onChanged = vi.fn();
  render(<ReferencePopover address="0x401000" references={[AUTO, MANUAL]} add={add} remove={remove} onClose={onClose} onChanged={onChanged} {...props} />);
  return { add, remove, onClose, onChanged };
}

describe("ReferencePopover", () => {
  it("distingue auto (text-mint) et manual (text-iris-soft, border-uv-solid) ; seule la manuelle a un ×", () => {
    setup();
    const items = screen.getAllByRole("listitem");
    expect(items[0]?.className).toContain("border-border");
    expect(items[0]?.querySelector("[data-reference-source=auto]")?.className).toBe("text-mint");
    expect(items[1]?.className).toContain("border-uv-solid");
    expect(items[1]?.querySelector("[data-reference-source=manual]")?.className).toBe("text-iris-soft");
    expect(screen.getAllByRole("button", { name: /Remove reference/ })).toHaveLength(1);
  });

  it("état vide quand il n'y a aucune référence manuelle", () => {
    setup({ references: [AUTO] });
    expect(screen.getByText("No manual references on this operand.")).toBeTruthy();
  });

  it("× supprime la référence manuelle", async () => {
    const { remove, onChanged } = setup();
    fireEvent.click(screen.getByRole("button", { name: "Remove reference to 0x403000" }));
    await waitFor(() => expect(onChanged).toHaveBeenCalledWith(expect.objectContaining({ kind: "removed" })));
    expect(remove).toHaveBeenCalledWith(MANUAL);
    expect(screen.queryByText(/0x403000/)).toBeNull();
  });

  it("Add : adresse hexadécimale, type data par défaut, opérande 0", async () => {
    const { add, onChanged } = setup({ references: [] });
    fireEvent.change(screen.getByRole("textbox", { name: "Target address or symbol" }), { target: { value: "0x404000" } });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
    expect(add).toHaveBeenCalledWith({ from: "0x401000", to: "0x404000", type: "data", operandIndex: 0 });
    expect(screen.getByText(/data → 0x404000/)).toBeTruthy();
  });

  it("Add : un symbole est résolu en adresse", async () => {
    const resolve = vi.fn().mockResolvedValue("0x405000");
    const { add } = setup({ references: [], resolve });
    const field = screen.getByRole("textbox", { name: "Target address or symbol" });
    fireEvent.change(field, { target: { value: "main" } });
    fireEvent.keyDown(field, { key: "Enter" });
    await waitFor(() => expect(add).toHaveBeenCalled());
    expect(resolve).toHaveBeenCalledWith("main");
    expect(add.mock.calls[0]?.[0]).toMatchObject({ to: "0x405000" });
  });

  it("symbole inconnu : message exact et rien n'est écrit", async () => {
    const { add } = setup({ references: [], resolve: vi.fn().mockResolvedValue(null) });
    fireEvent.change(screen.getByRole("textbox", { name: "Target address or symbol" }), { target: { value: "zzz" } });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect((await screen.findByRole("alert")).textContent).toBe('Invalid address "zzz": expected hex address or known symbol.');
    expect(invalidAddressMessage("zzz")).toBe('Invalid address "zzz": expected hex address or known symbol.');
    expect(add).not.toHaveBeenCalled();
  });

  it("une erreur du service s'affiche", async () => {
    setup({ references: [], add: vi.fn().mockRejectedValue(new Error("Reference already exists")) });
    fireEvent.change(screen.getByRole("textbox", { name: "Target address or symbol" }), { target: { value: "0x1" } });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Reference already exists");
  });

  it("Esc ferme", () => {
    const { onClose } = setup();
    fireEvent.keyDown(screen.getByRole("dialog", { name: "References" }), { key: "Escape" });
    expect(onClose).toHaveBeenCalled();
  });
});
