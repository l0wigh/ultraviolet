// Éditeur de label G9 : « Label Editor », `Save label`, `Delete`.
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { LabelEditor } from "./LabelEditor";

describe("LabelEditor", () => {
  it("création : pas de Delete, Save label écrit `create-name`", async () => {
    const apply = vi.fn().mockResolvedValue(undefined);
    const onSaved = vi.fn();
    render(<LabelEditor address="0x401000" apply={apply} onSaved={onSaved} onCancel={() => {}} />);
    expect(screen.getByRole("dialog", { name: "Label Editor" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
    fireEvent.change(screen.getByRole("textbox", { name: "Label name" }), { target: { value: "loop_top" } });
    fireEvent.click(screen.getByRole("button", { name: "Save label" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith("create-name", "loop_top"));
    expect(apply).toHaveBeenCalledWith("create-name", "0x401000", "loop_top");
  });

  it("label existant : Delete écrit `delete-name`", async () => {
    const apply = vi.fn().mockResolvedValue(undefined);
    const onSaved = vi.fn();
    render(<LabelEditor address="0x401000" name="loop_top" apply={apply} onSaved={onSaved} onCancel={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith("delete-name", expect.anything()));
    expect(apply.mock.calls[0]?.[0]).toBe("delete-name");
  });

  it("une erreur du service s'affiche sans fermer", async () => {
    const onSaved = vi.fn();
    render(<LabelEditor address="0x401000" apply={vi.fn().mockRejectedValue(new Error("Name already used"))} onSaved={onSaved} onCancel={() => {}} />);
    fireEvent.change(screen.getByRole("textbox", { name: "Label name" }), { target: { value: "dup" } });
    fireEvent.click(screen.getByRole("button", { name: "Save label" }));
    expect((await screen.findByText("Name already used"))).toBeTruthy();
    expect(onSaved).not.toHaveBeenCalled();
  });
});
