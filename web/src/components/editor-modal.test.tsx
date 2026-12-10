import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { EditorModal } from "./EditorModal";
import { InlineEditor } from "./InlineEditor";

function setup() {
  const onCancel = vi.fn();
  const onSubmit = vi.fn();
  const utils = render(
    <EditorModal label="Rename variable editor" data-global-editor="rename-global" onCancel={onCancel}>
      <InlineEditor
        variant="inline"
        action="rename"
        targetKind="var"
        targetName="var_8h"
        value="var_8h"
        onChange={() => {}}
        onSubmit={onSubmit}
        onCancel={onCancel}
      />
    </EditorModal>,
  );
  return { onCancel, onSubmit, ...utils };
}

describe("EditorModal", () => {
  it("ouvre l'éditeur rename dans un dialog modal centré", () => {
    const { container } = setup();
    const dialog = screen.getByRole("dialog", { name: "Rename variable editor" });
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(dialog.querySelector("form")).not.toBeNull();
    expect(screen.getByRole("textbox", { name: "New name" })).toBeTruthy();
    const overlay = container.firstElementChild as HTMLElement;
    expect(overlay.className).toContain("fixed inset-0 z-50 flex items-center justify-center bg-black/50");
    expect(overlay.getAttribute("data-global-editor")).toBe("rename-global");
  });

  it("un clic sur le fond appelle onCancel", () => {
    const { container, onCancel } = setup();
    fireEvent.click(container.firstElementChild as HTMLElement);
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it("un clic dans la card n'annule pas", () => {
    const { onCancel } = setup();
    fireEvent.mouseDown(screen.getByRole("textbox", { name: "New name" }));
    fireEvent.click(screen.getByRole("textbox", { name: "New name" }));
    fireEvent.click(screen.getByRole("dialog"));
    expect(onCancel).not.toHaveBeenCalled();
  });

  it("une sélection qui commence dans le champ et finit sur le fond n'annule pas", () => {
    const { container, onCancel } = setup();
    fireEvent.mouseDown(screen.getByRole("textbox", { name: "New name" }));
    fireEvent.click(container.firstElementChild as HTMLElement);
    expect(onCancel).not.toHaveBeenCalled();
  });

  it("Échap annule une seule fois, depuis le champ comme hors du champ", () => {
    const { onCancel } = setup();
    fireEvent.keyDown(screen.getByRole("textbox", { name: "New name" }), { key: "Escape" });
    expect(onCancel).toHaveBeenCalledTimes(1);
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledTimes(2);
  });
});
