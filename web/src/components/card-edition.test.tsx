import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { InlineEditor } from "./InlineEditor";
import { editorTargetKind, editorTitle } from "../lib/editor-target";

function setup(props: Partial<React.ComponentProps<typeof InlineEditor>> = {}) {
  const onSubmit = vi.fn();
  const onCancel = vi.fn();
  const utils = render(
    <InlineEditor
      variant="inline"
      action="rename"
      value="x"
      onChange={() => {}}
      onSubmit={onSubmit}
      onCancel={onCancel}
      {...props}
    />,
  );
  return { onSubmit, onCancel, ...utils };
}

describe("card d'édition", () => {
  it.each([
    ["rename", "var", "Rename variable"],
    ["rename", "fn", "Rename function"],
    ["retype", "var", "New type"],
    ["comment", "var", "Comment"],
  ] as const)("titre %s/%s", (action, targetKind, title) => {
    setup({ action, targetKind });
    expect(screen.getAllByText(title).length).toBeGreaterThan(0);
  });

  it("le badge de cible garde le nom et ses « _ »", () => {
    const { container } = setup({ targetKind: "global", targetName: "g_http_parser_ctx_table" });
    const badge = container.querySelector("[data-target-badge]");
    expect(badge?.textContent).toContain("global");
    expect(badge?.textContent).toContain("g_http_parser_ctx_table");
  });

  it("Enter enregistre, Esc annule", () => {
    const { onSubmit, onCancel } = setup({ targetKind: "var", targetName: "local_18" });
    const field = screen.getByLabelText(/./, { selector: "input" });
    fireEvent.keyDown(field, { key: "Enter" });
    expect(onSubmit).toHaveBeenCalledTimes(1);
    fireEvent.keyDown(field, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it("Ctrl+Enter enregistre un commentaire", () => {
    const { onSubmit } = setup({ action: "comment", value: "note" });
    const field = screen.getByRole("textbox");
    expect(field.tagName).toBe("TEXTAREA");
    fireEvent.keyDown(field, { key: "Enter" });
    expect(onSubmit).not.toHaveBeenCalled();
    fireEvent.keyDown(field, { key: "Enter", ctrlKey: true });
    expect(onSubmit).toHaveBeenCalledTimes(1);
  });

  it("l'erreur du service apparaît dans l'encart", () => {
    setup({ error: "unknown type foo" });
    expect(screen.getByRole("alert").textContent).toContain("unknown type foo");
    expect(screen.getByRole("textbox").getAttribute("aria-invalid")).toBe("true");
  });

  it("largeur bornée en ligne et en popover", () => {
    const a = setup();
    expect(a.container.querySelector("form")?.className).toContain("max-w-[440px]");
    a.unmount();
    const b = setup({ variant: "popover", x: 10, y: 10 });
    expect(b.container.querySelector("form")?.className).toContain("w-[360px]");
  });

  it("déduit le genre de la cible", () => {
    expect(editorTargetKind("/function/0x10")).toBe("fn");
    expect(editorTargetKind("/global/0x10")).toBe("global");
    expect(editorTargetKind("/variable/x")).toBe("var");
    // locale / paramètre d'une fonction : une variable, pas « fn »
    expect(editorTargetKind("/function/0x1000/local/var_4")).toBe("var");
    expect(editorTargetKind("/function/0x1000:Code_x86_64/param/0")).toBe("var");
    expect(editorTitle("rename", editorTargetKind("/function/0x1000/local/var_4"))).toBe("Rename variable");
    expect(editorTitle("rename", editorTargetKind("/function/0x1000/param/1"))).toBe("Rename variable");
    // inchangés
    expect(editorTargetKind("/function/0x1000:Code_x86_64")).toBe("fn");
    expect(editorTargetKind("/dynamic-function/0x10")).toBe("fn");
    expect(editorTitle("rename", editorTargetKind("/function/0x10"))).toBe("Rename function");
    expect(editorTargetKind("/struct-field/a/b")).toBe("field");
    expect(editorTargetKind("/type/foo")).toBe("type");
    expect(editorTargetKind("/address/0x10")).toBe("addr");
  });
});
