/** Éditeur de script (G12) : calque coloré aligné sur un textarea transparent, gouttière, Ctrl+S, lecture seule. */
import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { EDITOR_ROW_PX, ScriptEditor } from "./ScriptEditor";

const SOURCE = '//@category User\nimport ghidra.app.script.GhidraScript;\npublic class A {\n  int n = 0x1F; String s = "x";\n}\n';

describe("ScriptEditor", () => {
  it("colore avec les jetons existants du C (data-token c.*)", () => {
    const { container } = render(<ScriptEditor value={SOURCE} />);
    const layer = container.querySelector("pre.ptml-tokens");
    expect(layer).toBeTruthy();
    expect(layer!.textContent!.replace(/ $/, "")).toBe(SOURCE);
    expect(layer!.querySelector('[data-token="c.keyword"]')?.textContent).toBe("import");
    expect(layer!.querySelector('[data-token="c.comment"]')?.textContent).toBe("//@category User");
    expect(layer!.querySelector('[data-token="c.string_literal"]')?.textContent).toBe('"x"');
  });

  it("la gouttière compte une ligne par ligne du source, hauteur de ligne constante de 20 px", () => {
    const { container } = render(<ScriptEditor value={SOURCE} />);
    const gutter = container.querySelector("[data-editor-gutter]") as HTMLElement;
    expect(gutter.textContent).toBe("1\n2\n3\n4\n5\n6");
    expect(EDITOR_ROW_PX).toBe(20);
    expect(gutter.style.lineHeight).toBe("20px");
    expect((container.querySelector("textarea") as HTMLElement).style.lineHeight).toBe("20px");
    expect((container.querySelector("pre") as HTMLElement).style.lineHeight).toBe("20px");
  });

  it("le textarea est transparent mais garde un caret visible", () => {
    render(<ScriptEditor value="x" />);
    const area = screen.getByLabelText("Script source");
    expect(area.className).toContain("bg-transparent");
    expect(area.className).toContain("text-transparent");
    expect(area.className).toContain("caret-t1");
  });

  it("la saisie remonte le nouveau texte ; Ctrl+S enregistre", async () => {
    const onChange = vi.fn();
    const onSave = vi.fn();
    render(<ScriptEditor value="" onChange={onChange} onSave={onSave} />);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Script source"), "a");
    expect(onChange).toHaveBeenCalledWith("a");
    fireEvent.keyDown(screen.getByLabelText("Script source"), { key: "s", ctrlKey: true });
    expect(onSave).toHaveBeenCalledTimes(1);
  });

  it("en lecture seule : pas d'édition, pas d'enregistrement", async () => {
    const onChange = vi.fn();
    const onSave = vi.fn();
    render(<ScriptEditor value="abc" readOnly onChange={onChange} onSave={onSave} />);
    const area = screen.getByLabelText("Script source") as HTMLTextAreaElement;
    expect(area.readOnly).toBe(true);
    await userEvent.setup().type(area, "z");
    fireEvent.keyDown(area, { key: "s", ctrlKey: true });
    expect(onChange).not.toHaveBeenCalled();
    expect(onSave).not.toHaveBeenCalled();
  });
});
