// Éditeur de commentaire G9 : sélecteur EOL | Pre | Post | Plate | Repeatable, clavier 1–5 / ←→, écriture par le client.
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { CommentEditor } from "./CommentEditor";

function setup(props: Partial<React.ComponentProps<typeof CommentEditor>> = {}) {
  const save = vi.fn().mockResolvedValue(undefined);
  const onSaved = vi.fn();
  const onCancel = vi.fn();
  render(<CommentEditor address="0x401000" save={save} onSaved={onSaved} onCancel={onCancel} {...props} />);
  return { save, onSaved, onCancel };
}

const pressed = () =>
  screen
    .getAllByRole("button", { pressed: true })
    .map((button) => button.textContent)
    .join();

describe("CommentEditor", () => {
  it("propose les cinq types, EOL d'abord", () => {
    setup();
    for (const label of ["EOL", "Pre", "Post", "Plate", "Repeatable"]) expect(screen.getByRole("button", { name: new RegExp(label) })).toBeTruthy();
    expect(pressed()).toBe("EOL");
    expect(screen.getByRole("dialog", { name: "Edit Comment" })).toBeTruthy();
  });

  it("touches 1–5 et ←→ changent de type", () => {
    setup();
    const group = document.querySelector("[data-comment-kinds]") as HTMLElement;
    fireEvent.keyDown(group, { key: "4" });
    expect(pressed()).toBe("Plate");
    fireEvent.keyDown(group, { key: "ArrowRight" });
    expect(pressed()).toBe("Repeatable");
    fireEvent.keyDown(group, { key: "ArrowLeft" });
    fireEvent.keyDown(group, { key: "ArrowLeft" });
    expect(pressed()).toBe("Post");
    fireEvent.keyDown(group, { key: "1" });
    expect(pressed()).toBe("EOL");
  });

  it("préremplit chaque type et garde ce qui a été tapé en changeant de type", () => {
    setup({ comments: { pre: "avant" } });
    const field = screen.getByRole("textbox", { name: "Comment" }) as HTMLTextAreaElement;
    fireEvent.change(field, { target: { value: "fin" } });
    fireEvent.click(screen.getByRole("button", { name: /Pre/ }));
    expect(field.value).toBe("avant");
    fireEvent.click(screen.getByRole("button", { name: /EOL/ }));
    expect(field.value).toBe("fin");
  });

  it("Save écrit le type choisi puis rend la main", async () => {
    const { save, onSaved } = setup();
    fireEvent.click(screen.getByRole("button", { name: /Plate/ }));
    fireEvent.change(screen.getByRole("textbox", { name: "Comment" }), { target: { value: "un\ndeux" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith("plate", "un\ndeux"));
    expect(save).toHaveBeenCalledWith("0x401000", "plate", "un\ndeux");
  });

  it("une erreur du service reste affichée et garde l'éditeur ouvert", async () => {
    const { onSaved } = setup({ save: vi.fn().mockRejectedValue(new Error("boom")) });
    fireEvent.change(screen.getByRole("textbox", { name: "Comment" }), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("alert")).textContent).toBe("boom");
    expect(onSaved).not.toHaveBeenCalled();
  });

  it("Esc et Cancel ferment", () => {
    const { onCancel } = setup();
    fireEvent.keyDown(screen.getByRole("textbox", { name: "Comment" }), { key: "Escape" });
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onCancel).toHaveBeenCalledTimes(2);
  });
});
