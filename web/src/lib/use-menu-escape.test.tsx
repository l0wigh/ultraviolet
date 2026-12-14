/** Échap ferme un menu contextuel ouvert sans traverser jusqu'aux raccourcis de la vue (reliquat G7). */
import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { expect, it, vi } from "vitest";
import { useMenuEscape } from "./use-menu-escape";

function Harness({ onKey, restore }: { onKey: (event: KeyboardEvent) => void; restore: () => void }) {
  const [open, setOpen] = useState(true);
  useMenuEscape(open, () => setOpen(false), restore);
  // écouteur « de la vue » : doit rester muet tant qu'un menu est ouvert
  window.addEventListener("keydown", onKey, { once: true });
  return open ? <div role="menu" aria-label="Edit" /> : <p>closed</p>;
}

it("Échap ferme le menu, restitue le focus et n'atteint pas l'écouteur de la vue", () => {
  const view = vi.fn();
  const restore = vi.fn();
  render(<Harness onKey={view} restore={restore} />);
  expect(screen.getByRole("menu")).toBeTruthy();
  fireEvent.keyDown(window, { key: "Escape" });
  expect(screen.queryByRole("menu")).toBeNull();
  expect(restore).toHaveBeenCalledTimes(1);
  expect(view).not.toHaveBeenCalled();
});

it("Échap depuis un élément du menu le ferme aussi", () => {
  render(<Harness onKey={() => undefined} restore={() => undefined} />);
  fireEvent.keyDown(screen.getByRole("menu"), { key: "Escape" });
  expect(screen.queryByRole("menu")).toBeNull();
});

it("une autre touche, ou aucun menu ouvert, ne fait rien", () => {
  const close = vi.fn();
  function Probe({ open }: { open: boolean }) {
    useMenuEscape(open, close);
    return null;
  }
  const view = render(<Probe open />);
  fireEvent.keyDown(window, { key: "a" });
  expect(close).not.toHaveBeenCalled();
  view.rerender(<Probe open={false} />);
  fireEvent.keyDown(window, { key: "Escape" });
  expect(close).not.toHaveBeenCalled();
});
