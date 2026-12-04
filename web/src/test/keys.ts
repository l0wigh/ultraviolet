/**
 * Frappe clavier d'un test, une fois le clavier réellement libre.
 *
 * Les vues ignorent **volontairement** les raccourcis tant qu'un champ de saisie
 * a le focus (`focusIsEditable`) : si un test précédent laisse `activeElement`
 * sur un `<input>` (même démonté), la touche part dans le vide et l'assertion
 * qui suit échoue de façon intermittente. On attend donc un état réel — aucun
 * champ actif — avant d'envoyer la touche, sans `retry` ni délai ajouté.
 */
import { fireEvent, waitFor } from "@testing-library/react";
import { expect } from "vitest";

const EDITABLE = ["input", "textarea", "select"];

export async function pressKey(key: string, init: KeyboardEventInit = {}): Promise<void> {
  await waitFor(() => {
    const active = document.activeElement as HTMLElement | null;
    const tag = active?.tagName?.toLowerCase() ?? "";
    expect(active === null || active === document.body || !EDITABLE.includes(tag)).toBe(true);
  });
  fireEvent.keyDown(window, { key, ...init });
}
