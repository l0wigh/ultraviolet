/**
 * G8 : menu « Convert constant » d'un projet Ghidra — conversions persistantes (equate côté
 * service), `Enum…` et `Set equate…`. Le menu Rizin (`number-format.test.tsx`) ne change pas.
 */
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NumberFormatMenu, type PersistentConstantActions } from "./NumberFormatMenu";
import { parseLiteral } from "../lib/number";

afterEach(cleanup);

function actions(overrides: Partial<PersistentConstantActions> = {}): PersistentConstantActions {
  return {
    convert: vi.fn(async () => {}),
    equate: vi.fn(async () => {}),
    loadEnumTypes: vi.fn(async () => ["Color", "Mode"]),
    ...overrides,
  };
}

function mount(persistent: PersistentConstantActions, text = "0x10", onClose = vi.fn(), onPick = vi.fn()) {
  render(
    <NumberFormatMenu
      literal={parseLiteral(text)!}
      current={null}
      x={10}
      y={20}
      persistent={persistent}
      onPick={onPick}
      onClose={onClose}
    />,
  );
  return { onClose, onPick };
}

describe("menu Convert constant (Ghidra)", () => {
  it("titre en casse normale, formats de la SPEC, sans nom interne", () => {
    mount(actions());
    const menu = screen.getByRole("menu", { name: "Convert constant" });
    const labels = within(menu)
      .getAllByRole("menuitem")
      .map((item) => item.querySelector("span")?.textContent);
    expect(labels).toEqual(["Hexadecimal", "Decimal", "Octal", "Binary", "Enum…", "Default", "Set equate…"]);
    expect(within(menu).getByText("Convert constant").className).not.toMatch(/uppercase|tracking/);
    expect(menu.textContent).not.toMatch(/EquateTable|session|epoch|\[/i);
    // le pied des autres bases reste
    expect(screen.getByText("0x10 · 16 · 0b10000")).toBeTruthy();
  });

  it("Char n'est offert que pour un caractère imprimable", () => {
    mount(actions(), "0x41");
    expect(screen.getByRole("menuitem", { name: /^Char/ })).toBeTruthy();
    cleanup();
    mount(actions(), "0x10");
    expect(screen.queryByRole("menuitem", { name: /^Char/ })).toBeNull();
  });

  it("chaque format appelle convert avec la valeur du contrat, puis ferme", async () => {
    const cases: Array<[string, string, string]> = [
      ["Hexadecimal", "hex", "0x41"],
      ["Decimal", "dec", "0x41"],
      ["Octal", "oct", "0x41"],
      ["Binary", "bin", "0x41"],
      ["Char", "char", "0x41"],
      ["Default", "default", "0x41"],
    ];
    for (const [label, value, text] of cases) {
      const persistent = actions();
      const { onClose, onPick } = mount(persistent, text);
      fireEvent.click(screen.getByRole("menuitem", { name: new RegExp(`^${label}`) }));
      await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
      expect(persistent.convert).toHaveBeenCalledWith(value);
      expect(onPick).not.toHaveBeenCalled(); // pas d'affichage local : le C est rechargé
      cleanup();
    }
  });

  it("une erreur du service reste dans le menu (role alert) et le menu reste ouvert", async () => {
    const persistent = actions({ convert: vi.fn(async () => { throw new Error("No scalar operand at this address."); }) });
    const { onClose } = mount(persistent);
    fireEvent.click(screen.getByRole("menuitem", { name: /^Hexadecimal/ }));
    expect((await screen.findByRole("alert")).textContent).toBe("No scalar operand at this address.");
    expect(onClose).not.toHaveBeenCalled();
  });

  it("navigation clavier : flèches puis Entrée convertissent", async () => {
    const persistent = actions();
    const { onClose } = mount(persistent);
    fireEvent.keyDown(document, { key: "ArrowDown" });
    fireEvent.keyDown(document, { key: "Enter" });
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(persistent.convert).toHaveBeenCalledWith("dec");
  });

  it("Enum… liste les énumérations du gestionnaire de types et convertit en enum:<type>", async () => {
    const persistent = actions();
    const { onClose } = mount(persistent);
    fireEvent.click(screen.getByRole("menuitem", { name: "Enum…" }));
    expect(persistent.loadEnumTypes).toHaveBeenCalledTimes(1);
    const list = await screen.findByRole("listbox", { name: "Enumeration type" });
    expect(within(list).getAllByRole("option").map((option) => option.textContent)).toEqual(["Color", "Mode"]);
    fireEvent.click(within(list).getByRole("option", { name: "Mode" }));
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
    expect(persistent.convert).toHaveBeenCalledWith("enum:Mode");
  });

  it("Enum… sans énumération : message, rien n'est envoyé", async () => {
    const persistent = actions({ loadEnumTypes: vi.fn(async () => []) });
    mount(persistent);
    fireEvent.click(screen.getByRole("menuitem", { name: "Enum…" }));
    expect(await screen.findByText("No enumeration types in this project.")).toBeTruthy();
    expect(persistent.convert).not.toHaveBeenCalled();
  });

  it("Enum… : une énumération sans cette valeur affiche l'erreur du service", async () => {
    const persistent = actions({ convert: vi.fn(async () => { throw new Error("Color has no value 16."); }) });
    const { onClose } = mount(persistent);
    fireEvent.click(screen.getByRole("menuitem", { name: "Enum…" }));
    fireEvent.click(await screen.findByRole("option", { name: "Color" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Color has no value 16.");
    expect(onClose).not.toHaveBeenCalled();
  });

  it("Set equate… : popover (champ, Cancel, Save), Save appelle equate puis ferme", async () => {
    const persistent = actions();
    const { onClose } = mount(persistent);
    const user = userEvent.setup();
    await user.click(screen.getByRole("menuitem", { name: "Set equate…" }));
    const field = screen.getByRole("textbox", { name: "Equate symbol name" }) as HTMLInputElement;
    const save = screen.getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(screen.getByRole("button", { name: "Cancel" })).toBeTruthy();
    expect(save.disabled).toBe(true); // nom vide : rien à poser
    await user.type(field, "PKT_HEADER_LEN");
    expect(save.disabled).toBe(false);
    await user.click(save);
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
    expect(persistent.equate).toHaveBeenCalledWith("PKT_HEADER_LEN");
  });

  it("Set equate… : Entrée enregistre, Échap annule le popover puis le menu", async () => {
    const persistent = actions();
    const { onClose } = mount(persistent);
    const user = userEvent.setup();
    await user.click(screen.getByRole("menuitem", { name: "Set equate…" }));
    await user.type(screen.getByRole("textbox", { name: "Equate symbol name" }), "A_B{Enter}");
    await waitFor(() => expect(persistent.equate).toHaveBeenCalledWith("A_B"));
    cleanup();
    const second = actions();
    const again = mount(second);
    await user.click(screen.getByRole("menuitem", { name: "Set equate…" }));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("textbox", { name: "Equate symbol name" })).toBeNull();
    expect(again.onClose).not.toHaveBeenCalled(); // un seul Échap : le popover seulement
    await user.keyboard("{Escape}");
    expect(again.onClose).toHaveBeenCalledTimes(1);
    expect(second.equate).not.toHaveBeenCalled();
    void onClose;
  });

  it("Set equate… : une erreur (nom invalide, conflit) s'affiche, champ en erreur, popover ouvert", async () => {
    const persistent = actions({ equate: vi.fn(async () => { throw new Error("Not a valid equate name."); }) });
    const { onClose } = mount(persistent);
    const user = userEvent.setup();
    await user.click(screen.getByRole("menuitem", { name: "Set equate…" }));
    const field = screen.getByRole("textbox", { name: "Equate symbol name" });
    await user.type(field, "1bad{Enter}");
    expect((await screen.findByRole("alert")).textContent).toBe("Not a valid equate name.");
    expect(field.className).toContain("border-danger-line");
    expect(onClose).not.toHaveBeenCalled();
  });

  it("sans `persistent` : menu Rizin inchangé (Number format, Character, pas d'Octal ni d'equate)", () => {
    render(
      <NumberFormatMenu literal={parseLiteral("0x41")!} current={null} x={0} y={0} onPick={() => {}} onClose={() => {}} />,
    );
    expect(screen.getByRole("menu", { name: "Number format" })).toBeTruthy();
    expect(screen.getByText("Character")).toBeTruthy();
    for (const label of ["Octal", "Enum…", "Set equate…"]) expect(screen.queryByText(label)).toBeNull();
  });
});
