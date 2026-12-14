/**
 * G8 : tiroir « Decompiler options » de l'îlot `Decompiled C` (Ghidra).
 * Contrat : `docs/CONTRACT-decompiler-advanced.md` § 2.1, textes : SPEC § 4.
 */
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DECOMPILER_CHANGED_EVENT, type DecompilerOptions, type DecompilerOptionsBody } from "../api/ghidra-decompiler";
import { DecompilerOptionsDrawer, DecompilerOptionsToggle } from "./DecompilerOptionsDrawer";
import { installFetch, type Handler } from "./types-struct-fetch";

const DEFAULTS: DecompilerOptions = {
  simplification: "decompile",
  showCasts: true,
  eliminateUnreachable: true,
  respectReadonly: false,
  maxInstructions: 100000,
  commentStyle: "cpp",
};
const LIMITS = { maxInstructions: { min: 1, max: 10_000_000 } };

let restore: (() => void) | null = null;
afterEach(() => {
  cleanup();
  restore?.();
  restore = null;
});

/** Service d'options en mémoire : `PUT` applique, `{reset:true}` revient aux défauts. */
function optionsService(initial: Partial<DecompilerOptions> = {}, failWith?: { status: number; code: string; message: string }) {
  const state = { options: { ...DEFAULTS, ...initial } };
  const body = (): DecompilerOptionsBody => ({ options: state.options, defaults: DEFAULTS, limits: LIMITS });
  const handler: Handler = (call) => {
    if (!call.url.startsWith("/api/uv/decompiler/options")) return undefined;
    if (call.method === "GET") return { body: body() };
    if (call.method === "PUT") {
      if (failWith) return { status: failWith.status, body: { error: { code: failWith.code, message: failWith.message } } };
      const payload = call.body as { options?: Partial<DecompilerOptions>; reset?: boolean };
      state.options = payload.reset ? { ...DEFAULTS } : { ...state.options, ...payload.options };
      return { body: body() };
    }
    return undefined;
  };
  return { state, handler };
}

function boot(initial: Partial<DecompilerOptions> = {}, failWith?: { status: number; code: string; message: string }) {
  const service = optionsService(initial, failWith);
  const mock = installFetch(service.handler);
  restore = mock.restore;
  return { ...service, calls: mock.calls };
}

const puts = (calls: { method: string; url: string; body: unknown }[]) => calls.filter((call) => call.method === "PUT");
const MODIFIED = "Modified — applying options will re-decompile this function.";
const APPLIED = "Applied — function re-decompiled.";

async function mount(onApplied = vi.fn()) {
  const view = render(<DecompilerOptionsDrawer onApplied={onApplied} />);
  await screen.findByRole("combobox", { name: "Simplification" });
  return { onApplied, ...view };
}

describe("DecompilerOptionsDrawer — rendu", () => {
  it("lit GET /api/uv/decompiler/options et montre les six réglages, sans mention ni bouton d'action", async () => {
    const { calls } = boot({ maxInstructions: 5000, commentStyle: "c", respectReadonly: true, showCasts: false });
    await mount();
    expect(calls.map((call) => `${call.method} ${call.url}`)).toEqual(["GET /api/uv/decompiler/options"]);
    expect(screen.getByRole("combobox", { name: "Simplification" }).textContent).toContain("decompile");
    expect((screen.getByRole("spinbutton", { name: "Max instructions" }) as HTMLInputElement).value).toBe("5000");
    expect((screen.getByRole("checkbox", { name: "Show casts" }) as HTMLInputElement).checked).toBe(false);
    expect((screen.getByRole("checkbox", { name: "Eliminate unreachable" }) as HTMLInputElement).checked).toBe(true);
    expect((screen.getByRole("checkbox", { name: "Respect readonly" }) as HTMLInputElement).checked).toBe(true);
    const comment = screen.getByRole("group", { name: "Comment style" });
    expect(within(comment).getByRole("button", { name: "C /* */" }).getAttribute("aria-pressed")).toBe("true");
    expect(within(comment).getByRole("button", { name: "C++ //" }).getAttribute("aria-pressed")).toBe("false");
    expect(screen.queryByText(MODIFIED)).toBeNull();
    for (const name of ["Apply", "Cancel"]) expect(screen.queryByRole("button", { name })).toBeNull();
  });

  it("la liste de simplification propose les cinq passes et marque la valeur courante", async () => {
    boot();
    await mount();
    const trigger = screen.getByRole("combobox", { name: "Simplification" });
    expect(trigger.tagName).toBe("BUTTON"); // menu de l'app, pas de <select> natif
    await userEvent.setup().click(trigger);
    const options = within(screen.getByRole("listbox", { name: "Simplification" })).getAllByRole("option");
    expect(options.map((option) => option.textContent?.replace("✓", ""))).toEqual(["decompile", "normalize", "register", "param-id", "firstpass"]);
    expect(options[0]!.getAttribute("aria-selected")).toBe("true");
  });

  it("les cases à cocher portent la classe de l'app (pas le bleu du navigateur)", async () => {
    boot();
    await mount();
    for (const name of ["Show casts", "Eliminate unreachable", "Respect readonly"]) {
      const box = screen.getByRole("checkbox", { name });
      expect(box.className).toContain("h-3 w-3 accent-[var(--color-uv-solid)]");
    }
  });

  it("aucun titre en majuscules espacées, aucun nom interne", async () => {
    boot();
    const { container } = await mount();
    expect(container.innerHTML).not.toMatch(/uppercase|tracking-wide/);
    expect(container.textContent).not.toMatch(/EquateTable|session|epoch|\[/i);
  });

  it("une erreur de lecture est affichée", async () => {
    restore = installFetch(() => ({ status: 409, body: { error: { code: "no-active-project", message: "No project is open." } } })).restore;
    render(<DecompilerOptionsDrawer onApplied={() => {}} />);
    expect((await screen.findByRole("alert")).textContent).toBe("No project is open.");
  });
});

describe("DecompilerOptionsDrawer — modification, Apply, Cancel, Reset", () => {
  it("au premier changement : mention en text-amber et boutons Reset / Cancel / Apply", async () => {
    boot();
    await mount();
    fireEvent.click(screen.getByRole("checkbox", { name: "Respect readonly" }));
    const note = screen.getByText(MODIFIED);
    expect(note.className).toContain("text-amber");
    for (const name of ["Reset", "Cancel", "Apply"]) expect(screen.getByRole("button", { name })).toBeTruthy();
  });

  it("Apply : PUT des seuls réglages modifiés, mention « Applied », événement de rechargement du C", async () => {
    const { calls, state } = boot();
    const { onApplied } = await mount();
    const changed = vi.fn();
    window.addEventListener(DECOMPILER_CHANGED_EVENT, changed);
    try {
      const user = userEvent.setup();
      await user.click(screen.getByRole("combobox", { name: "Simplification" }));
      await user.click(within(screen.getByRole("listbox", { name: "Simplification" })).getByRole("option", { name: /normalize/ }));
      fireEvent.change(screen.getByRole("spinbutton", { name: "Max instructions" }), { target: { value: "2000" } });
      await user.click(within(screen.getByRole("group", { name: "Comment style" })).getByRole("button", { name: "C /* */" }));
      await user.click(screen.getByRole("checkbox", { name: "Show casts" }));
      await user.click(screen.getByRole("button", { name: "Apply" }));
      expect(await screen.findByText(APPLIED)).toBeTruthy();
      expect(puts(calls)).toHaveLength(1);
      expect(puts(calls)[0]!.url).toBe("/api/uv/decompiler/options");
      expect(puts(calls)[0]!.body).toEqual({
        options: { simplification: "normalize", maxInstructions: 2000, commentStyle: "c", showCasts: false },
      });
      expect(state.options.simplification).toBe("normalize");
      expect(changed).toHaveBeenCalledTimes(1);
      expect(onApplied).toHaveBeenCalledTimes(1);
      expect(screen.queryByText(MODIFIED)).toBeNull();
      expect(screen.getByText(APPLIED).className).toContain("text-t3");
      expect(screen.queryByRole("button", { name: "Apply" })).toBeNull();
    } finally {
      window.removeEventListener(DECOMPILER_CHANGED_EVENT, changed);
    }
  });

  it("une nouvelle modification après Apply remplace « Applied » par la mention", async () => {
    boot();
    await mount();
    const user = userEvent.setup();
    await user.click(screen.getByRole("checkbox", { name: "Respect readonly" }));
    await user.click(screen.getByRole("button", { name: "Apply" }));
    await screen.findByText(APPLIED);
    await user.click(screen.getByRole("checkbox", { name: "Respect readonly" }));
    expect(screen.queryByText(APPLIED)).toBeNull();
    expect(screen.getByText(MODIFIED)).toBeTruthy();
  });

  it("Cancel : revient aux valeurs du service, sans requête d'écriture", async () => {
    const { calls } = boot();
    await mount();
    const user = userEvent.setup();
    await user.click(screen.getByRole("checkbox", { name: "Eliminate unreachable" }));
    await user.click(screen.getByRole("combobox", { name: "Simplification" }));
      await user.click(within(screen.getByRole("listbox", { name: "Simplification" })).getByRole("option", { name: /firstpass/ }));
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect((screen.getByRole("checkbox", { name: "Eliminate unreachable" }) as HTMLInputElement).checked).toBe(true);
    expect(screen.getByRole("combobox", { name: "Simplification" }).textContent).toContain("decompile");
    expect(screen.queryByText(MODIFIED)).toBeNull();
    expect(puts(calls)).toHaveLength(0);
  });

  it("Reset : remplit les valeurs par défaut du service, puis Apply les envoie", async () => {
    const { calls } = boot({ simplification: "register", maxInstructions: 42, commentStyle: "c" });
    await mount();
    const user = userEvent.setup();
    // des réglages déjà modifiés : Reset est offert sans rien avoir touché
    await user.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByRole("combobox", { name: "Simplification" }).textContent).toContain("decompile");
    expect((screen.getByRole("spinbutton", { name: "Max instructions" }) as HTMLInputElement).value).toBe("100000");
    expect(screen.getByText(MODIFIED)).toBeTruthy();
    expect(puts(calls)).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Apply" }));
    await screen.findByText(APPLIED);
    expect(puts(calls)).toHaveLength(1);
    expect(puts(calls)[0]!.body).toEqual({ options: { simplification: "decompile", maxInstructions: 100000, commentStyle: "cpp" } });
  });

  it("valeur hors limites : le champ est refusé et Apply désactivé, rien n'est envoyé", async () => {
    const { calls } = boot();
    await mount();
    const field = screen.getByRole("spinbutton", { name: "Max instructions" }) as HTMLInputElement;
    fireEvent.change(field, { target: { value: "0" } });
    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect((screen.getByRole("button", { name: "Apply" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(field, { target: { value: "10000001" } });
    expect((screen.getByRole("button", { name: "Apply" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(field, { target: { value: "" } });
    expect((screen.getByRole("button", { name: "Apply" }) as HTMLButtonElement).disabled).toBe(true);
    expect(puts(calls)).toHaveLength(0);
  });

  it("400 invalid-option : le message du service est affiché, le tiroir reste modifié", async () => {
    boot({}, { status: 400, code: "invalid-option", message: "maxInstructions must be between 1 and 10000000" });
    const { onApplied } = await mount();
    const user = userEvent.setup();
    await user.click(screen.getByRole("checkbox", { name: "Show casts" }));
    await user.click(screen.getByRole("button", { name: "Apply" }));
    expect((await screen.findByRole("alert")).textContent).toBe("maxInstructions must be between 1 and 10000000");
    expect(screen.getByText(MODIFIED)).toBeTruthy();
    expect(screen.queryByText(APPLIED)).toBeNull();
    expect(onApplied).not.toHaveBeenCalled();
  });
});

describe("DecompilerOptionsToggle", () => {
  it("bouton « Decompiler options » : aria-pressed suit l'état, un clic bascule", () => {
    const onToggle = vi.fn();
    const { rerender } = render(<DecompilerOptionsToggle open={false} onToggle={onToggle} />);
    const button = screen.getByRole("button", { name: "Decompiler options" });
    expect(button.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(button);
    expect(onToggle).toHaveBeenCalledTimes(1);
    rerender(<DecompilerOptionsToggle open onToggle={onToggle} />);
    expect(screen.getByRole("button", { name: "Decompiler options" }).getAttribute("aria-pressed")).toBe("true");
  });
});
