import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { FUNCTION_CHANGED_EVENT } from "../api/ghidra-function";
import type { CapabilityGate } from "../lib/capabilities";
import { FunctionPanel } from "./FunctionPanel";
import { ENTRY, functionInfo, functionService, TARGET, type FunctionServiceState } from "./function-panel-fetch";
import { installFetch } from "./types-struct-fetch";

const ALL = ["rename", "comment", "signature", "create-function", "delete-function", "set-cc", "noreturn", "clear-noreturn", "inline", "varargs", "attributes", "frame", "edit-frame"];
const gate = (...missing: string[]): CapabilityGate => ({ can: (family, action) => family === "function" && ALL.includes(action) && !missing.includes(action) });

let restore: (() => void) | null = null;
afterEach(() => {
  cleanup();
  restore?.();
  restore = null;
});

function boot(initial: Partial<FunctionServiceState> = {}) {
  const service = functionService(initial);
  const fetchMock = installFetch(service.handler);
  restore = fetchMock.restore;
  return { calls: fetchMock.calls, state: service.state };
}

function mount(props: Partial<React.ComponentProps<typeof FunctionPanel>> = {}) {
  const onClose = vi.fn();
  const onChanged = vi.fn();
  const view = render(<FunctionPanel functionId={TARGET} functionName="main" capabilities={gate()} onClose={onClose} onChanged={onChanged} {...props} />);
  return { onClose, onChanged, ...view };
}

const edits = (calls: { method: string; url: string; body: unknown }[]) => calls.filter((call) => call.method === "POST" && call.url === "/api/uv/edits");
const frames = (calls: { method: string; url: string; body: unknown }[]) => calls.filter((call) => call.method === "POST" && call.url === `/api/uv/functions/${ENTRY}/frame`);
const ready = () => screen.findByRole("dialog", { name: "Function main" }).then(() => screen.findByRole("combobox", { name: "Calling convention" }));
const flagButton = (group: string, label: "On" | "Off") => within(screen.getByRole("group", { name: group })).getByRole("button", { name: label });

describe("FunctionPanel — rendu", () => {
  it("lit attributs et frame de l'entrée de la fonction et affiche signature, drapeaux et tableau", async () => {
    const { calls } = boot();
    mount();
    const select = await ready();
    expect(calls.map((call) => `${call.method} ${call.url}`).sort()).toEqual([`GET /api/uv/functions/${ENTRY}/attributes`, `GET /api/uv/functions/${ENTRY}/frame`]);
    expect(screen.getByText("int main(int argc, char **argv)")).toBeTruthy();
    expect(select.textContent).toContain("__cdecl");
    expect(select.tagName).toBe("BUTTON"); // menu de l'app, plus de <select> natif
    await userEvent.setup().click(select);
    const list = screen.getByRole("listbox", { name: "Calling convention" });
    const options = within(list).getAllByRole("option");
    expect(options.map((option) => option.textContent?.replace("✓", ""))).toEqual(["unknown", "default", "__cdecl", "__stdcall", "__fastcall"]);
    expect(options.filter((option) => option.getAttribute("aria-selected") === "true").map((option) => option.textContent?.replace("✓", ""))).toEqual(["__cdecl"]);
    expect(flagButton("No return", "Off").getAttribute("aria-pressed")).toBe("true");
    expect(flagButton("Inline", "Off").getAttribute("aria-pressed")).toBe("true");
    expect(flagButton("Varargs", "Off").getAttribute("aria-pressed")).toBe("true");
    for (const name of ["Offset", "Name", "Type", "Size", "Kind"]) expect(screen.getByRole("columnheader", { name })).toBeTruthy();
    const rows = screen.getAllByRole("row").filter((row) => within(row).queryAllByRole("columnheader").length === 0);
    expect(rows).toHaveLength(3);
    expect(within(rows[0]!).getByText("-0x10")).toBeTruthy();
    expect((within(rows[0]!).getByRole("textbox", { name: "Name at -0x10" }) as HTMLInputElement).value).toBe("local_10");
    expect(within(rows[0]!).getByText("local")).toBeTruthy();
    expect(within(rows[2]!).getByText("param")).toBeTruthy();
    expect(within(rows[2]!).getByText("0x8")).toBeTruthy();
  });

  it("accepte un identifiant nu `0x406920` et refléte l'état déjà positionné", async () => {
    boot({ info: functionInfo({ noReturn: true, inline: true, varArgs: true }) });
    mount({ functionId: ENTRY });
    await ready();
    expect(flagButton("No return", "On").getAttribute("aria-pressed")).toBe("true");
    expect(flagButton("Inline", "On").getAttribute("aria-pressed")).toBe("true");
    expect(flagButton("Varargs", "On").getAttribute("aria-pressed")).toBe("true");
  });

  it("une erreur de lecture est affichée en anglais", async () => {
    restore = installFetch(() => ({ status: 404, body: { error: { code: "function-not-found", message: "No function at 0x406920" } } })).restore;
    mount();
    expect((await screen.findByRole("alert")).textContent).toBe("No function at 0x406920");
  });

  it("Échap et Close ferment le panneau", async () => {
    boot();
    const { onClose } = mount();
    const dialog = await screen.findByRole("dialog");
    await ready();
    fireEvent.keyDown(dialog, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    await userEvent.setup().click(screen.getByRole("button", { name: "Close" }));
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("« Edit signature… » délègue à l'éditeur existant", async () => {
    boot();
    const onEditSignature = vi.fn();
    mount({ onEditSignature });
    await ready();
    await userEvent.setup().click(screen.getByRole("button", { name: "Edit signature…" }));
    expect(onEditSignature).toHaveBeenCalledTimes(1);
  });
});

describe("FunctionPanel — attributs", () => {
  it("changer de convention envoie set-cc, prévient le C et relit les attributs", async () => {
    const { calls } = boot();
    const listener = vi.fn();
    window.addEventListener(FUNCTION_CHANGED_EVENT, listener);
    const { onChanged } = mount();
    await ready();
    const user = userEvent.setup();
    await user.click(screen.getByRole("combobox", { name: "Calling convention" }));
    await user.click(within(screen.getByRole("listbox", { name: "Calling convention" })).getByRole("option", { name: /__fastcall/ }));
    expect(screen.queryByRole("listbox")).toBeNull();
    await waitFor(() => expect(edits(calls)).toHaveLength(1));
    expect(edits(calls)[0]!.body).toEqual({ action: "set-cc", target: TARGET, value: "__fastcall" });
    await waitFor(() => expect(screen.getByRole("combobox", { name: "Calling convention" }).textContent).toContain("__fastcall"));
    expect(listener).toHaveBeenCalledTimes(1);
    expect(onChanged).toHaveBeenCalledTimes(1);
    expect(calls.filter((call) => call.url.endsWith("/attributes"))).toHaveLength(2);
    window.removeEventListener(FUNCTION_CHANGED_EVENT, listener);
  });

  it("No return : noreturn quand il est off, clear-noreturn quand il est on", async () => {
    const { calls } = boot();
    mount();
    await ready();
    const user = userEvent.setup();
    await user.click(flagButton("No return", "On"));
    await waitFor(() => expect(flagButton("No return", "On").getAttribute("aria-pressed")).toBe("true"));
    await user.click(flagButton("No return", "Off"));
    await waitFor(() => expect(flagButton("No return", "Off").getAttribute("aria-pressed")).toBe("true"));
    expect(edits(calls).map((call) => call.body)).toEqual([
      { action: "noreturn", target: TARGET, value: "" },
      { action: "clear-noreturn", target: TARGET, value: "" },
    ]);
  });

  it("Inline et Varargs envoient true / false", async () => {
    const { calls } = boot({ info: functionInfo({ varArgs: true }) });
    mount();
    await ready();
    const user = userEvent.setup();
    await user.click(flagButton("Inline", "On"));
    await waitFor(() => expect(flagButton("Inline", "On").getAttribute("aria-pressed")).toBe("true"));
    await user.click(flagButton("Varargs", "Off"));
    await waitFor(() => expect(flagButton("Varargs", "Off").getAttribute("aria-pressed")).toBe("true"));
    expect(edits(calls).map((call) => call.body)).toEqual([
      { action: "inline", target: TARGET, value: "true" },
      { action: "varargs", target: TARGET, value: "false" },
    ]);
  });

  it("cliquer l'état déjà actif n'écrit rien", async () => {
    const { calls } = boot();
    mount();
    await ready();
    await userEvent.setup().click(flagButton("Inline", "Off"));
    expect(edits(calls)).toHaveLength(0);
  });

  it("une erreur du service s'affiche dans le panneau, sans le fermer ni prévenir le C", async () => {
    const { state } = boot();
    state.failNext = { status: 400, code: "invalid-value", message: "Unknown calling convention: __weird" };
    const listener = vi.fn();
    window.addEventListener(FUNCTION_CHANGED_EVENT, listener);
    const { onClose } = mount();
    await ready();
    await userEvent.setup().click(flagButton("Varargs", "On"));
    expect((await screen.findByRole("alert")).textContent).toBe("Unknown calling convention: __weird");
    expect(screen.getByRole("dialog")).toBeTruthy();
    expect(onClose).not.toHaveBeenCalled();
    expect(listener).not.toHaveBeenCalled();
    window.removeEventListener(FUNCTION_CHANGED_EVENT, listener);
  });

  it("menu de convention : clavier (↓ Entrée), Échap ferme le menu seul, un clic ailleurs aussi", async () => {
    const { calls } = boot();
    const { onClose } = mount();
    const combo = await ready();
    const user = userEvent.setup();
    combo.focus();
    await user.keyboard("{ArrowDown}");
    expect(combo.getAttribute("aria-expanded")).toBe("true");
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(onClose).not.toHaveBeenCalled(); // le panneau reste ouvert
    expect(document.activeElement).toBe(combo);
    await user.keyboard("{ArrowDown}{ArrowDown}{Enter}"); // __cdecl → __stdcall
    await waitFor(() => expect(edits(calls)).toHaveLength(1));
    expect(edits(calls)[0]!.body).toEqual({ action: "set-cc", target: TARGET, value: "__stdcall" });
    await user.click(combo);
    expect(screen.getByRole("listbox")).toBeTruthy();
    await user.click(document.body);
    expect(screen.queryByRole("listbox")).toBeNull();
  });

  it("la table de capacités masque convention, drapeaux et signature", async () => {
    boot();
    mount({ capabilities: gate("set-cc", "inline", "noreturn", "clear-noreturn", "signature"), onEditSignature: vi.fn() });
    await screen.findByRole("dialog", { name: "Function main" });
    await screen.findByRole("table");
    expect(screen.queryByRole("combobox", { name: "Calling convention" })).toBeNull();
    expect(screen.queryByRole("group", { name: "Inline" })).toBeNull();
    expect(screen.queryByRole("group", { name: "No return" })).toBeNull();
    expect(screen.getByRole("group", { name: "Varargs" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Edit signature…" })).toBeNull();
  });
});

describe("FunctionPanel — stack frame", () => {
  it("Entrée sur un nom enregistre (rename) et recharge le frame", async () => {
    const { calls } = boot();
    const listener = vi.fn();
    window.addEventListener(FUNCTION_CHANGED_EVENT, listener);
    mount();
    await ready();
    const user = userEvent.setup();
    const field = screen.getByRole("textbox", { name: "Name at -0x8" });
    await user.clear(field);
    await user.type(field, "count{Enter}");
    await waitFor(() => expect(frames(calls)).toHaveLength(1));
    expect(frames(calls)[0]!.body).toEqual({ action: "rename", offset: -8, name: "count" });
    await waitFor(() => expect((screen.getByRole("textbox", { name: "Name at -0x8" }) as HTMLInputElement).value).toBe("count"));
    expect(listener).toHaveBeenCalledTimes(1);
    expect(calls.filter((call) => call.url.endsWith("/frame") && call.method === "GET")).toHaveLength(2);
    window.removeEventListener(FUNCTION_CHANGED_EVENT, listener);
  });

  it("Entrée sur un type enregistre (retype)", async () => {
    const { calls } = boot();
    mount();
    await ready();
    const user = userEvent.setup();
    const field = screen.getByRole("textbox", { name: "Type at 0x8" });
    await user.clear(field);
    await user.type(field, "char *{Enter}");
    await waitFor(() => expect(frames(calls)).toHaveLength(1));
    expect(frames(calls)[0]!.body).toEqual({ action: "retype", offset: 8, type: "char *" });
  });

  it("Échap annule la saisie sans rien écrire ni fermer le panneau", async () => {
    const { calls } = boot();
    const { onClose } = mount();
    await ready();
    const user = userEvent.setup();
    const field = screen.getByRole("textbox", { name: "Name at -0x8" }) as HTMLInputElement;
    await user.clear(field);
    await user.type(field, "oops");
    expect(field.value).toBe("oops");
    await user.keyboard("{Escape}");
    expect(field.value).toBe("local_8");
    expect(frames(calls)).toHaveLength(0);
    expect(onClose).not.toHaveBeenCalled();
  });

  it("une valeur inchangée n'écrit rien", async () => {
    const { calls } = boot();
    mount();
    await ready();
    const field = screen.getByRole("textbox", { name: "Name at -0x8" });
    await userEvent.setup().type(field, "{Enter}");
    expect(frames(calls)).toHaveLength(0);
  });

  it("Add variable : offset + nom + type → create, champs vidés", async () => {
    const { calls } = boot();
    mount();
    await ready();
    const user = userEvent.setup();
    await user.type(screen.getByRole("textbox", { name: "New variable offset" }), "-0x18");
    await user.type(screen.getByRole("textbox", { name: "New variable name" }), "buf");
    await user.type(screen.getByRole("textbox", { name: "New variable type" }), "char *");
    await user.click(screen.getByRole("button", { name: "Add variable" }));
    await waitFor(() => expect(frames(calls)).toHaveLength(1));
    expect(frames(calls)[0]!.body).toEqual({ action: "create", offset: -24, name: "buf", type: "char *" });
    expect(await screen.findByRole("textbox", { name: "Name at -0x18" })).toBeTruthy();
    expect((screen.getByRole("textbox", { name: "New variable name" }) as HTMLInputElement).value).toBe("");
  });

  it("Add variable : offset invalide ou champ vide → message, aucune requête", async () => {
    const { calls } = boot();
    mount();
    await ready();
    const user = userEvent.setup();
    await user.type(screen.getByRole("textbox", { name: "New variable offset" }), "abc");
    await user.click(screen.getByRole("button", { name: "Add variable" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/offset must be a number/i);
    await user.clear(screen.getByRole("textbox", { name: "New variable offset" }));
    await user.type(screen.getByRole("textbox", { name: "New variable offset" }), "16");
    await user.click(screen.getByRole("button", { name: "Add variable" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/name and a type/i);
    expect(frames(calls)).toHaveLength(0);
  });

  it("supprimer une ligne envoie delete", async () => {
    const { calls } = boot();
    mount();
    await ready();
    await userEvent.setup().click(screen.getByRole("button", { name: "Delete local_10" }));
    await waitFor(() => expect(frames(calls)).toHaveLength(1));
    expect(frames(calls)[0]!.body).toEqual({ action: "delete", offset: -16 });
    await waitFor(() => expect(screen.queryByRole("textbox", { name: "Name at -0x10" })).toBeNull());
  });

  it("une erreur du service sur le frame s'affiche, le panneau reste ouvert", async () => {
    const { state } = boot();
    state.failNext = { status: 409, code: "variable-exists", message: "A variable already occupies offset 0x8" };
    mount();
    await ready();
    const user = userEvent.setup();
    await user.type(screen.getByRole("textbox", { name: "New variable offset" }), "8");
    await user.type(screen.getByRole("textbox", { name: "New variable name" }), "x");
    await user.type(screen.getByRole("textbox", { name: "New variable type" }), "int");
    await user.click(screen.getByRole("button", { name: "Add variable" }));
    expect((await screen.findByRole("alert")).textContent).toBe("A variable already occupies offset 0x8");
    expect(screen.getByRole("dialog")).toBeTruthy();
    // la saisie reste pour être corrigée
    expect((screen.getByRole("textbox", { name: "New variable name" }) as HTMLInputElement).value).toBe("x");
  });

  it("sans `edit-frame` : tableau en lecture seule ; sans `frame` : pas de tableau", async () => {
    boot();
    const first = mount({ capabilities: gate("edit-frame") });
    await screen.findByRole("table");
    expect((screen.getByRole("textbox", { name: "Name at -0x8" }) as HTMLInputElement).disabled).toBe(true);
    expect(screen.queryByRole("button", { name: "Add variable" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete local_8" })).toBeNull();
    first.unmount();
    mount({ capabilities: gate("frame") });
    await ready();
    expect(screen.queryByRole("table")).toBeNull();
  });
});

it("relit ses données quand refreshKey change (undo / redo, menu)", async () => {
  const { calls, state } = boot();
  const view = mount({ refreshKey: 1 });
  await ready();
  state.info = functionInfo({ callingConvention: "__stdcall" });
  await act(async () => {
    view.rerender(<FunctionPanel functionId={TARGET} functionName="main" capabilities={gate()} onClose={() => undefined} refreshKey={2} />);
  });
  await waitFor(() => expect(screen.getByRole("combobox", { name: "Calling convention" }).textContent).toContain("__stdcall"));
  expect(calls.filter((call) => call.url.endsWith("/attributes"))).toHaveLength(2);
});
