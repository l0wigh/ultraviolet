/**
 * G8-D : menus variable (Split out as new variable, Merge variables…, Slice forward/backward), menu appel
 * (Override call signature…), slice `Shift+S` avec barre et surlignage, Échap sur le menu contextuel.
 *
 * Le C Ghidra, le slice et les éditions G8 sont simulés par un `fetch` de test ; le reste vient du `FakeService`.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { localVariableNames } from "../components/decompiler-advanced-host";
import { overlayFetch } from "../components/function-panel-fetch";
import type { Capabilities } from "../lib/capabilities";
import { CAPABILITIES_FIXTURE, FakeService } from "../test/fake-service";
import { pressKey } from "../test/keys";

let fake: FakeService | null = null;
let restore: (() => void) | null = null;

afterEach(() => {
  restore?.();
  restore = null;
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const project = {
  id: "p1",
  name: "sample",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

/** Capacités G8 construites comme `withG7` : indépendantes de l'état final de la table web. */
const withG8 = (...skip: string[]): Capabilities => {
  const add = (family: string, actions: string[]) => [
    ...(CAPABILITIES_FIXTURE.ghidra.actions[family] ?? []).filter((action) => !actions.includes(action)),
    ...actions.filter((action) => !skip.includes(action)),
  ];
  return {
    engine: "ghidra",
    actions: {
      ...CAPABILITIES_FIXTURE.ghidra.actions,
      "local-variable": add("local-variable", ["split-var", "merge-vars"]),
      address: add("address", ["call-override"]),
      decompiler: add("decompiler", ["slice"]),
    },
  };
};

/* ------------------------------------------------------------------ *
 * C simulé : positions calculées sur le texte, ids `t<index>`
 * ------------------------------------------------------------------ */
const CODE = [
  "void main(int argc)",
  "{",
  "    int32_t var_4 = 0x28;",
  "    int32_t var_8 = 1;",
  "    helper();",
  "    var_4 = var_4 + var_8;",
  "}",
];
const LINES = CODE.map((_, index) => ({ addresses: index === 2 ? ["0x1004"] : index === 4 ? ["0x1008"] : index === 5 ? ["0x100c"] : [] }));

function spanOf(id: string, line: number, text: string, occurrence: number, extra: Record<string, unknown>) {
  let from = -1;
  for (let count = 0; count <= occurrence; count += 1) from = CODE[line]!.indexOf(text, from + 1);
  return { id, line, start: from, end: from + text.length, ...extra };
}

const SPANS = [
  spanOf("t0", 0, "void", 0, { token: "c.type" }),
  spanOf("t1", 0, "main", 0, { token: "c.function", target: "/function/0x1000:Code_x86_64" }),
  spanOf("t2", 0, "argc", 0, { token: "c.function_parameter", target: "/function/0x1000/param/0" }),
  spanOf("t3", 2, "var_4", 0, { token: "c.variable", target: "/function/0x1000/local/var_4" }),
  spanOf("t4", 3, "var_8", 0, { token: "c.variable", target: "/function/0x1000/local/var_8" }),
  spanOf("t5", 4, "helper", 0, { token: "c.function", target: "/function/0x2000:Code_x86_64" }),
  spanOf("t6", 5, "var_4", 0, { token: "c.variable", target: "/function/0x1000/local/var_4" }),
  spanOf("t7", 5, "var_4", 1, { token: "c.variable", target: "/function/0x1000/local/var_4" }),
  spanOf("t8", 5, "var_8", 0, { token: "c.variable", target: "/function/0x1000/local/var_8" }),
];

interface Probe {
  edits: Record<string, unknown>[];
  slices: string[];
  /** Réponse de `POST /edits` : `null` = succès, sinon erreur du service. */
  editError: { status: number; message: string } | null;
  sliceTokens: Record<string, string[]>;
}

async function openC(capabilities: Capabilities = withG8()) {
  const probe: Probe = {
    edits: [],
    slices: [],
    editError: null,
    sliceTokens: { forward: ["t3", "t6", "t7"], backward: ["t3", "t6"] },
  };
  fake = new FakeService({ projects: [project], functionCount: 3, artifactDelayMs: 0, capabilities }).install();
  const overlay = overlayFetch((call) => {
    const url = new URL(call.url, "http://uv.test");
    if (call.method === "GET" && url.pathname === "/api/uv/code/decompile") {
      return { body: { function: url.searchParams.get("function"), code: CODE.join("\n"), lines: LINES, spans: SPANS } };
    }
    if (call.method === "GET" && url.pathname === "/api/uv/decompile/slice") {
      probe.slices.push(`${url.searchParams.get("token")}:${url.searchParams.get("direction")}`);
      const direction = url.searchParams.get("direction") as string;
      const tokens = probe.sliceTokens[direction] ?? [];
      return { body: { function: url.searchParams.get("function"), token: url.searchParams.get("token"), direction, tokens, count: tokens.length } };
    }
    const body = call.body as Record<string, unknown> | undefined;
    if (
      call.method === "POST" &&
      url.pathname === "/api/uv/edits" &&
      typeof body?.action === "string" &&
      ["split-var", "merge-vars", "call-override"].includes(body.action)
    ) {
      probe.edits.push(body);
      if (probe.editError) {
        return { status: probe.editError.status, body: { error: { code: "invalid-request", message: probe.editError.message } } };
      }
      return { body: { action: body.action, target: body.target, before: "a", after: "b" } };
    }
    return undefined;
  });
  restore = overlay.restore;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector('[data-token-id="t3"]')).toBeTruthy(), { timeout: 5000 });
  return { view, user: userEvent.setup(), probe };
}

const token = (view: ReturnType<typeof render>, id: string) => view.container.querySelector(`[data-token-id="${id}"]`) as HTMLElement;
const highlights = () => (CSS as unknown as { highlights: Map<string, { ranges: Range[] }> }).highlights;

async function menuOn(view: ReturnType<typeof render>, id: string) {
  fireEvent.contextMenu(token(view, id), { clientX: 40, clientY: 60 });
  return screen.findByRole("menu", { name: "Edit" });
}

describe("menu variable", () => {
  it("garde Rename… / Retype… et ajoute Split, Merge, Slice forward / backward", async () => {
    const { view } = await openC();
    const menu = await menuOn(view, "t3");
    for (const name of ["Rename", "Change type…", "Split out as new variable", "Merge variables…", "Slice forward", "Slice backward"]) {
      expect(within(menu).getByRole("menuitem", { name: new RegExp(`^${name}`) }), name).toBeTruthy();
    }
    expect(within(menu).getByRole("menuitem", { name: /^Slice forward/ }).getAttribute("aria-keyshortcuts")).toBe("Shift+S");
  });

  it("Split out as new variable : POST /edits split-var avec la cible du span et son id", async () => {
    const { view, user, probe } = await openC();
    const menu = await menuOn(view, "t3");
    await user.click(within(menu).getByRole("menuitem", { name: "Split out as new variable" }));
    await waitFor(() => expect(probe.edits).toHaveLength(1));
    expect(probe.edits[0]).toEqual({ action: "split-var", target: "/function/0x1000/local/var_4", value: "", token: "t3" });
    await waitFor(() => expect(screen.queryByRole("menu", { name: "Edit" })).toBeNull());
  });

  it("Merge variables… : liste les autres variables de la fonction, puis merge-vars (value = nom de l'autre)", async () => {
    const { view, user, probe } = await openC();
    const menu = await menuOn(view, "t3");
    await user.click(within(menu).getByRole("menuitem", { name: "Merge variables…" }));
    const dialog = await screen.findByRole("dialog", { name: "Merge variables" });
    const options = within(dialog).getAllByRole("option").map((option) => option.textContent);
    expect(options).toEqual(["var_8"]); // ni var_4 (soi-même), ni le paramètre
    await user.click(within(dialog).getByRole("option", { name: "var_8" }));
    await waitFor(() => expect(probe.edits).toHaveLength(1));
    expect(probe.edits[0]).toEqual({ action: "merge-vars", target: "/function/0x1000/local/var_4", value: "var_8", token: "t3" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Merge variables" })).toBeNull());
  });

  it("Échap ferme le sélecteur de fusion sans rien envoyer", async () => {
    const { view, user, probe } = await openC();
    const menu = await menuOn(view, "t3");
    await user.click(within(menu).getByRole("menuitem", { name: "Merge variables…" }));
    await screen.findByRole("dialog", { name: "Merge variables" });
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Merge variables" })).toBeNull());
    expect(probe.edits).toEqual([]);
  });

  it("entrées absentes sans capacité (split-var, merge-vars, slice)", async () => {
    const { view } = await openC(withG8("split-var", "merge-vars", "slice"));
    const menu = await menuOn(view, "t3");
    expect(within(menu).getByRole("menuitem", { name: /^Rename/ })).toBeTruthy();
    for (const name of [/Split out/, /Merge variables/, /Slice forward/, /Slice backward/]) {
      expect(within(menu).queryByRole("menuitem", { name })).toBeNull();
    }
  });

  it("un paramètre garde le slice mais pas Split / Merge ; un type n'ouvre aucun menu", async () => {
    const { view } = await openC();
    const menu = await menuOn(view, "t2");
    expect(within(menu).getByRole("menuitem", { name: /^Slice forward/ })).toBeTruthy();
    expect(within(menu).getByRole("menuitem", { name: /^Slice backward/ })).toBeTruthy();
    expect(within(menu).queryByRole("menuitem", { name: /Split out|Merge variables|Override call/ })).toBeNull();
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("menu", { name: "Edit" })).toBeNull());
    fireEvent.contextMenu(token(view, "t0"), { clientX: 10, clientY: 10 });
    expect(screen.queryByRole("menu", { name: "Edit" })).toBeNull();
  });
});

describe("slice", () => {
  it("Slice forward : requête, barre « Forward slice: var_4 · 3 tokens » et surlignage ultraviolet-slice", async () => {
    const { view, user, probe } = await openC();
    const menu = await menuOn(view, "t3");
    await user.click(within(menu).getByRole("menuitem", { name: /^Slice forward/ }));
    await waitFor(() => expect(probe.slices).toEqual(["t3:forward"]));
    expect(await screen.findByText("Forward slice: var_4 · 3 tokens")).toBeTruthy();
    await waitFor(() => expect(highlights().get("ultraviolet-slice")?.ranges.map((range) => range.toString())).toEqual(["var_4", "var_4", "var_4"]));
    // le DOM du C n'est pas modifié par le surlignage : aucun élément marqué
    expect(view.container.querySelectorAll("[data-slice]").length).toBe(0);
  });

  it("Segmented Backward relance en backward ; Clear retire barre et surlignage", async () => {
    const { view, user, probe } = await openC();
    const menu = await menuOn(view, "t3");
    await user.click(within(menu).getByRole("menuitem", { name: /^Slice forward/ }));
    await screen.findByText("Forward slice: var_4 · 3 tokens");
    await user.click(screen.getByRole("button", { name: "Backward" }));
    expect(await screen.findByText("Backward slice: var_4 · 2 tokens")).toBeTruthy();
    expect(probe.slices).toEqual(["t3:forward", "t3:backward"]);
    expect(screen.getByRole("button", { name: "Backward" }).getAttribute("aria-pressed")).toBe("true");
    await waitFor(() => expect(highlights().get("ultraviolet-slice")?.ranges).toHaveLength(2));
    await user.click(screen.getByRole("button", { name: "Clear" }));
    await waitFor(() => expect(screen.queryByText(/slice: var_4/)).toBeNull());
    expect(highlights().has("ultraviolet-slice")).toBe(false);
  });

  it("Shift+S sur la variable survolée lance le slice forward ; Shift+S de nouveau l'efface", async () => {
    const { view, user, probe } = await openC();
    await user.hover(token(view, "t4"));
    await pressKey("S", { shiftKey: true });
    await waitFor(() => expect(probe.slices).toEqual(["t4:forward"]));
    expect(await screen.findByText(/^Forward slice: var_8 · \d+ tokens$/)).toBeTruthy();
    await pressKey("S", { shiftKey: true });
    await waitFor(() => expect(screen.queryByText(/slice: var_8/)).toBeNull());
    expect(highlights().has("ultraviolet-slice")).toBe(false);
  });

  it("Échap efface le slice", async () => {
    const { view, user } = await openC();
    await user.hover(token(view, "t3"));
    await pressKey("S", { shiftKey: true });
    await screen.findByText(/^Forward slice: var_4/);
    await pressKey("Escape");
    await waitFor(() => expect(screen.queryByText(/slice: var_4/)).toBeNull());
    expect(highlights().has("ultraviolet-slice")).toBe(false);
  });

  it("Shift+S est ignoré quand le focus est dans un champ, et sans capacité slice", async () => {
    const first = await openC();
    await first.user.hover(token(first.view, "t3"));
    const input = document.createElement("input");
    document.body.appendChild(input);
    input.focus();
    fireEvent.keyDown(input, { key: "S", shiftKey: true });
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(first.probe.slices).toEqual([]);
    input.remove();
  });

  it("sans capacité slice : Shift+S ne fait rien", async () => {
    const { view, user, probe } = await openC(withG8("slice"));
    await user.hover(token(view, "t3"));
    await pressKey("S", { shiftKey: true });
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(probe.slices).toEqual([]);
  });
});

describe("menu appel", () => {
  it("Override call signature… au site d'appel → popover → call-override sur l'adresse de l'instruction", async () => {
    const { view, user, probe } = await openC();
    const menu = await menuOn(view, "t5");
    await user.click(within(menu).getByRole("menuitem", { name: "Override call signature…" }));
    const dialog = await screen.findByRole("dialog", { name: "Override call signature" });
    const field = within(dialog).getByRole("textbox", { name: "Call signature" }) as HTMLInputElement;
    await user.type(field, "int helper(int a, char *b)");
    await user.click(within(dialog).getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(probe.edits).toHaveLength(1));
    expect(probe.edits[0]).toEqual({ action: "call-override", target: "/address/0x1008", value: "int helper(int a, char *b)" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Override call signature" })).toBeNull());
  });

  it("Clear override envoie une valeur vide", async () => {
    const { view, user, probe } = await openC();
    const menu = await menuOn(view, "t5");
    await user.click(within(menu).getByRole("menuitem", { name: "Override call signature…" }));
    const dialog = await screen.findByRole("dialog", { name: "Override call signature" });
    await user.click(within(dialog).getByRole("button", { name: "Clear override" }));
    await waitFor(() => expect(probe.edits).toHaveLength(1));
    expect(probe.edits[0]).toEqual({ action: "call-override", target: "/address/0x1008", value: "" });
  });

  it("signature invalide (400) : bandeau « Invalid call signature: … » et champ en erreur, le popover reste ouvert", async () => {
    const { view, user, probe } = await openC();
    probe.editError = { status: 400, message: "unexpected token ';' at column 34" };
    const menu = await menuOn(view, "t5");
    await user.click(within(menu).getByRole("menuitem", { name: "Override call signature…" }));
    const dialog = await screen.findByRole("dialog", { name: "Override call signature" });
    const field = within(dialog).getByRole("textbox", { name: "Call signature" });
    await user.type(field, "int helper(;");
    await user.click(within(dialog).getByRole("button", { name: "Apply" }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toBe("Invalid call signature: unexpected token ';' at column 34");
    expect(field.getAttribute("aria-invalid")).toBe("true");
    expect(field.className).toContain("border-danger-line");
    expect(screen.getByRole("dialog", { name: "Override call signature" })).toBeTruthy();
  });

  it("Cancel et Échap ferment le popover sans rien envoyer", async () => {
    const { view, user, probe } = await openC();
    let menu = await menuOn(view, "t5");
    await user.click(within(menu).getByRole("menuitem", { name: "Override call signature…" }));
    await user.click(within(await screen.findByRole("dialog", { name: "Override call signature" })).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Override call signature" })).toBeNull());
    menu = await menuOn(view, "t5");
    await user.click(within(menu).getByRole("menuitem", { name: "Override call signature…" }));
    await screen.findByRole("dialog", { name: "Override call signature" });
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Override call signature" })).toBeNull());
    expect(probe.edits).toEqual([]);
  });

  it("pas d'entrée sur le nom de la fonction dans son en-tête, ni sans capacité call-override", async () => {
    const { view } = await openC();
    const header = await menuOn(view, "t1");
    expect(within(header).queryByRole("menuitem", { name: /Override call signature/ })).toBeNull();
  });

  it("sans capacité call-override : pas d'entrée au site d'appel", async () => {
    const { view } = await openC(withG8("call-override"));
    const menu = await menuOn(view, "t5");
    expect(within(menu).queryByRole("menuitem", { name: /Override call signature/ })).toBeNull();
  });
});

describe("Échap sur le menu contextuel du C (reliquat G7)", () => {
  it("ferme le menu", async () => {
    const { view } = await openC();
    await menuOn(view, "t3");
    await pressKey("Escape");
    await waitFor(() => expect(screen.queryByRole("menu", { name: "Edit" })).toBeNull());
  });
});

describe("liste de fusion", () => {
  it("ignore une constante nommée par un equate (cible /local/ mais jeton c.constant)", () => {
    const spans = [
      { line: 1, start: 0, end: 4, token: "c.variable", target: "/function/0x1000/local/iVar1" },
      { line: 2, start: 0, end: 9, token: "c.constant", target: "/function/0x1000/local/FLAG_FIVE" },
    ];
    expect(localVariableNames(spans as never)).toEqual(["iVar1"]);
  });
});
