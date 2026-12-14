import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { TYPES_CHANGED_EVENT } from "../api/ghidra-types";
import { StructEditorDialog, structProgress, generateStructDeclaration } from "./StructEditor";
import { EDIT_STATE, installFetch, member, structDetail, type Handler, type RecordedCall } from "./types-struct-fetch";

const PATH = "/auto/ctx_t";
const CTX = structDetail(PATH, [
  member({ offset: 0, name: "magic", type: "uint32_t", size: 4, comment: "file magic" }),
  member({ offset: 4, name: "", type: "undefined4", size: 4, padding: true }),
  member({ offset: 8, name: "name", type: "char *", size: 8 }),
  member({ offset: 16, name: "field_0x10", type: "undefined8", size: 8 }),
]);

let restore: (() => void) | null = null;
afterEach(() => {
  cleanup();
  restore?.();
  restore = null;
});

function boot(handler: Handler) {
  const fetchMock = installFetch(handler);
  restore = fetchMock.restore;
  return fetchMock.calls;
}

/** Faux service : GET du type, POST /types (define) renvoie le type redéfini. */
function service(detail = CTX, extra: Handler = () => undefined): Handler {
  return (call) => {
    const custom = extra(call);
    if (custom) return custom;
    if (call.method === "GET" && call.url === `/api/uv/types${detail.path}`) return { body: detail };
    if (call.method === "POST" && call.url === "/api/uv/types") {
      return { body: { types: [detail], replaced: [detail.path], ...EDIT_STATE } };
    }
    return undefined;
  };
}

function mount(props: Partial<React.ComponentProps<typeof StructEditorDialog>> = {}) {
  const onClose = vi.fn();
  const onChanged = vi.fn();
  const view = render(<StructEditorDialog path={PATH} onClose={onClose} onChanged={onChanged} {...props} />);
  return { onClose, onChanged, ...view };
}

const dataRows = () => screen.getAllByRole("row").filter((row) => within(row).queryAllByRole("columnheader").length === 0);
const posted = (calls: RecordedCall[]) => calls.find((call) => call.method === "POST" && call.url === "/api/uv/types");

describe("StructEditorDialog — chargement et en-tête", () => {
  it("charge le type, affiche badge, nom, taille et les lignes du tableau", async () => {
    const calls = boot(service());
    mount();
    expect(await screen.findByRole("dialog", { name: /ctx_t/ })).toBeTruthy();
    expect(calls[0]).toMatchObject({ method: "GET", url: "/api/uv/types/auto/ctx_t" });
    expect(screen.getByText("struct")).toBeTruthy();
    expect(screen.getByText("ctx_t")).toBeTruthy();
    expect(screen.getByText("0x18 (24 bytes)")).toBeTruthy();
    for (const name of ["Offset", "Type", "Name", "Comment"]) expect(screen.getByRole("columnheader", { name })).toBeTruthy();
    const rows = dataRows();
    expect(rows).toHaveLength(4);
    expect(within(rows[0]!).getByText("0x0")).toBeTruthy();
    expect((within(rows[0]!).getByRole("textbox", { name: "Type" }) as HTMLInputElement).value).toBe("uint32_t");
    expect((within(rows[0]!).getByRole("textbox", { name: "Name" }) as HTMLInputElement).value).toBe("magic");
    expect((within(rows[0]!).getByRole("textbox", { name: "Comment" }) as HTMLInputElement).value).toBe("file magic");
    expect(within(rows[2]!).getByText("0x8")).toBeTruthy();
  });

  it("l'offset est en lecture seule", async () => {
    boot(service());
    mount();
    const rows = await waitFor(() => {
      const found = dataRows();
      expect(found).toHaveLength(4);
      return found;
    });
    const offset = within(rows[0]!).getByText("0x0");
    expect(offset.tagName).not.toBe("INPUT");
  });

  it("les lignes de remplissage sont en opacity-55 italic", async () => {
    boot(service());
    mount();
    await screen.findByRole("dialog");
    const rows = dataRows();
    expect(rows[1]!.className).toContain("opacity-55");
    expect(rows[1]!.className).toContain("italic");
    expect(rows[0]!.className).not.toContain("opacity-55");
  });

  it("barre de progression : formule de la SPEC (hors padding, hors field_* et undefined*)", async () => {
    boot(service());
    mount();
    expect(await screen.findByText("2 / 3 named · 1 undefined left")).toBeTruthy();
    const bar = screen.getByRole("progressbar");
    expect(bar.getAttribute("aria-valuenow")).toBe("67");
  });

  it("structProgress : struct vide → 0 / 0, 0 %", () => {
    expect(structProgress([])).toEqual({ named: 0, total: 0, left: 0, percent: 0 });
    expect(
      structProgress([
        { name: "a", type: "int", padding: false },
        { name: "field_0x4", type: "int", padding: false },
        { name: "b", type: "undefined4", padding: false },
        { name: "", type: "undefined1", padding: true },
      ]),
    ).toEqual({ named: 1, total: 3, left: 2, percent: 33 });
  });

  it("l'état vide invite à ajouter un champ", async () => {
    boot(service(structDetail("/auto/empty_t", [])));
    mount({ path: "/auto/empty_t" });
    expect(await screen.findByText("Empty struct — No fields yet. Press + or P for padding.")).toBeTruthy();
  });

  it("une erreur de chargement s'affiche en alerte", async () => {
    boot(() => ({ status: 404, body: { error: { code: "type-not-found", message: "No such type" } } }));
    mount();
    expect((await screen.findByRole("alert")).textContent).toContain("No such type");
  });
});

describe("StructEditorDialog — édition du tableau", () => {
  it("renommer un champ met la progression à jour immédiatement", async () => {
    boot(service());
    mount();
    await screen.findByRole("dialog");
    const user = userEvent.setup();
    const name = within(dataRows()[3]!).getByRole("textbox", { name: "Name" });
    await user.clear(name);
    await user.type(name, "length");
    const type = within(dataRows()[3]!).getByRole("textbox", { name: "Type" });
    await user.clear(type);
    await user.type(type, "uint64_t");
    expect(screen.getByText("3 / 3 named · 0 undefined left")).toBeTruthy();
  });

  it("+ Add field ajoute une ligne field_0x… à la fin, au bon offset", async () => {
    boot(service());
    mount();
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "+ Add field" }));
    const rows = dataRows();
    expect(rows).toHaveLength(5);
    expect(within(rows[4]!).getByText("0x18")).toBeTruthy();
    expect((within(rows[4]!).getByRole("textbox", { name: "Name" }) as HTMLInputElement).value).toBe("field_0x18");
    expect((within(rows[4]!).getByRole("textbox", { name: "Type" }) as HTMLInputElement).value).toBe("undefined4");
    expect(screen.getByText("0x1c (28 bytes)")).toBeTruthy();
  });

  it("+ Padding ajoute une ligne de remplissage (taille éditable)", async () => {
    boot(service());
    mount();
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "+ Padding" }));
    const rows = dataRows();
    expect(rows).toHaveLength(5);
    expect(rows[4]!.className).toContain("italic");
    expect((within(rows[4]!).getByRole("spinbutton", { name: "Padding size" }) as HTMLInputElement).value).toBe("4");
    // le remplissage ne compte pas dans la progression
    expect(screen.getByText("2 / 3 named · 1 undefined left")).toBeTruthy();
  });

  it("les touches P (remplissage) et + (champ) agissent hors d'un champ de saisie", async () => {
    boot(service());
    mount();
    await screen.findByRole("dialog");
    fireEvent.keyDown(screen.getByRole("dialog"), { key: "p" });
    expect(dataRows()).toHaveLength(5);
    fireEvent.keyDown(screen.getByRole("dialog"), { key: "+" });
    expect(dataRows()).toHaveLength(6);
  });

  it("Delete supprime la ligne et recalcule les offsets", async () => {
    boot(service());
    mount();
    await screen.findByRole("dialog");
    fireEvent.click(within(dataRows()[0]!).getByRole("button", { name: "Delete" }));
    const rows = dataRows();
    expect(rows).toHaveLength(3);
    expect(within(rows[1]!).getByText("0x4")).toBeTruthy();
    expect(screen.getByText("0x14 (20 bytes)")).toBeTruthy();
  });

  it("Move down / Move up réordonnent les lignes (les extrémités sont inertes)", async () => {
    boot(service());
    mount();
    await screen.findByRole("dialog");
    const names = () => dataRows().map((row) => (within(row).getByRole("textbox", { name: "Name" }) as HTMLInputElement).value);
    expect(names()).toEqual(["magic", "", "name", "field_0x10"]);
    fireEvent.click(within(dataRows()[0]!).getByRole("button", { name: "Move down" }));
    expect(names()).toEqual(["", "magic", "name", "field_0x10"]);
    fireEvent.click(within(dataRows()[3]!).getByRole("button", { name: "Move up" }));
    expect(names()).toEqual(["", "magic", "field_0x10", "name"]);
    expect(within(dataRows()[0]!).getByRole("button", { name: "Move up" }).hasAttribute("disabled")).toBe(true);
    expect(within(dataRows()[3]!).getByRole("button", { name: "Move down" }).hasAttribute("disabled")).toBe(true);
  });

  it("Alt+↓ / Alt+↑ déplacent la ligne qui a le focus et gardent le focus", async () => {
    boot(service());
    mount();
    await screen.findByRole("dialog");
    const names = () => dataRows().map((row) => (within(row).getByRole("textbox", { name: "Name" }) as HTMLInputElement).value);
    const first = within(dataRows()[0]!).getByRole("textbox", { name: "Name" });
    first.focus();
    fireEvent.keyDown(first, { key: "ArrowDown", altKey: true });
    expect(names()).toEqual(["", "magic", "name", "field_0x10"]);
    await waitFor(() => expect(document.activeElement).toBe(within(dataRows()[1]!).getByRole("textbox", { name: "Name" })));
    fireEvent.keyDown(document.activeElement!, { key: "ArrowUp", altKey: true });
    expect(names()).toEqual(["magic", "", "name", "field_0x10"]);
  });

  it("Tab / Shift+Tab passent d'une cellule à l'autre sans remonter (stopPropagation)", async () => {
    boot(service());
    mount();
    await screen.findByRole("dialog");
    const leaked = vi.fn();
    window.addEventListener("keydown", leaked);
    const row = dataRows()[0]!;
    const type = within(row).getByRole("textbox", { name: "Type" });
    type.focus();
    fireEvent.keyDown(type, { key: "Tab" });
    expect(document.activeElement).toBe(within(row).getByRole("textbox", { name: "Name" }));
    fireEvent.keyDown(document.activeElement!, { key: "Tab" });
    expect(document.activeElement).toBe(within(row).getByRole("textbox", { name: "Comment" }));
    fireEvent.keyDown(document.activeElement!, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(within(row).getByRole("textbox", { name: "Name" }));
    expect(leaked).not.toHaveBeenCalled();
    window.removeEventListener("keydown", leaked);
  });

  it("Esc ferme l'éditeur", async () => {
    boot(service());
    const { onClose } = mount();
    await screen.findByRole("dialog");
    fireEvent.keyDown(within(dataRows()[0]!).getByRole("textbox", { name: "Name" }), { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe("StructEditorDialog — enregistrement (mode Table)", () => {
  it("génère la déclaration C depuis les lignes et appelle define (replace, catégorie du type)", async () => {
    const calls = boot(service());
    const { onClose, onChanged } = mount();
    await screen.findByRole("dialog");
    const events: unknown[] = [];
    const listener = (event: Event) => events.push((event as CustomEvent).detail);
    window.addEventListener(TYPES_CHANGED_EVENT, listener);
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    window.removeEventListener(TYPES_CHANGED_EVENT, listener);
    const body = posted(calls)!.body as { declaration: string; category?: string; replace?: boolean };
    expect(body.declaration).toBe(
      [
        "struct ctx_t {",
        "  uint32_t magic; /* file magic */",
        "  undefined1 pad_0x4[4];",
        "  char * name;",
        "  undefined8 field_0x10;",
        "};",
      ].join("\n"),
    );
    expect(body.category).toBe("/auto");
    expect(body.replace).toBe(true);
    expect(events).toEqual([{ paths: [PATH] }]);
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it("generateStructDeclaration : tableaux, padding nommé, commentaire sans fin de commentaire", () => {
    const rows = [
      { name: "buf", type: "uint8_t[16]", comment: "a */ b", padding: false, size: 16, offset: 0 },
      { name: "", type: "undefined1", comment: "", padding: true, size: 3, offset: 16 },
      { name: "keep", type: "undefined1", comment: "", padding: true, size: 2, offset: 19 },
    ];
    expect(generateStructDeclaration("s_t", rows)).toBe(
      ["struct s_t {", "  uint8_t buf[16]; /* a * / b */", "  undefined1 pad_0x10[3];", "  undefined1 keep[2];", "};"].join("\n"),
    );
  });

  it("une erreur de parse s'affiche « Line X, col Y: … » et le dialogue reste ouvert", async () => {
    boot(
      service(CTX, (call) =>
        call.method === "POST" && call.url === "/api/uv/types"
          ? { status: 400, body: { error: { code: "invalid-declaration", message: "unexpected token", line: 3, column: 14 } } }
          : undefined,
      ),
    );
    const { onClose } = mount();
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Line 3, col 14: unexpected token");
    expect(onClose).not.toHaveBeenCalled();
  });

  it("pendant l'enregistrement, le bouton affiche Saving…", async () => {
    let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const original = installFetch(service());
    restore = original.restore;
    const inner = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "POST") await gate;
      return inner(input, init);
    }) as typeof fetch;
    const { onClose } = mount();
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("button", { name: "Saving…" })).toBeTruthy();
    await act(async () => release?.());
    await waitFor(() => expect(onClose).toHaveBeenCalled());
  });
});

describe("StructEditorDialog — C View", () => {
  it("C View affiche la déclaration C éditable ; Table View revient au tableau", async () => {
    boot(service());
    mount();
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "C View" }));
    const area = screen.getByRole("textbox", { name: "Type declaration" }) as HTMLTextAreaElement;
    expect(area.value).toContain("struct ctx_t {");
    expect(screen.queryByRole("table")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Table View" }));
    expect(screen.getByRole("table")).toBeTruthy();
  });

  it("Ctrl+Entrée enregistre la déclaration C éditée telle quelle", async () => {
    const calls = boot(service());
    const { onClose } = mount();
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "C View" }));
    const area = screen.getByRole("textbox", { name: "Type declaration" });
    fireEvent.change(area, { target: { value: "struct ctx_t { int a; };" } });
    fireEvent.keyDown(area, { key: "Enter", ctrlKey: true });
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect((posted(calls)!.body as { declaration: string }).declaration).toBe("struct ctx_t { int a; };");
  });

  it("revenir au tableau après une édition du C relit les champs (parse-header dryRun)", async () => {
    const calls = boot(
      service(CTX, (call) =>
        call.url.startsWith("/api/uv/types/parse-header")
          ? {
              body: {
                dryRun: true,
                count: 1,
                types: [structDetail(PATH, [member({ offset: 0, name: "a", type: "int", size: 4 })])],
              },
            }
          : undefined,
      ),
    );
    mount();
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "C View" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Type declaration" }), { target: { value: "struct ctx_t { int a; };" } });
    fireEvent.click(screen.getByRole("button", { name: "Table View" }));
    await waitFor(() => expect(dataRows()).toHaveLength(1));
    expect(calls.some((call) => call.url === "/api/uv/types/parse-header?dryRun=true")).toBe(true);
  });

  it("une erreur de parse au retour au tableau reste en C View, avec ligne et colonne", async () => {
    boot(
      service(CTX, (call) =>
        call.url.startsWith("/api/uv/types/parse-header")
          ? { status: 400, body: { error: { code: "invalid-declaration", message: "expected ;", line: 1, column: 20 } } }
          : undefined,
      ),
    );
    mount();
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "C View" }));
    fireEvent.change(screen.getByRole("textbox", { name: "Type declaration" }), { target: { value: "struct ctx_t { int a }" } });
    fireEvent.click(screen.getByRole("button", { name: "Table View" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Line 1, col 20: expected ;");
    expect(screen.getByRole("textbox", { name: "Type declaration" })).toBeTruthy();
  });

  it("enum / union / typedef : éditeur C seulement, sans bascule ni tableau", async () => {
    const enumDetail = structDetail("/net/mode_t", [], {
      kind: "enum",
      enumValues: [{ name: "A", value: 0 }],
      cDeclaration: "enum mode_t { A = 0 };",
    });
    boot(service(enumDetail));
    mount({ path: "/net/mode_t" });
    await screen.findByRole("dialog");
    expect(screen.getByText("enum")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Table View" })).toBeNull();
    expect(screen.queryByRole("button", { name: "C View" })).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
    expect((screen.getByRole("textbox", { name: "Type declaration" }) as HTMLTextAreaElement).value).toBe("enum mode_t { A = 0 };");
  });
});

describe("StructEditorDialog — création", () => {
  it("path null : modèle `struct New_struct {\\n};`, champ de nom, aucun GET", async () => {
    const calls = boot(service());
    mount({ path: null });
    expect(await screen.findByRole("dialog", { name: /New struct/ })).toBeTruthy();
    expect(calls).toHaveLength(0);
    expect((screen.getByRole("textbox", { name: "Struct name" }) as HTMLInputElement).value).toBe("New_struct");
    expect(screen.getByText("Empty struct — No fields yet. Press + or P for padding.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "C View" }));
    expect((screen.getByRole("textbox", { name: "Type declaration" }) as HTMLTextAreaElement).value).toBe("struct New_struct {\n};");
  });

  it("renomme, ajoute un champ, enregistre avec define (catégorie par défaut)", async () => {
    const created = structDetail("/Packet", [member({ offset: 0, name: "field_0x0", type: "undefined4", size: 4 })]);
    const calls = boot(
      service(CTX, (call) =>
        call.method === "POST" && call.url === "/api/uv/types"
          ? { body: { types: [created], replaced: [], ...EDIT_STATE } }
          : undefined,
      ),
    );
    const { onClose, onChanged } = mount({ path: null });
    await screen.findByRole("dialog");
    const name = screen.getByRole("textbox", { name: "Struct name" });
    fireEvent.change(name, { target: { value: "Packet" } });
    fireEvent.click(screen.getByRole("button", { name: "+ Add field" }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    const body = posted(calls)!.body as { declaration: string; category?: string };
    expect(body.declaration).toBe("struct Packet {\n  undefined4 field_0x0;\n};");
    expect(body.category).toBeUndefined();
    expect(onChanged).toHaveBeenCalled();
  });

  it("un nom qui n'est pas un identifiant C est refusé avant tout appel", async () => {
    const calls = boot(service());
    mount({ path: null });
    await screen.findByRole("dialog");
    fireEvent.change(screen.getByRole("textbox", { name: "Struct name" }), { target: { value: "1 bad" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("alert")).textContent).toContain("C identifier");
    expect(calls).toHaveLength(0);
  });
});
