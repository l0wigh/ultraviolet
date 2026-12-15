/** G13 : menu Export (téléchargements, état occupé du C, import d'annotations avec confirmation, erreurs). */
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FUNCTION_CHANGED_EVENT } from "../api/ghidra-function";
import { ghidraInterop, InteropApiError, filenameFromDisposition } from "../api/ghidra-interop";
import { CapabilityStore, createCapabilityGate, type Capabilities } from "../lib/capabilities";
import { CAPABILITIES_FIXTURE } from "../test/fake-service";
import { C_EXPORT_NOTICE, ExportMenu, IMPORT_DONE } from "./ExportMenu";

const gate = (interop: string[]) => {
  const table: Capabilities = { engine: "ghidra", actions: { ...CAPABILITIES_FIXTURE.ghidra.actions, interop } };
  return createCapabilityGate(table, new CapabilityStore());
};

let saved: { download: string; href: string }[] = [];
let revoke: ReturnType<typeof vi.fn>;

beforeEach(() => {
  saved = [];
  revoke = vi.fn();
  URL.createObjectURL = vi.fn(() => "blob:fake");
  URL.revokeObjectURL = revoke as unknown as typeof URL.revokeObjectURL;
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    saved.push({ download: this.download, href: this.href });
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const openMenu = async (user: ReturnType<typeof userEvent.setup>) => {
  await user.click(screen.getByRole("button", { name: "Export" }));
  return screen.findByRole("menu", { name: "Export" });
};

describe("ExportMenu — entrées et capacités", () => {
  it("trois exports, un séparateur, puis l'import ; pas de champ fichier visible", async () => {
    render(<ExportMenu projectId="p1" capabilities={gate(["import-gzf", "export-gzf", "export-sarif", "import-sarif", "export-c"])} />);
    const user = userEvent.setup();
    const button = screen.getByRole("button", { name: "Export" });
    expect(button.getAttribute("aria-haspopup")).toBe("menu");
    expect(button.getAttribute("aria-expanded")).toBe("false");
    const menu = await openMenu(user);
    expect(button.getAttribute("aria-expanded")).toBe("true");
    expect(within(menu).getAllByRole("menuitem").map((item) => item.textContent)).toEqual([
      "Ghidra archive (.gzf)",
      "Annotations (SARIF)",
      "C source",
      "Import annotations…",
    ]);
    expect(within(menu).getByRole("separator")).toBeTruthy();
    // le champ natif reste caché, limité aux fichiers d'annotations
    const input = screen.getByLabelText("Annotations file") as HTMLInputElement;
    expect(input.className).toBe("hidden");
    expect(input.accept).toBe(".sarif,.json");
    // règles du plan : ni majuscules espacées ni couleur en dur
    expect(document.body.innerHTML).not.toMatch(/uppercase|tracking-\[|#[0-9a-fA-F]{3,6}\b/);
  });

  it("chaque entrée suit sa capacité ; aucune capacité : pas de bouton", async () => {
    const { unmount } = render(<ExportMenu projectId="p1" capabilities={gate(["export-sarif"])} />);
    const user = userEvent.setup();
    const menu = await openMenu(user);
    expect(within(menu).getAllByRole("menuitem").map((item) => item.textContent)).toEqual(["Annotations (SARIF)"]);
    expect(within(menu).queryByRole("separator")).toBeNull();
    unmount();

    render(<ExportMenu projectId="p1" capabilities={gate(["import-sarif"])} />);
    const menu2 = await openMenu(user);
    expect(within(menu2).getAllByRole("menuitem").map((item) => item.textContent)).toEqual(["Import annotations…"]);
    cleanup();

    const empty = render(<ExportMenu projectId="p1" capabilities={gate([])} />);
    expect(empty.container.firstChild).toBeNull();
  });

  it("Échap et clic extérieur ferment le menu", async () => {
    render(
      <div>
        <span>outside</span>
        <ExportMenu projectId="p1" capabilities={gate(["export-gzf"])} />
      </div>,
    );
    const user = userEvent.setup();
    await openMenu(user);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Export" }));
    await openMenu(user);
    fireEvent.mouseDown(screen.getByText("outside"));
    expect(screen.queryByRole("menu")).toBeNull();
  });

  it("les flèches déplacent le focus d'une entrée à l'autre", async () => {
    render(<ExportMenu projectId="p1" capabilities={gate(["export-gzf", "export-sarif", "export-c", "import-sarif"])} />);
    const user = userEvent.setup();
    const menu = await openMenu(user);
    const items = within(menu).getAllByRole("menuitem");
    await waitFor(() => expect(document.activeElement).toBe(items[0]));
    fireEvent.keyDown(items[0], { key: "ArrowDown" });
    expect(document.activeElement).toBe(items[1]);
    fireEvent.keyDown(items[1], { key: "ArrowUp" });
    fireEvent.keyDown(items[0], { key: "ArrowUp" });
    expect(document.activeElement).toBe(items[3]);
  });
});

describe("ExportMenu — téléchargement", () => {
  const ALL = ["export-gzf", "export-sarif", "export-c", "import-sarif"];

  it.each([
    ["Ghidra archive (.gzf)", "gzf", "sample.gzf"],
    ["Annotations (SARIF)", "sarif", "sample.sarif"],
    ["C source", "c", "sample-c.zip"],
  ])("%s : demande le format %s et enregistre %s", async (label, format, filename) => {
    const blob = new Blob(["data"]);
    const exportCall = vi.spyOn(ghidraInterop, "export").mockResolvedValue({ blob, filename });
    render(<ExportMenu projectId="p1" capabilities={gate(ALL)} />);
    const user = userEvent.setup();
    await user.click(within(await openMenu(user)).getByRole("menuitem", { name: label }));
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(exportCall).toHaveBeenCalledWith("p1", format);
    expect(saved[0]).toEqual({ download: filename, href: "blob:fake" });
    expect(URL.createObjectURL).toHaveBeenCalledWith(blob);
    await waitFor(() => expect(revoke).toHaveBeenCalledWith("blob:fake"));
    // le lien temporaire ne reste pas dans la page ; le menu se referme
    expect(document.querySelector("a[download]")).toBeNull();
    expect(screen.queryByRole("menu")).toBeNull();
  });

  it("C source : « Exporting… » (bouton désactivé) et message pendant l'export, puis retour à « Export »", async () => {
    let finish: (value: { blob: Blob; filename: string }) => void = () => undefined;
    vi.spyOn(ghidraInterop, "export").mockReturnValue(new Promise((resolve) => (finish = resolve)));
    render(<ExportMenu projectId="p1" capabilities={gate(ALL)} />);
    const user = userEvent.setup();
    await user.click(within(await openMenu(user)).getByRole("menuitem", { name: "C source" }));
    const busy = await screen.findByRole("button", { name: "Exporting…" });
    expect((busy as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(C_EXPORT_NOTICE)).toBeTruthy();
    expect(C_EXPORT_NOTICE).toBe("Exporting C source can take a few minutes.");
    finish({ blob: new Blob(["z"]), filename: "sample-c.zip" });
    await waitFor(() => expect((screen.getByRole("button", { name: "Export" }) as HTMLButtonElement).disabled).toBe(false));
    expect(saved[0].download).toBe("sample-c.zip");
  });

  it("erreur du service : son message s'affiche dans le menu, qui reste ouvert", async () => {
    vi.spyOn(ghidraInterop, "export").mockRejectedValue(new InteropApiError("analysis-running", "An analysis is running.", 409));
    render(<ExportMenu projectId="p1" capabilities={gate(ALL)} />);
    const user = userEvent.setup();
    await user.click(within(await openMenu(user)).getByRole("menuitem", { name: "Annotations (SARIF)" }));
    expect((await screen.findByRole("alert")).textContent).toBe("An analysis is running.");
    expect(screen.getByRole("menu", { name: "Export" })).toBeTruthy();
    expect(saved).toHaveLength(0);
    expect((screen.getByRole("button", { name: "Export" }) as HTMLButtonElement).disabled).toBe(false);
  });
});

describe("ExportMenu — import d'annotations", () => {
  const ALL = ["export-gzf", "export-sarif", "export-c", "import-sarif"];
  const sarif = () => new File(["{}"], "notes.sarif", { type: "application/json" });

  it("« Import annotations… » ouvre le sélecteur caché ; rien n'est envoyé avant la confirmation", async () => {
    const importCall = vi.spyOn(ghidraInterop, "importSarif").mockResolvedValue({ imported: true, epoch: 3, functions: 12 });
    const confirm = vi.spyOn(window, "confirm");
    render(<ExportMenu projectId="p1" capabilities={gate(ALL)} />);
    const user = userEvent.setup();
    const input = screen.getByLabelText("Annotations file") as HTMLInputElement;
    const clicked = vi.spyOn(input, "click");
    await user.click(within(await openMenu(user)).getByRole("menuitem", { name: "Import annotations…" }));
    expect(clicked).toHaveBeenCalledTimes(1);

    await user.upload(input, sarif());
    const group = await screen.findByRole("group", { name: "Confirm import" });
    expect(group.textContent).toContain("Import annotations from notes.sarif? This cannot be undone.");
    expect(importCall).not.toHaveBeenCalled();
    expect(confirm).not.toHaveBeenCalled();

    await user.click(within(group).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("group", { name: "Confirm import" })).toBeNull();
    expect(importCall).not.toHaveBeenCalled();
  });

  it("Import : envoie le fichier, annonce « Annotations imported. » et recharge le workspace", async () => {
    const file = sarif();
    const importCall = vi.spyOn(ghidraInterop, "importSarif").mockResolvedValue({ imported: true, epoch: 3, functions: 12 });
    const changed = vi.fn();
    window.addEventListener(FUNCTION_CHANGED_EVENT, changed);
    const onImported = vi.fn();
    render(<ExportMenu projectId="p1" capabilities={gate(ALL)} onImported={onImported} />);
    const user = userEvent.setup();
    await openMenu(user);
    await user.upload(screen.getByLabelText("Annotations file"), file);
    await user.click(within(await screen.findByRole("group", { name: "Confirm import" })).getByRole("button", { name: "Import" }));
    await waitFor(() => expect(screen.getByText(IMPORT_DONE)).toBeTruthy());
    expect(IMPORT_DONE).toBe("Annotations imported.");
    expect(importCall).toHaveBeenCalledWith("p1", file);
    expect(changed).toHaveBeenCalledTimes(1);
    expect(onImported).toHaveBeenCalledWith({ functions: 12, epoch: 3 });
    expect(screen.queryByRole("group", { name: "Confirm import" })).toBeNull();
    window.removeEventListener(FUNCTION_CHANGED_EVENT, changed);
  });

  it("un fichier refusé : le message du service est affiché dans le menu, rien ne se recharge", async () => {
    vi.spyOn(ghidraInterop, "importSarif").mockRejectedValue(new InteropApiError("invalid-sarif", "This file is not a valid annotations file.", 422));
    const changed = vi.fn();
    window.addEventListener(FUNCTION_CHANGED_EVENT, changed);
    render(<ExportMenu projectId="p1" capabilities={gate(ALL)} />);
    const user = userEvent.setup();
    await openMenu(user);
    await user.upload(screen.getByLabelText("Annotations file"), sarif());
    await user.click(within(await screen.findByRole("group", { name: "Confirm import" })).getByRole("button", { name: "Import" }));
    expect((await screen.findByRole("alert")).textContent).toBe("This file is not a valid annotations file.");
    expect(screen.queryByText(IMPORT_DONE)).toBeNull();
    expect(changed).not.toHaveBeenCalled();
    window.removeEventListener(FUNCTION_CHANGED_EVENT, changed);
  });

  it("Échap pendant la confirmation annule l'import", async () => {
    const importCall = vi.spyOn(ghidraInterop, "importSarif");
    render(<ExportMenu projectId="p1" capabilities={gate(ALL)} />);
    const user = userEvent.setup();
    await openMenu(user);
    await user.upload(screen.getByLabelText("Annotations file"), sarif());
    await screen.findByRole("group", { name: "Confirm import" });
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("group", { name: "Confirm import" })).toBeNull();
    expect(importCall).not.toHaveBeenCalled();
  });
});

describe("filenameFromDisposition", () => {
  it("lit filename, filename* et ignore tout chemin", () => {
    expect(filenameFromDisposition('attachment; filename="prog.gzf"', "x")).toBe("prog.gzf");
    expect(filenameFromDisposition("attachment; filename=prog.sarif", "x")).toBe("prog.sarif");
    expect(filenameFromDisposition("attachment; filename*=UTF-8''a%20b-c.zip", "x")).toBe("a b-c.zip");
    expect(filenameFromDisposition('attachment; filename="../../etc/passwd"', "x")).toBe("passwd");
    expect(filenameFromDisposition(null, "program.gzf")).toBe("program.gzf");
    expect(filenameFromDisposition("attachment", "program.gzf")).toBe("program.gzf");
  });
});

describe("ghidraInterop — requêtes", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("export : GET ?format=, Blob et nom de Content-Disposition ; repli sur un nom par défaut", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response("zip", { status: 200, headers: { "Content-Disposition": 'attachment; filename="prog-c.zip"' } }))
      .mockResolvedValueOnce(new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const first = await ghidraInterop.export("p 1", "c");
    expect(fetchMock.mock.calls[0][0]).toBe("/api/uv/projects/p%201/export?format=c");
    expect(first.filename).toBe("prog-c.zip");
    expect(await first.blob.text()).toBe("zip");
    expect((await ghidraInterop.export("p1", "sarif")).filename).toBe("program.sarif");
  });

  it("export : l'erreur du service garde son code et son message", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: { code: "project-not-ready", message: "The project is not ready." } }), { status: 409 })));
    await expect(ghidraInterop.export("p1", "gzf")).rejects.toMatchObject({ code: "project-not-ready", message: "The project is not ready.", status: 409 });
  });

  it("importSarif : POST multipart, champ file", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ imported: true, epoch: 2, functions: 5 }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const result = await ghidraInterop.importSarif("p1", new File(["{}"], "n.sarif"));
    expect(result).toEqual({ imported: true, epoch: 2, functions: 5 });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/uv/projects/p1/import-sarif");
    expect(init.method).toBe("POST");
    expect(((init.body as FormData).get("file") as File).name).toBe("n.sarif");
  });
});
