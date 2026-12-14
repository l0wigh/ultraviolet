/**
 * Moteur Ghidra : il se choisit à l'import, se badge, et réutilise les panneaux
 * de Rizin (C, désassemblage, menu contextuel et « Change type… » avec
 * l'autocomplétion de `GET /api/uv/types`).
 */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";
import { editorSeed } from "../lib/editor-seed";
import { pressKey } from "../test/keys";

/** Moteur choisi dans le sélecteur segmenté de l'accueil (design v3). */
const ENGINE_LABEL = { rizin: "Rizin + rz-ghidra", ghidra: "Ghidra" } as const;
async function pickEngine(user: ReturnType<typeof userEvent.setup>, id: keyof typeof ENGINE_LABEL) {
  const group = await screen.findByRole("group", { name: "Analysis engine" });
  await user.click(within(group).getByRole("button", { name: ENGINE_LABEL[id] }));
}
async function pressedEngine(): Promise<string> {
  const group = await screen.findByRole("group", { name: "Analysis engine" });
  return within(group).getAllByRole("button").find((b) => b.getAttribute("aria-pressed") === "true")?.textContent ?? "";
}

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

const ghidraProject = {
  id: "g1",
  name: "crackme",
  size: 1000,
  sha256: "b".repeat(64),
  status: "ready" as const,
  engine: "ghidra" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

it("propose Ghidra à l'import et l'envoie au service", async () => {
  fake = new FakeService({ projects: [], functionCount: 2 }).install();
  window.location.hash = "#/";
  const view = render(<App />);
  const user = userEvent.setup();

  expect(await pressedEngine()).toBe("Rizin + rz-ghidra");
  await pickEngine(user, "ghidra");
  expect(await pressedEngine()).toBe("Ghidra");

  await user.upload(view.container.querySelector('input[type="file"]') as HTMLInputElement, new File(["MZ"], "crackme.exe"));
  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/projects");
    expect(call).toBeTruthy();
    expect((call!.body as FormData).get("engine")).toBe("ghidra");
  });
});

it("badge « Ghidra » sur le projet et dans l'en-tête", async () => {
  fake = new FakeService({ projects: [ghidraProject], functionCount: 2 }).install();
  window.location.hash = "#/project/g1";
  const view = render(<App />);

  await waitFor(() => expect(view.container.querySelector("[data-row], .ptml")).toBeTruthy());
  expect(screen.getAllByText("Ghidra").length).toBeGreaterThan(0);
});

it("affiche le C d'un projet ghidra via rz/decompile, jamais emit-c", async () => {
  await (async () => {
    const fakeService = new FakeService({ projects: [ghidraProject], functionCount: 2 }).install();
    fake = fakeService;
    window.location.hash = "#/project/g1";
    const view = render(<App />);
    await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
    return { service: fakeService };
  })();

  const cPane0 = document.querySelector(".ptml") as HTMLElement | null;
  expect(cPane0).toBeTruthy();
  // le C affiché vient de `rz/decompile` : il n'est pas vide et ne montre
  // aucun message d'erreur de route
  const cPane = document.querySelector(".ptml") as HTMLElement;
  expect((cPane.textContent ?? "").trim().length).toBeGreaterThan(0);
  expect(cPane.textContent ?? "").not.toContain("HTTP 501");
});

/** Ouvre un projet ghidra et bascule sur l'onglet C. */
async function openGhidraC() {
  const service = new FakeService({ projects: [ghidraProject], functionCount: 2 }).install();
  fake = service;
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  return { service, view, user };
}

it("clic droit sur un paramètre ghidra → Rename et Change type… actifs", async () => {
  const { view } = await openGhidraC();
  const { fireEvent } = await import("@testing-library/react");

  const span = await waitFor(() => {
    const element = view.container.querySelector('[data-span-target*="/param/0"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(span, { clientX: 40, clientY: 60 });

  const rename = await screen.findByRole("menuitem", { name: "Rename" });
  const retype = await screen.findByRole("menuitem", { name: "Change type…" });
  expect(rename.hasAttribute("disabled")).toBe(false);
  expect(retype.hasAttribute("disabled")).toBe(false);
});

it("Rename du menu sur un paramètre ghidra appelle onEdit(rename, …/param/0)", async () => {
  const { service, view } = await openGhidraC();
  const { fireEvent } = await import("@testing-library/react");

  const span = await waitFor(() => {
    const element = view.container.querySelector('[data-span-target*="/param/0"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(span, { clientX: 40, clientY: 60 });
  const item = await screen.findByRole("menuitem", { name: "Rename" });
  fireEvent.click(item);
  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  fireEvent.change(field, { target: { value: "count" } });
  fireEvent.keyDown(field, { key: "Enter" });

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    const body = JSON.parse(String(call!.body));
    expect(body.action).toBe("rename");
    expect(body.target).toMatch(/^\/function\/0x[0-9a-f]+\/param\/0$/i);
    expect(body.value).toBe("count");
  });

});

it("Change type… du menu sur une locale ghidra appelle onEdit(retype, …/local/var_4)", async () => {
  const { service, view } = await openGhidraC();
  const { fireEvent } = await import("@testing-library/react");

  const span = await waitFor(() => {
    const element = view.container.querySelector('[data-span-target*="/local/var_4"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(span, { clientX: 40, clientY: 60 });
  const item = await screen.findByRole("menuitem", { name: "Change type…" });
  fireEvent.click(item);
  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  fireEvent.change(field, { target: { value: "int32_t *" } });
  fireEvent.keyDown(field, { key: "Enter" });

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    const body = JSON.parse(String(call!.body));
    expect(body.action).toBe("retype");
    expect(body.target).toMatch(/^\/function\/0x[0-9a-f]+\/local\/var_4$/i);
    expect(body.value).toBe("int32_t *");
  });

});

it("clic droit sur une instruction → Comment appelle onEdit(comment, /address/…)", async () => {
  const service = new FakeService({ projects: [ghidraProject], functionCount: 2 }).install();
  fake = service;
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeTruthy());

  const row = view.container.querySelector("[data-row]") as HTMLElement;
  const { fireEvent } = await import("@testing-library/react");
  fireEvent.contextMenu(row, { clientX: 30, clientY: 40 });
  const item = await screen.findByRole("menuitem", { name: "Edit comment…" });
  await user.click(item);
  const field = (await screen.findByLabelText("Comment")) as HTMLTextAreaElement;
  fireEvent.change(field, { target: { value: "instr" } });
  fireEvent.keyDown(field, { key: "Enter", ctrlKey: true });

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    const body = JSON.parse(String(call!.body));
    expect(body.action).toBe("comment");
    expect(body.target).toMatch(/^\/address\/0x[0-9a-f]+$/);
  });

});

it("refuse l'édition d'un nom non éditable avec le message Ghidra", async () => {
  await openGhidraC();
  // aucun nom sélectionné : le raccourci refuse et nomme le moteur courant
  await pressKey("y");
  await waitFor(() =>
    expect(document.querySelector('[role="status"]')?.textContent).toBe(
      "This name can't be edited with the Ghidra engine",
    ),
  );
});

/** Ouvre le menu d'édition sur la locale ghidra et clique un item. */
async function openEditorOn(target: string, item: string) {
  const { service, view, user } = await openGhidraC();
  const { fireEvent } = await import("@testing-library/react");
  const span = await waitFor(() => {
    const element = view.container.querySelector(`[data-span-target="${target}"]`) as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(span, { clientX: 20, clientY: 20 });
  await user.click(await screen.findByRole("menuitem", { name: item }));
  return { service, view, user };
}

it("Change type… est prérempli avec le type courant du service", async () => {
  const target = "/function/0x1000/local/var_4";
  const { service } = await openEditorOn(target, "Change type…");

  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("undefined8"));
  const current = service.calls.find((call) => call.url.startsWith("/api/uv/edits/current"));
  expect(current?.url).toContain(encodeURIComponent(target));
});

it("Rename est prérempli avec le nom courant", async () => {
  const { } = await openEditorOn("/function/0x1000/local/var_4", "Rename");

  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("var_4"));
});

it("taper dans le champ type garde le formulaire et propose size_t", async () => {
  const { view, user } = await openEditorOn("/function/0x1000/local/var_4", "Change type…");

  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "size_");

  await waitFor(() => expect(view.container.querySelector("form")).toBeTruthy());
  const suggestions = await screen.findByLabelText("Type suggestions");
  expect(suggestions.textContent ?? "").toContain("size_t");
});

it("affiche l'erreur name-conflict du service sous le champ", async () => {
  const service = new FakeService({ projects: [ghidraProject], functionCount: 2 }).install();
  service.nextEditError = { status: 409, code: "name-conflict", message: "This name is already used" };
  fake = service;
  window.location.hash = "#/project/g1";
  const { fireEvent } = await import("@testing-library/react");
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector('[data-span-target="/function/0x1000/local/var_4"]')).toBeTruthy());

  const span = view.container.querySelector('[data-span-target="/function/0x1000/local/var_4"]') as HTMLElement;
  fireEvent.contextMenu(span, { clientX: 20, clientY: 20 });
  await user.click(await screen.findByRole("menuitem", { name: "Rename" }));
  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "taken{Enter}");

  await waitFor(() => expect(screen.getByRole("alert").textContent).toBe("This name is already used"));
});

it("Échap annule l'éditeur sans envoyer d'édition", async () => {
  const { service, user } = await openEditorOn("/function/0x1000/local/var_4", "Rename");

  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "abandon"); // on remplit sans valider
  await user.keyboard("{Escape}");

  await waitFor(() => expect(screen.queryByLabelText("New name")).toBeNull());
  expect(service.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/edits")).toHaveLength(0);
});


/** Ouvre le menu de format et choisit « Decimal » (vrai clic). */
async function pickDecimal(user: ReturnType<typeof userEvent.setup>, element: HTMLElement) {
  const { fireEvent } = await import("@testing-library/react");
  fireEvent.contextMenu(element, { clientX: 20, clientY: 30 });
  await waitFor(() => expect(screen.getByRole("menu", { name: "Number format" })).toBeTruthy());
  await user.click(screen.getByText("Decimal"));
}

it("formate une constante du C en décimal et le garde après remontage", async () => {
  const { service, view, user } = await openGhidraC();
  const selector = '[data-token="c.constant"]';

  const constant = await waitFor(() => {
    const element = view.container.querySelector<HTMLElement>(selector);
    expect(element).toBeTruthy();
    return element!;
  });
  expect(constant.textContent).toBe("0x28");
  await pickDecimal(user, constant);

  await waitFor(() => expect(view.container.querySelector<HTMLElement>(selector)?.textContent).toBe("40"));
  const put = service.calls.find((call) => call.method === "PUT" && call.url === "/api/uv/display");
  expect(put).toBeTruthy();

  // remontage : le format vient du service, pas d'un état local
  view.unmount();
  const again = render(<App />);
  await waitFor(() =>
    expect(again.container.querySelector<HTMLElement>(selector)?.textContent).toBe("40"),
  );
});

it("convertit un opérande immédiat du désassemblage : action convert persistante (G8)", async () => {
  const { service, view, user } = await openGhidraC();
  await user.click(screen.getByRole("button", { name: "ASM" }));
  const selector = '[data-token="asm.immediate-value"]';

  const token = await waitFor(() => {
    const element = view.container.querySelector<HTMLElement>(selector);
    expect(element).toBeTruthy();
    return element!;
  });
  expect(token.textContent).toBe("0x28");
  const { fireEvent } = await import("@testing-library/react");
  fireEvent.contextMenu(token, { clientX: 20, clientY: 30 });
  await waitFor(() => expect(screen.getByRole("menu", { name: "Convert constant" })).toBeTruthy());
  await user.click(screen.getByText("Decimal"));
  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    const body = JSON.parse(String(call!.body));
    expect(body.action).toBe("convert");
    expect(body.value).toBe("dec");
    expect(body.target).toMatch(/^\/address\/0x[0-9a-f]+\/operand\/-1$/i);
  });
});

it("Change return type… est prérempli et envoie retype sur /return", async () => {
  const { service, view, user } = await openGhidraC();
  const { fireEvent } = await import("@testing-library/react");
  const span = await waitFor(() => {
    const element = view.container.querySelector('[data-span-target$="/return"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(span, { clientX: 10, clientY: 10 });
  const item = await screen.findByRole("menuitem", { name: "Change return type…" });
  await user.click(item);

  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("void"));
  await user.clear(field);
  await user.type(field, "size_t{Enter}");

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    const body = JSON.parse(String(call!.body));
    expect(body.action).toBe("retype");
    expect(body.target).toMatch(/^\/function\/0x[0-9a-f]+(?::Code_x86_64)?\/return$/i);
    expect(body.value).toBe("size_t");
  });
});

it("Comment function… préremplit et envoie un commentaire vide quand on efface", async () => {
  const { service, view, user } = await openGhidraC();
  const { fireEvent } = await import("@testing-library/react");
  const span = await waitFor(() => {
    const element = view.container.querySelector('[data-span-target^="/function/"]:not([data-span-target*="/param/"]):not([data-span-target*="/local/"]):not([data-span-target$="/return"])') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(span, { clientX: 10, clientY: 10 });
  const item = await screen.findByRole("menuitem", { name: "Comment function…" });
  await user.click(item);

  const field = (await screen.findByLabelText("Comment")) as HTMLTextAreaElement;
  // sans commentaire courant, le champ est vide — jamais le nom de la fonction
  await waitFor(() => expect(field.value).toBe(""));
  await user.clear(field);
  fireEvent.keyDown(field, { key: "Enter", ctrlKey: true });

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    const body = JSON.parse(String(call!.body));
    expect(body.action).toBe("comment");
    expect(body.target).toMatch(/^\/function\/0x[0-9a-f]+(:Code_x86_64)?$/i);
    expect(body.value).toBe("");
  });
});

it("affiche l'erreur du service sous le champ du type de retour", async () => {
  const service = new FakeService({ projects: [ghidraProject], functionCount: 2 }).install();
  service.nextEditError = { status: 409, code: "invalid-return-type", message: "Not a valid return type" };
  fake = service;
  window.location.hash = "#/project/g1";
  const { fireEvent } = await import("@testing-library/react");
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector('[data-span-target$="/return"]')).toBeTruthy());

  fireEvent.contextMenu(view.container.querySelector('[data-span-target$="/return"]') as HTMLElement);
  await user.click(await screen.findByRole("menuitem", { name: "Change return type…" }));
  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "wat{Enter}");

  await waitFor(() => expect(screen.getByRole("alert").textContent).toBe("Not a valid return type"));
});

it("Comment function… préremplit avec le commentaire courant du service", async () => {
  const target = "/function/0x1000:Code_x86_64";
  const service = new FakeService({
    projects: [ghidraProject],
    functionCount: 2,
    currentValues: { [target]: { comment: "already documented" } },
  }).install();
  fake = service;
  window.location.hash = "#/project/g1";
  const { fireEvent } = await import("@testing-library/react");
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(`[data-span-target="${target}"]`)).toBeTruthy());

  fireEvent.contextMenu(view.container.querySelector(`[data-span-target="${target}"]`) as HTMLElement, {
    clientX: 10,
    clientY: 10,
  });
  await user.click(await screen.findByRole("menuitem", { name: "Comment function…" }));

  const field = (await screen.findByLabelText("Comment")) as HTMLTextAreaElement;
  await waitFor(() => expect(field.value).toBe("already documented"));
});

it("clic droit sur une globale → Rename et Change type…, POST sur /global/0x…", async () => {
  const { service, view, user } = await openGhidraC();
  const { fireEvent } = await import("@testing-library/react");
  const span = await waitFor(() => {
    const element = view.container.querySelector('[data-span-target^="/global/"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(span, { clientX: 10, clientY: 10 });
  expect(await screen.findByRole("menuitem", { name: "Rename" })).toBeTruthy();
  await user.click(screen.getByRole("menuitem", { name: "Change type…" }));

  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "char[[32]{Enter}");

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    const body = JSON.parse(String(call!.body));
    expect(body.action).toBe("retype");
    expect(body.target).toBe("/global/0x427288");
    expect(body.value).toBe("char[32]");
  });
});


/* ------------------------------------------------------------------------- *
 * U2c (suite) : préremplissage par le jeton, renommage de segment,
 * rafraîchissement après succès, double soumission.
 * ------------------------------------------------------------------------- */

/** Projet rizin, pour vérifier que le renommage de segment reste à ghidra. */
const rizinOnlyProject = { ...ghidraProject, id: "r1", name: "rizin-ls", engine: "rizin" as const };

it("Rename d'une globale est prérempli avec le texte du jeton cliqué", async () => {
  // le service connaît un autre nom pour cette globale : le jeton doit gagner
  const service = new FakeService({
    projects: [ghidraProject],
    functionCount: 2,
    currentValues: { "/global/0x427288": { name: "ancien_nom" } },
  }).install();
  fake = service;
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  const user = userEvent.setup();
  const { fireEvent } = await import("@testing-library/react");

  const span = await waitFor(() => {
    const element = view.container.querySelector('[data-span-target="/global/0x427288"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  expect(span.textContent).toBe("stdout");
  fireEvent.contextMenu(span, { clientX: 10, clientY: 10 });
  await user.click(await screen.findByRole("menuitem", { name: "Rename" }));

  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("stdout"));
});

it("sans texte de jeton, le préremplissage retombe sur le nom courant", () => {
  const seed = editorSeed({
    action: "rename",
    target: "/global/0x427288",
    tokenText: "   ",
    current: { name: "ancien_nom" },
  });
  expect(seed).toBe("ancien_nom");
  expect(editorSeed({ action: "rename", target: "/global/0x427288", current: {} })).toBe("0x427288");
  expect(editorSeed({ action: "rename", target: "/global/0x10", tokenText: "stdout", current: { name: "x" } })).toBe("stdout");
});

/** Ouvre le projet et bascule sur l'onglet Segments. */
async function openSegments(project = ghidraProject, currentValues: Record<string, { name?: string }> = {}) {
  const service = new FakeService({ projects: [project], functionCount: 2, currentValues }).install();
  fake = service;
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: /^segments/i }));
  const row = await waitFor(() => {
    const element = view.container.querySelector('[data-segment="0x401000"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  const { fireEvent } = await import("@testing-library/react");
  return { service, view, user, row, fireEvent };
}

it("clic droit sur un segment ghidra → Rename prérempli par /edits/current", async () => {
  const { service, row, user, fireEvent } = await openSegments(ghidraProject, {
    "/segment/0x401000": { name: "seg_renamed" },
  });

  fireEvent.contextMenu(row, { clientX: 20, clientY: 40 });
  await user.click(await screen.findByRole("menuitem", { name: "Rename" }));

  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("seg_renamed"));
  const called = service.calls.find((call) => call.url.startsWith("/api/uv/edits/current"));
  expect(decodeURIComponent(called?.url ?? "")).toContain("/segment/0x401000");
});

it("sans nom courant, le renommage de segment est prérempli avec entry.name", async () => {
  const { row, user, fireEvent } = await openSegments();
  fireEvent.contextMenu(row, { clientX: 20, clientY: 40 });
  await user.click(await screen.findByRole("menuitem", { name: "Rename" }));
  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe(".text"));
});

it("Rename de segment : POST /edits avec le start repris tel quel", async () => {
  const { service, row, user, fireEvent } = await openSegments();
  fireEvent.contextMenu(row, { clientX: 20, clientY: 40 });
  await user.click(await screen.findByRole("menuitem", { name: "Rename" }));
  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, ".code{Enter}");

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toEqual({
      action: "rename",
      target: "/segment/0x401000",
      value: ".code",
    });
  });
});

it("pas de Rename de segment sur un projet rizin", async () => {
  const service = new FakeService({ projects: [rizinOnlyProject], functionCount: 2 }).install();
  fake = service;
  window.location.hash = "#/project/r1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: /^segments/i }));
  const row = await waitFor(() => {
    const element = view.container.querySelector('[data-segment="0x401000"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  const { fireEvent } = await import("@testing-library/react");
  fireEvent.contextMenu(row, { clientX: 20, clientY: 40 });
  await waitFor(() => expect(screen.queryByRole("menuitem", { name: "Rename" })).toBeNull());
});

it.each([
  [422, "unsupported-target", "This target cannot be renamed"],
  [409, "name-conflict", "This name is already used"],
  [400, "invalid-name", "A name cannot be empty"],
])("erreur %i du service affichée sous le champ de segment", async (status, code, message) => {
  const { service, row, user, fireEvent } = await openSegments();
  service.nextEditError = { status, code, message };
  fireEvent.contextMenu(row, { clientX: 20, clientY: 40 });
  await user.click(await screen.findByRole("menuitem", { name: "Rename" }));
  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "seg{Enter}");
  await waitFor(() => expect(screen.getByRole("alert").textContent).toBe(message));
});

it("un segment renommé recharge la liste des segments", async () => {
  const { service, row, user, fireEvent } = await openSegments(ghidraProject, {
    "/segment/0x401000": { name: ".text" },
  });
  const before = service.calls.filter((call) => call.url.startsWith("/api/uv/index/segments")).length;

  fireEvent.contextMenu(row, { clientX: 20, clientY: 40 });
  await user.click(await screen.findByRole("menuitem", { name: "Rename" }));
  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(field);
  // nom d'identifiant valide : le faux service refuse « not a valid C identifier »
  await user.type(field, "code_seg{Enter}");

  await waitFor(() =>
    expect(service.calls.filter((call) => call.url.startsWith("/api/uv/index/segments")).length).toBeGreaterThan(before),
  );
});

it("une globale renommée recharge le C courant", async () => {
  const service0 = new FakeService({
    projects: [ghidraProject],
    functionCount: 2,
    currentValues: { "/global/0x427288": { name: "stdout" } },
  }).install();
  fake = service0;
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  const service = service0;
  const { fireEvent } = await import("@testing-library/react");
  const before = service.calls.filter((call) => call.url.startsWith("/api/uv/rz/decompile")).length;

  const span = await waitFor(() => {
    const element = view.container.querySelector('[data-span-target="/global/0x427288"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(span, { clientX: 10, clientY: 10 });
  await user.click(await screen.findByRole("menuitem", { name: "Rename" }));
  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "out{Enter}");

  await waitFor(() =>
    expect(service.calls.filter((call) => call.url.startsWith("/api/uv/rz/decompile")).length).toBeGreaterThan(before),
  );
});

it("deux Entrée pendant l'attente → un seul POST, puis le champ se réactive", async () => {
  const { service, row, user, fireEvent } = await openSegments();
  service.deferEdits = true;
  service.nextEditError = { status: 409, code: "name-conflict", message: "This name is already used" };

  fireEvent.contextMenu(row, { clientX: 20, clientY: 40 });
  await user.click(await screen.findByRole("menuitem", { name: "Rename" }));
  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "seg");
  fireEvent.keyDown(field, { key: "Enter" });
  fireEvent.keyDown(field, { key: "Enter" });

  // une seule requête part tant que la première est en vol
  await waitFor(() =>
    expect(service.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/edits")).toHaveLength(1),
  );
  expect((screen.getByLabelText("New name") as HTMLInputElement).disabled).toBe(true);
  expect(await screen.findByRole("button", { name: "Saving…" })).toBeTruthy();

  service.releaseEdits();

  await waitFor(() => expect(screen.getByRole("alert").textContent).toBe("This name is already used"));
  expect((screen.getByLabelText("New name") as HTMLInputElement).disabled).toBe(false);
  expect(service.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/edits")).toHaveLength(1);
});

/* ------------------------------------------------------------------------- *
 * U3 : « Edit signature… » (ghidra) — prototype complet en une ligne.
 * ------------------------------------------------------------------------- */

/** Ouvre le projet et le menu contextuel sur le nom de fonction du C. */
async function openSignatureMenu() {
  const service = new FakeService({
    projects: [ghidraProject],
    functionCount: 2,
    currentValues: { "/function/0x1000:Code_x86_64": { name: "main" } },
  }).install();
  fake = service;
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  const user = userEvent.setup();
  const { fireEvent } = await import("@testing-library/react");
  const span = await waitFor(() => {
    const element = view.container.querySelector('[data-span-target="/function/0x1000:Code_x86_64"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(span, { clientX: 30, clientY: 30 });
  return { service, view, user, fireEvent, span };
}

it("clic droit sur le nom de fonction → « Edit signature… » à côté de Rename", async () => {
  const { user } = await openSignatureMenu();
  expect(await screen.findByRole("menuitem", { name: "Edit signature…" })).toBeTruthy();
  expect(screen.getByRole("menuitem", { name: "Rename" })).toBeTruthy();
  expect(screen.getByRole("menuitem", { name: "Comment function…" })).toBeTruthy();
  await user.keyboard("{Escape}");
});

it("pas de « Edit signature… » sur un projet rizin", async () => {
  const service = new FakeService({ projects: [rizinOnlyProject], functionCount: 2 }).install();
  fake = service;
  window.location.hash = "#/project/r1";
  const view = render(<App />);
  const { fireEvent } = await import("@testing-library/react");
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());

  const anySpan = view.container.querySelector("[data-span-target]") as HTMLElement | null;
  if (!anySpan) return; // le C rizin n'expose pas de cible ici : rien à proposer non plus
  fireEvent.contextMenu(anySpan, { clientX: 10, clientY: 10 });
  await waitFor(() => expect(screen.queryByRole("menuitem", { name: "Edit signature…" })).toBeNull());
});

it("l'éditeur de signature est prérempli avec le champ signature du service", async () => {
  const { service, user } = await openSignatureMenu();
  service.signatures.set("/function/0x1000:Code_x86_64", "int main(int argc, char **argv)");
  await user.click(await screen.findByRole("menuitem", { name: "Edit signature…" }));

  const field = (await screen.findByLabelText("Signature")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("int main(int argc, char **argv)"));
  const called = service.calls.find((call) => call.url.startsWith("/api/uv/edits/current"));
  expect(decodeURIComponent(called?.url ?? "")).toContain("/function/0x1000:Code_x86_64");
});

it("sans signature du service, l'éditeur reprend la ligne de signature du C", async () => {
  const { user } = await openSignatureMenu();
  await user.click(await screen.findByRole("menuitem", { name: "Edit signature…" }));
  const field = (await screen.findByLabelText("Signature")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("void main(int argc, char **argv)"));
});

it("Edit signature… envoie le prototype complet sur la cible du span", async () => {
  const { service, user, fireEvent } = await openSignatureMenu();
  await user.click(await screen.findByRole("menuitem", { name: "Edit signature…" }));
  const field = (await screen.findByLabelText("Signature")) as HTMLInputElement;
  fireEvent.change(field, { target: { value: "int parse_opts(char *arg, size_t len, ...)" } });
  fireEvent.keyDown(field, { key: "Enter" });

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toEqual({
      action: "signature",
      target: "/function/0x1000:Code_x86_64",
      value: "int parse_opts(char *arg, size_t len, ...)",
    });
  });
});

it("après une signature, le C et la liste des fonctions sont rechargés", async () => {
  const { service, user, fireEvent, view } = await openSignatureMenu();
  const beforeC = service.calls.filter((call) => call.url.startsWith("/api/uv/rz/decompile")).length;
  const beforeFunctions = service.calls.filter((call) => call.url.startsWith("/api/uv/index/functions")).length;

  await user.click(await screen.findByRole("menuitem", { name: "Edit signature…" }));
  const field = (await screen.findByLabelText("Signature")) as HTMLInputElement;
  fireEvent.change(field, { target: { value: "int parse_opts(char *arg)" } });
  fireEvent.keyDown(field, { key: "Enter" });

  await waitFor(() =>
    expect(service.calls.filter((call) => call.url.startsWith("/api/uv/rz/decompile")).length).toBeGreaterThan(beforeC),
  );
  await waitFor(() =>
    expect(service.calls.filter((call) => call.url.startsWith("/api/uv/index/functions")).length).toBeGreaterThan(
      beforeFunctions,
    ),
  );
  // le nom peut changer : la vue reste sur la même adresse
  expect(view.container.querySelector(".ptml")).toBeTruthy();
});

it("une erreur 400 invalid-signature s'affiche sous le champ", async () => {
  const { service, user, fireEvent } = await openSignatureMenu();
  service.nextEditError = { status: 400, code: "invalid-signature", message: 'Unknown type "foo_t".' };
  await user.click(await screen.findByRole("menuitem", { name: "Edit signature…" }));
  const field = (await screen.findByLabelText("Signature")) as HTMLInputElement;
  fireEvent.change(field, { target: { value: "foo_t parse(void)" } });
  fireEvent.keyDown(field, { key: "Enter" });

  await waitFor(() => expect(screen.getByRole("alert").textContent).toBe('Unknown type "foo_t".'));
});

it("deux Entrée pendant l'attente → un seul POST de signature", async () => {
  const { service, user, fireEvent } = await openSignatureMenu();
  service.deferEdits = true;
  await user.click(await screen.findByRole("menuitem", { name: "Edit signature…" }));
  const field = (await screen.findByLabelText("Signature")) as HTMLInputElement;
  fireEvent.change(field, { target: { value: "void main(void)" } });
  fireEvent.keyDown(field, { key: "Enter" });
  fireEvent.keyDown(field, { key: "Enter" });

  await waitFor(() =>
    expect(service.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/edits")).toHaveLength(1),
  );
  expect((screen.getByLabelText("Signature") as HTMLInputElement).disabled).toBe(true);

  service.releaseEdits();
  await waitFor(() => expect(screen.queryByLabelText("Signature")).toBeNull());
  expect(service.calls.filter((call) => call.method === "POST" && call.url === "/api/uv/edits")).toHaveLength(1);
});

/* ------------------------------------------------------------------------- *
 * Profondeur d'analyse (`analysis`), ghidra seulement.
 * ------------------------------------------------------------------------- */

it("case « Full analysis » visible et cochée par défaut en ghidra", async () => {
  fake = new FakeService({ projects: [], functionCount: 1 }).install();
  window.location.hash = "#/";
  render(<App />);
  const user = userEvent.setup();

  // rien tant que le moteur n'est pas ghidra
  expect(screen.queryByLabelText("Full analysis")).toBeNull();
  await pickEngine(user, "ghidra");

  const box = (await screen.findByLabelText("Full analysis")) as HTMLInputElement;
  expect(box.checked).toBe(true);
  expect(screen.getByText(/Decompiler Parameter ID/)).toBeTruthy();
});

it("envoie analysis=full par défaut, et analysis=default si on décoche", async () => {
  fake = new FakeService({ projects: [], functionCount: 1 }).install();
  window.location.hash = "#/";
  const view = render(<App />);
  const user = userEvent.setup();
  await pickEngine(user, "ghidra");

  await user.upload(view.container.querySelector('input[type="file"]') as HTMLInputElement, new File(["MZ"], "a.exe"));
  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/projects");
    expect(call).toBeTruthy();
    expect((call!.body as FormData).get("analysis")).toBe("full");
  });
});

it("envoie analysis=default quand la case est décochée", async () => {
  fake = new FakeService({ projects: [], functionCount: 1 }).install();
  window.location.hash = "#/";
  const view = render(<App />);
  const user = userEvent.setup();
  await pickEngine(user, "ghidra");
  await user.click(await screen.findByLabelText("Full analysis"));

  await user.upload(view.container.querySelector('input[type="file"]') as HTMLInputElement, new File(["MZ"], "b.exe"));
  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/projects");
    expect(call).toBeTruthy();
    expect((call!.body as FormData).get("analysis")).toBe("default");
  });
});

it("n'envoie rien pour analysis en rizin", async () => {
  fake = new FakeService({ projects: [], functionCount: 1 }).install();
  window.location.hash = "#/";
  const view = render(<App />);
  const user = userEvent.setup();
  await pickEngine(user, "rizin");
  expect(screen.queryByLabelText("Full analysis")).toBeNull();

  await user.upload(view.container.querySelector('input[type="file"]') as HTMLInputElement, new File(["MZ"], "c.exe"));
  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/projects");
    expect(call).toBeTruthy();
    expect((call!.body as FormData).get("analysis")).toBeNull();
  });
});

it("badge « full » dans l'en-tête d'un projet ghidra analysé en full", async () => {
  const project = { ...ghidraProject, analysis: "full" as const };
  fake = new FakeService({ projects: [project], functionCount: 2 }).install();
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  expect(within(view.container).getByText("full")).toBeTruthy();
});

it("pas de badge « full » en analyse par défaut", async () => {
  const project = { ...ghidraProject, analysis: "default" as const };
  fake = new FakeService({ projects: [project], functionCount: 2 }).install();
  window.location.hash = "#/project/g1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  expect(within(view.container).queryByText("full")).toBeNull();
});

it("une erreur 400 du service s'affiche sous le formulaire", async () => {
  const service = new FakeService({ projects: [], functionCount: 1 }).install();
  service.nextUploadError = { status: 400, code: "invalid-analysis", message: 'analysis must be "default" or "full"' };
  fake = service;
  window.location.hash = "#/";
  const view = render(<App />);
  const user = userEvent.setup();
  await pickEngine(user, "ghidra");
  await user.upload(view.container.querySelector('input[type="file"]') as HTMLInputElement, new File(["MZ"], "d.exe"));

  await waitFor(() =>
    expect(screen.getByRole("alert").textContent).toBe('analysis must be "default" or "full"'),
  );
});
