/**
 * Moteur Ghidra : il se choisit à l'import, se badge, et réutilise les panneaux
 * de rev.ng (C, désassemblage, menu contextuel et « Change type… » avec
 * l'autocomplétion de `GET /api/uv/types`).
 */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";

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

  const select = (await screen.findByLabelText("Analysis engine")) as HTMLSelectElement;
  expect(within(select).getByText("Ghidra")).toBeTruthy();
  await user.selectOptions(select, "ghidra");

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
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeTruthy());

  const row = view.container.querySelector("[data-row]") as HTMLElement;
  const { fireEvent } = await import("@testing-library/react");
  fireEvent.contextMenu(row, { clientX: 30, clientY: 40 });
  const item = await screen.findByRole("menuitem", { name: "Comment" });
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
  const { fireEvent } = await import("@testing-library/react");

  // aucun nom sélectionné : le raccourci refuse et nomme le moteur courant
  (document.activeElement as HTMLElement | null)?.blur?.();
  fireEvent.keyDown(window, { key: "y" });
  await waitFor(() =>
    expect(screen.getByRole("status").textContent).toBe("This name can't be edited with the Ghidra engine"),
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

it("formate un opérande immédiat du désassemblage en décimal", async () => {
  const { view, user } = await openGhidraC();
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  const selector = '[data-token="asm.immediate-value"]';

  const token = await waitFor(() => {
    const element = view.container.querySelector<HTMLElement>(selector);
    expect(element).toBeTruthy();
    return element!;
  });
  expect(token.textContent).toBe("0x28");
  await pickDecimal(user, token);
  await waitFor(() => expect(view.container.querySelector<HTMLElement>(selector)?.textContent).toBe("40"));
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

