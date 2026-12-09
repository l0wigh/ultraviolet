/**
 * Bloc Types sur le chemin Rizin : « Change type… » (préremplissage,
 * autocomplétion, erreurs), renommage d'une variable, refus `422` retenu par
 * famille de cible, raccourci Y ignoré dans un champ, undo et redo d'un
 * `retype`, et refus `409 shared-location`.
 *
 * Le C vient de `rz/decompile` : un intercepteur **local** à ce fichier sert une
 * fonction courte dont les variables portent des cibles `/rz-var/…`, celles que
 * l'éditeur en ligne sait éditer.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const MAIN = "/function/0x1000:Code_x86_64";
const VARIABLE = "/rz-var/0x1000/3";
const OTHER = "/rz-var/0x1000/4";

const project = {
  id: "p1",
  name: "ls",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "rizin" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

const CODE = ["int main(void)", "{", "    int var_3 = helper();", "    int var_4 = var_3;", "    return var_4;", "}"].join("\n");

function decompilePayload(functionId: string) {
  return {
    function: functionId,
    code: CODE,
    lines: [{ addresses: ["0x1000"] }, { addresses: [] }, { addresses: ["0x1004"] }, { addresses: ["0x1008"] }, { addresses: ["0x100c"] }, { addresses: [] }],
    spans: [
      { line: 2, start: 8, end: 13, token: "c.variable", target: VARIABLE },
      { line: 2, start: 16, end: 22, token: "c.function", target: "/function/0x1010:Code_x86_64" },
      { line: 3, start: 8, end: 13, token: "c.variable", target: OTHER },
      { line: 3, start: 16, end: 21, token: "c.variable", target: VARIABLE },
    ],
  };
}

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

/** Intercepteur local : seul `rz/decompile` est détourné (le reste vient du faux service). */
function serveDecompile(): () => number {
  const inner = window.fetch;
  let fetched = 0;
  window.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const path = url.replace(/^https?:\/\/[^/]+/, "");
    if (path.startsWith("/api/uv/rz/decompile")) {
      fetched += 1;
      const functionId = decodeURIComponent(new URLSearchParams(path.split("?")[1] ?? "").get("function") ?? MAIN);
      return jsonResponse(decompilePayload(functionId));
    }
    return inner(input, init);
  }) as typeof window.fetch;
  return () => fetched;
}

async function openWorkspace(options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [project],
    functionCount: 3,
    artifactDelayMs: 0,
    currentValues: {
      [VARIABLE]: { name: "var_3", type: "generic64_t" },
      [OTHER]: { name: "var_4", type: "int64_t" },
    },
    ...options,
  }).install();
  const decompiles = serveDecompile();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await waitFor(() => expect(variableTarget(view)).toBeTruthy());
  return { service: fake, view, user: userEvent.setup(), decompiles };
}

function variableTarget(view: { container: HTMLElement }): Element | null {
  return view.container.querySelector(`[data-span-target="${VARIABLE}"]`);
}

/** Corps des intentions envoyées au service (le faux service garde le JSON brut). */
function editBodies(service: FakeService): unknown[] {
  return service.calls
    .filter((call) => call.method === "POST" && call.url === "/api/uv/edits")
    .map((call) => (typeof call.body === "string" ? JSON.parse(call.body) : call.body));
}

it("propose « Change type… » sur une cible éditable, champ prérempli avec le type courant", async () => {
  const { view, user } = await openWorkspace();

  fireEvent.contextMenu(variableTarget(view)!);
  const item = await screen.findByRole("menuitem", { name: "Change type…" });
  expect(item.hasAttribute("disabled")).toBe(false);

  await user.click(item);
  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("generic64_t"));
});

it("autocomplète par préfixe, conserve les qualificatifs et applique int32_t *", async () => {
  const { view, user, service, decompiles } = await openWorkspace();

  fireEvent.contextMenu(variableTarget(view)!);
  await user.click(await screen.findByRole("menuitem", { name: "Change type…" }));
  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("generic64_t"));

  await user.clear(field);
  await user.type(field, "int3");
  const suggestions = await screen.findByLabelText("Type suggestions");
  expect(within(suggestions).getByRole("button", { name: /int32_t/ })).toBeTruthy();
  expect(within(suggestions).queryByRole("button", { name: /uint8_t/ })).toBeNull();

  await user.click(within(suggestions).getByRole("button", { name: /int32_t/ }));
  expect(field.value).toBe("int32_t");

  // les qualificatifs saisis à la main sont conservés
  await user.type(field, " *");
  expect(field.value).toBe("int32_t *");

  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() =>
    expect(editBodies(service)).toContainEqual({ action: "retype", target: VARIABLE, value: "int32_t *" }),
  );
  // l'epoch change : le C est relu
  await waitFor(() => expect(decompiles()).toBeGreaterThan(1));
});

it("accepte une expression de tableau uint8_t[16]", async () => {
  const { view, user, service } = await openWorkspace();

  fireEvent.contextMenu(variableTarget(view)!);
  await user.click(await screen.findByRole("menuitem", { name: "Change type…" }));
  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("generic64_t"));

  await user.clear(field);
  // `[` est un caractère de syntaxe pour userEvent : `[[` saisit un crochet
  await user.type(field, "uint8_t[[16]");
  expect(field.value).toBe("uint8_t[16]");
  await user.click(screen.getByRole("button", { name: "Save" }));

  await waitFor(() =>
    expect(editBodies(service)).toContainEqual({ action: "retype", target: VARIABLE, value: "uint8_t[16]" }),
  );
});

it("affiche sous le champ les erreurs unknown-type, invalid-type et type-conflict", async () => {
  const { view, user, service } = await openWorkspace({ retypeConflicts: ["uint8_t[16]"] });

  fireEvent.contextMenu(variableTarget(view)!);
  await user.click(await screen.findByRole("menuitem", { name: "Change type…" }));
  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("generic64_t"));

  // unknown-type
  await user.clear(field);
  await user.type(field, "intX_t");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Unknown type");

  // invalid-type
  await user.clear(field);
  await user.type(field, "int32_t **@");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("Cannot parse type expression"));

  // type-conflict
  await user.clear(field);
  // `[` est un caractère de syntaxe pour userEvent : `[[` saisit un crochet
  await user.type(field, "uint8_t[[16]");
  expect(field.value).toBe("uint8_t[16]");
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("does not fit this target"));

  // les trois tentatives ont été refusées : rien dans l'historique
  expect(editBodies(service)).toHaveLength(3);
  expect(service.editState().undo).toHaveLength(0);
  // Échap referme le champ (le focus doit être dans le champ)
  await user.click(field);
  await user.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByLabelText("New type")).toBeNull());
});

it("renomme une variable locale avec le même champ en ligne", async () => {
  const { view, user, service } = await openWorkspace();

  fireEvent.contextMenu(variableTarget(view)!);
  const item = await screen.findByRole("menuitem", { name: "Rename" });
  await user.click(item);

  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  expect(field.value).toBe("var_3");
  await user.clear(field);
  await user.type(field, "counter{Enter}");

  await waitFor(() =>
    expect(editBodies(service)).toContainEqual({ action: "rename", target: VARIABLE, value: "counter" }),
  );
});

it("affiche le refus 422 unsupported-target avec le message du service, sans rien écrire", async () => {
  const { view, user, service } = await openWorkspace({ unsupportedTargets: ["rz-var"] });

  fireEvent.contextMenu(variableTarget(view)!);
  await user.click(await screen.findByRole("menuitem", { name: "Change type…" }));
  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("generic64_t"));

  await user.click(screen.getByRole("button", { name: "Save" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("This build does not keep rz var edits yet");
  // le refus vient du service : rien dans l'historique
  expect(service.editState().undo).toHaveLength(0);
});

it("applique un retype par le menu, puis undo et redo portent le libellé du retype", async () => {
  const { view, user, service } = await openWorkspace();

  // la cible se choisit par le menu contextuel du C
  fireEvent.contextMenu(variableTarget(view)!);
  await user.click(await screen.findByRole("menuitem", { name: "Change type…" }));
  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("generic64_t"));

  await user.clear(field);
  await user.type(field, "int32_t *{Enter}");
  await waitFor(() =>
    expect(editBodies(service)).toContainEqual({ action: "retype", target: VARIABLE, value: "int32_t *" }),
  );

  const undo = (await screen.findByRole("button", { name: "Undo" })) as HTMLButtonElement;
  await waitFor(() => expect(undo.title).toBe("Undo: Retype var_3: generic64_t → int32_t *"));
  expect(undo.disabled).toBe(false);

  await user.click(undo);
  await waitFor(() => {
    const redo = screen.getByRole("button", { name: "Redo" }) as HTMLButtonElement;
    expect(redo.title).toBe("Redo: Retype var_3: generic64_t → int32_t *");
  });

  await user.click(screen.getByRole("button", { name: "Redo" }));
  await waitFor(() => {
    const again = screen.getByRole("button", { name: "Undo" }) as HTMLButtonElement;
    expect(again.title).toBe("Undo: Retype var_3: generic64_t → int32_t *");
  });
  expect(view.container.querySelector(".ptml")).toBeTruthy();
});

it("affiche le refus shared-location sans désactiver l'action, et les autres variables restent éditables", async () => {
  const { view, user, service } = await openWorkspace({ sharedLocations: [VARIABLE] });
  const other = view.container.querySelector(`[data-span-target="${OTHER}"]`) as HTMLElement;
  await waitFor(() => expect(other).toBeTruthy());

  // renommage de la variable à l'emplacement partagé : refus affiché
  fireEvent.contextMenu(variableTarget(view)!);
  await user.click(await screen.findByRole("menuitem", { name: "Rename" }));
  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "shared_name{Enter}");

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("This variable shares its location with 2 other variables");
  expect(service.editState().undo).toHaveLength(0);

  // contrairement au 422, l'entrée reste active pour la même cible
  await user.click(field);
  await user.keyboard("{Escape}");
  fireEvent.contextMenu(variableTarget(view)!);
  const again = await screen.findByRole("menuitem", { name: "Rename" });
  expect(again.hasAttribute("disabled")).toBe(false);
  expect(again.getAttribute("data-shortcut")).toBe("N");

  // Change type… affiche aussi le message, sans désactiver l'entrée
  fireEvent.contextMenu(variableTarget(view)!);
  await user.click(await screen.findByRole("menuitem", { name: "Change type…" }));
  const typeField = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(typeField.value).toBe("generic64_t"));
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("shares its location"));
  await user.keyboard("{Escape}");

  // une autre variable locale reste éditable
  fireEvent.contextMenu(other);
  const renameOther = await screen.findByRole("menuitem", { name: "Rename" });
  expect(renameOther.hasAttribute("disabled")).toBe(false);
  await user.click(renameOther);
  const otherField = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(otherField);
  await user.type(otherField, "other_name{Enter}");
  await waitFor(() =>
    expect(editBodies(service)).toContainEqual({ action: "rename", target: OTHER, value: "other_name" }),
  );
});
