/**
 * Bloc Types : « Change type… » (préremplissage, autocomplétion, erreurs),
 * renommage d'une variable locale, refus `422` retenu par famille de cible,
 * raccourci Y ignoré dans un champ, undo et redo d'un `retype`.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { RZ_DISASM_FIXTURE } from "../test/rz-fixture";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

const VARIABLE = "/local-variable/0x1000:Code_x86_64/3";

async function openWorkspace(options: FakeServiceOptions = {}) {
  fake = new FakeService({
    projects: [
      {
        id: "p1",
        name: "ls",
        size: 1000,
        sha256: "a".repeat(64),
        status: "ready",
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 30 * 60 * 1000,
        elapsedMs: 10,
      },
    ],
    functionCount: 3,
    artifactDelayMs: 0,
    rzInstructions: RZ_DISASM_FIXTURE,
    ...options,
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await waitFor(() => expect(view.container.querySelector(`[data-action-context-location="${VARIABLE}"]`)).toBeTruthy());
  return { service: fake, view, user: userEvent.setup() };
}

function variableTarget(view: { container: HTMLElement }): Element {
  return view.container.querySelector(`[data-action-context-location="${VARIABLE}"]`)!;
}

/** Corps des intentions envoyées au service (le faux service garde le JSON brut). */
function editBodies(service: FakeService): unknown[] {
  return service.calls
    .filter((call) => call.method === "POST" && call.url === "/api/uv/edits")
    .map((call) => (typeof call.body === "string" ? JSON.parse(call.body) : call.body));
}

it("propose « Change type… » sur une cible editType, champ prérempli avec le type courant", async () => {
  const { view, user } = await openWorkspace();

  fireEvent.contextMenu(variableTarget(view));
  const item = await screen.findByRole("menuitem", { name: /Change type var_3/ });
  expect(item.hasAttribute("disabled")).toBe(false);

  await user.click(item);
  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("generic64_t"));
});

it("autocomplète par préfixe, conserve les qualificatifs et applique int32_t *", async () => {
  const { service, view, user } = await openWorkspace();

  fireEvent.contextMenu(variableTarget(view));
  await user.click(await screen.findByRole("menuitem", { name: /Change type var_3/ }));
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
  // l'epoch change : le code est rechargé
  await waitFor(() => expect(service.calls.filter((call) => call.url === "/api/uv/engine/api/artifact").length).toBeGreaterThan(1));
});

it("accepte une expression de tableau uint8_t[16]", async () => {
  const { service, view, user } = await openWorkspace();

  fireEvent.contextMenu(variableTarget(view));
  await user.click(await screen.findByRole("menuitem", { name: /Change type var_3/ }));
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
  const { service, view, user } = await openWorkspace({ retypeConflicts: ["uint8_t[16]"] });

  fireEvent.contextMenu(variableTarget(view));
  await user.click(await screen.findByRole("menuitem", { name: /Change type var_3/ }));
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
  const { service, view, user } = await openWorkspace();

  fireEvent.contextMenu(variableTarget(view));
  const item = await screen.findByRole("menuitem", { name: /Rename var_3/ });
  await user.click(item);

  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  expect(field.value).toBe("var_3");
  await user.clear(field);
  await user.type(field, "counter{Enter}");

  await waitFor(() =>
    expect(editBodies(service)).toContainEqual({ action: "rename", target: VARIABLE, value: "counter" }),
  );
});

it("désactive l'entrée du menu après un 422 unsupported-target, avec le message du service", async () => {
  const { view, user } = await openWorkspace({ unsupportedTargets: ["local-variable"] });

  fireEvent.contextMenu(variableTarget(view));
  await user.click(await screen.findByRole("menuitem", { name: /Change type var_3/ }));
  const field = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(field.value).toBe("generic64_t"));

  await user.click(screen.getByRole("button", { name: "Save" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("This build does not keep local variable edits yet");

  // le menu suivant ne propose plus l'action, mais explique pourquoi
  fireEvent.contextMenu(variableTarget(view));
  const again = await screen.findByRole("menuitem", { name: /Change type var_3/ });
  expect(again.hasAttribute("disabled")).toBe(true);
  expect(again.getAttribute("title")).toContain("does not keep local variable edits");
});

it("ignore le raccourci Y dans un champ de saisie", async () => {
  const { view, user } = await openWorkspace();

  const filter = screen.getByLabelText("Filter functions") as HTMLInputElement;
  await user.click(filter);
  await user.type(filter, "y");

  expect(screen.queryByLabelText("New type")).toBeNull();
  expect(view.container.querySelector('[data-action-context-location="/local-variable/0x1000:Code_x86_64/3"]')).toBeTruthy();
});

it("applique Y hors champ, puis undo et redo portent le libellé du retype", async () => {
  const { service, view, user } = await openWorkspace();

  // survol de la cible puis raccourci Y (comme dans IDA)
  fireEvent.mouseOver(variableTarget(view));
  fireEvent.keyDown(window, { key: "y" });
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
  const shared = "/local-variable/0x1000:Code_x86_64/3";
  const other = "/local-variable/0x1000:Code_x86_64/4";
  const { service, view, user } = await openWorkspace({ sharedLocations: [shared] });
  await waitFor(() =>
    expect(view.container.querySelector(`[data-action-context-location="${other}"]`)).toBeTruthy(),
  );

  // renommage de la variable à l'emplacement partagé : refus affiché
  fireEvent.contextMenu(view.container.querySelector(`[data-action-context-location="${shared}"]`)!);
  await user.click(await screen.findByRole("menuitem", { name: /Rename var_3/ }));
  const field = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(field);
  await user.type(field, "shared_name{Enter}");

  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe(
    "This variable shares its location with 2 other variables; rev.ng would apply the change to all of them.",
  );
  expect(service.editState().undo).toHaveLength(0);

  // contrairement au 422, l'entrée reste active pour la même cible
  await user.click(field);
  await user.keyboard("{Escape}");
  fireEvent.contextMenu(view.container.querySelector(`[data-action-context-location="${shared}"]`)!);
  const again = await screen.findByRole("menuitem", { name: /Rename var_3/ });
  expect(again.hasAttribute("disabled")).toBe(false);
  expect(again.getAttribute("data-shortcut")).toBe("N");

  // Change type… affiche aussi le message, sans désactiver l'entrée
  fireEvent.contextMenu(view.container.querySelector(`[data-action-context-location="${shared}"]`)!);
  await user.click(await screen.findByRole("menuitem", { name: /Change type var_3/ }));
  const typeField = (await screen.findByLabelText("New type")) as HTMLInputElement;
  await waitFor(() => expect(typeField.value).toBe("generic64_t"));
  await user.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("shares its location"));
  await user.keyboard("{Escape}");

  // une autre variable locale reste éditable
  fireEvent.contextMenu(view.container.querySelector(`[data-action-context-location="${other}"]`)!);
  const renameOther = await screen.findByRole("menuitem", { name: /Rename var_4/ });
  expect(renameOther.hasAttribute("disabled")).toBe(false);
  await user.click(renameOther);
  const otherField = (await screen.findByLabelText("New name")) as HTMLInputElement;
  await user.clear(otherField);
  await user.type(otherField, "other_name{Enter}");
  await waitFor(() =>
    expect(editBodies(service)).toContainEqual({ action: "rename", target: other, value: "other_name" }),
  );
});
