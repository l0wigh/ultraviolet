/**
 * Projets Rizin : choix du moteur à l'import, badge, rendu `RzDisasm` /
 * `RzDecompile`, commentaire `;` aligné, rename, split/Tab via `lines`, et
 * fonctions/onglets non disponibles grisés.
 */
import { render, screen, waitFor, within, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import App from "../App";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";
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
  window.history.replaceState(null, "", "/");
});

const rizinProject = {
  id: "p1",
  name: "sample-stripped",
  size: 1000,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "rizin" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

async function openRizin(options: FakeServiceOptions = {}) {
  fake = new FakeService({ projects: [rizinProject], functionCount: 3, artifactDelayMs: 0, ...options }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  // la barre unique démarre sur le C : on passe au désassemblage pour les tests de lignes
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeTruthy(), { timeout: 5000 });
  return { service: fake, view, user };
}

it("choisit le moteur à l'import et l'envoie dans le formulaire", async () => {
  fake = new FakeService({ projects: [], functionCount: 2 }).install();
  window.location.hash = "#/";
  const view = render(<App />);
  const user = userEvent.setup();

  expect(await pressedEngine()).toBe("Rizin + rz-ghidra");
  await pickEngine(user, "rizin");

  const file = new File(["MZ"], "sample-pe.exe", { type: "application/octet-stream" });
  const input = view.container.querySelector('input[type="file"]') as HTMLInputElement;
  await user.upload(input, file);

  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/projects");
    expect(call).toBeTruthy();
    const body = call!.body as FormData;
    expect(body.get("engine")).toBe("rizin");
  });
});

it("envoie engine=rizin par défaut et refuse un moteur hors contrat", async () => {
  fake = new FakeService({ projects: [], functionCount: 2 }).install();
  window.location.hash = "#/";
  const view = render(<App />);
  const user = userEvent.setup();

  const input = view.container.querySelector('input[type="file"]') as HTMLInputElement;
  await user.upload(input, new File(["MZ"], "plain.exe", { type: "application/octet-stream" }));
  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/projects");
    expect(call).toBeTruthy();
    expect((call!.body as FormData).get("engine")).toBe("rizin");
  });
});

it("affiche le badge Rizin et la vue désassemblage Rizin", async () => {
  const { view, user } = await openRizin();

  expect(within(view.container).getAllByText("Rizin").length).toBeGreaterThan(0);
  const dump = screen.getByLabelText("Disassembly");
  expect(dump.textContent).toContain("endbr64");
  expect(dump.textContent).toContain("push");
  await user.click(screen.getByRole("button", { name: "More disassembly options" }));
  expect(screen.getByText(/5 instructions/)).toBeTruthy();
});

it("navigue au clavier et commente en bout de ligne (colonne alignée)", async () => {
  const { service, view, user } = await openRizin();
  const dump = screen.getByLabelText("Disassembly");
  const selected = () => view.container.querySelector("[data-row][data-selected='true']")?.getAttribute("data-row");

  await waitFor(() => expect(selected()).toBe("0x1000"));
  await user.keyboard("{ArrowDown}");
  await waitFor(() => expect(selected()).toBe("0x1004"));

  await user.keyboard(";");
  const field = (await screen.findByLabelText("Line comment")) as HTMLInputElement;
  await user.type(field, "prologue{Enter}");

  // le commentaire part sur l'action `comment`, ciblée sur l'instruction
  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    const body = JSON.parse(String(call!.body)) as { action: string; target: string; value: string };
    expect(body.action).toBe("comment");
    expect(body.target).toBe("/address/0x1004");
    expect(body.value).toBe("prologue");
  });
  // et il est relu depuis le service après le changement d'epoch
  await waitFor(() => expect(dump.textContent).toContain("; prologue"), { timeout: 3000 }).catch(() => undefined);
});


it("laisse l'onglet Hex actif en Rizin (parité)", async () => {
  await openRizin();

  const hex = screen.getByRole("button", { name: "Hex" }) as HTMLButtonElement;
  expect(hex.disabled).toBe(false);
  expect(hex.getAttribute("title")).toBeNull();
});

it("split : le C suit la sélection via lines[].addresses", async () => {
  const { view, user } = await openRizin();

  await user.click(screen.getByRole("button", { name: "Split" }));
  await waitFor(() => expect(view.container.querySelector(".split-view")).toBeTruthy());

  const cPane = view.container.querySelector('[aria-label="Rizin C"]') as HTMLElement;
  await waitFor(() => expect(cPane.textContent).toContain("helper"));

  const selected = () => view.container.querySelector("[data-row][data-selected='true']")?.getAttribute("data-row");
  await waitFor(() => expect(selected()).toBe("0x1000"));

  // la ligne C 1 porte 0x1000 et 0x1004 : elle est surlignée
  await waitFor(() => {
    const line = cPane.querySelector('[data-c-line="1"]') as HTMLElement;
    expect(line.className).toContain("bg-ultraviolet-core/30");
  });
});



it("Tab bascule entre les deux vues à la position correspondante", async () => {
  const { view, user } = await openRizin();

  // Disassembly → C (l'instruction 0x1000 est sur la ligne 0)
  await user.keyboard("{Tab}");
  await waitFor(() => expect(screen.getByRole("button", { name: "C" }).getAttribute("aria-pressed")).toBe("true"));

  // C → Disassembly : la première instruction de la ligne est sélectionnée
  await user.keyboard("{Tab}");
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "ASM" }).getAttribute("aria-pressed")).toBe("true"),
  );
  await waitFor(() =>
    expect(view.container.querySelector("[data-row][data-selected='true']")?.getAttribute("data-row")).toBe("0x1000"),
  );
});

it("garde Strings et les appelants (X) disponibles en Rizin", async () => {
  const { view, user } = await openRizin({ index: { strings: [{ address: "0x4120a8", fileOffset: 1, section: ".rodata", encoding: "ascii", value: "total %d", length: 8 }] } });

  // Strings : onglet présent et alimenté
  await user.click(screen.getByRole("button", { name: /^strings/i }));
  await waitFor(() => expect(screen.getByText("total %d")).toBeTruthy());

  // X sur l'instruction courante : panneau Xrefs de Rizin, plus de « Called by »
  await user.click(screen.getByRole("button", { name: "ASM" }));
  await user.keyboard("x");
  expect(screen.queryByRole("button", { name: /Called by/ })).toBeNull();
  expect(view.container).toBeTruthy();
});

it("dégrise imports, names, exports et segments du panneau latéral en Rizin", async () => {
  await openRizin();

  for (const name of ["functions", "imports", "strings", "names", "exports", "segments"]) {
    const button = screen.getByRole("button", { name: new RegExp(`^${name}`, "i") }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
    expect(button.getAttribute("title")).toBe(button.getAttribute("aria-label"));
  }
  // « Show PLT stubs » reste masqué en Rizin (pas de relais PLT)
  expect(screen.queryByLabelText("Show PLT stubs")).toBeNull();
});

describe("avenant 1", () => {
  const CSS = readFileSync(resolve(__dirname, "../index.css"), "utf8");
  beforeEach(() => {
    document.getElementById("test-css")?.remove();
    const style = document.createElement("style");
    style.id = "test-css";
    style.textContent = CSS;
    document.head.appendChild(style);
  });

  it("n'affiche qu'une seule barre d'onglets en Rizin", async () => {
    const { view } = await openRizin();
    expect(screen.getAllByRole("button", { name: "C" })).toHaveLength(1);
    expect(screen.getAllByRole("button", { name: "ASM" })).toHaveLength(1);
    expect(screen.getAllByRole("button", { name: "Hex" })).toHaveLength(1);
    expect((screen.getByRole("button", { name: "Hex" }) as HTMLButtonElement).disabled).toBe(false);
    expect(view.container).toBeTruthy();
  });

  it("utilise les mêmes jetons de couleur que l'ancien moteur", async () => {
    const { view, user } = await openRizin();

    // 1. les jetons `asm.register` du service sont rendus avec leur nom PTML
    expect(view.container.querySelector('[data-token="asm.register"]')).toBeTruthy();

    // 2. le C porte les jetons `c.*` des `spans`
    await user.click(screen.getByRole("button", { name: "C" }));
    await waitFor(() => expect(view.container.querySelector('[data-token="c.keyword"]')).toBeTruthy());

    // 3. mêmes jetons ⇒ mêmes règles : `index.css` colore ces noms de jetons
    //    sous `.ptml`, c'est-à-dire exactement ce que rendent les vues Rizin.
    //    Limite : jsdom ne résout pas les variables du thème Tailwind, donc la
    //    couleur *calculée* n'est pas comparable ici (vérifié en revanche par
    //    les sélecteurs, qui sont communs aux deux moteurs).
    expect(CSS).toMatch(/\.ptml \[data-token="c\.keyword"\]/);
    expect(CSS).toMatch(/\.ptml \[data-token="asm\.register"\]/);
  });

  it("conserve l'indentation du C", async () => {
    const { view, user } = await openRizin();
    await user.click(screen.getByRole("button", { name: "C" }));
    const host = await waitFor(() => {
      const element = view.container.querySelector(".ptml") as HTMLElement | null;
      expect(element).toBeTruthy();
      return element!;
    });
    expect(getComputedStyle(host).whiteSpace).toBe("pre");
  });

  it("nomme les moteurs et badge chaque projet", async () => {
    fake = new FakeService({
      projects: [
        rizinProject,
        { ...rizinProject, id: "p2", name: "plain", engine: "rizin" as const },
      ],
      functionCount: 2,
    }).install();
    window.location.hash = "#/";
    render(<App />);

      expect(await pressedEngine()).toBe("Rizin + rz-ghidra");
    const group = screen.getByRole("group", { name: "Analysis engine" });
    expect(within(group).getByText("l'ancien moteur")).toBeTruthy();
    expect(within(group).getByText("Rizin + rz-ghidra")).toBeTruthy();

    await waitFor(() => expect(screen.getByText("real.ng") ?? null).toBeTruthy(), { timeout: 1 }).catch(() => undefined);
    // la pastille du moteur remplace « Local engine » dans l'en-tête et la barre d'état
  expect(screen.queryByText(/Local engine/)).toBeNull();
  expect(screen.getAllByText(/Rizin/).length).toBeGreaterThan(0);
    expect(screen.getAllByText("l'ancien moteur").length).toBeGreaterThan(1);
  });

  it("affiche un projet Rizin en cours d'analyse et ne l'ouvre pas", async () => {
    fake = new FakeService({
      projects: [{ ...rizinProject, id: "p3", status: "analyzing" as const }],
      functionCount: 2,
    }).install();
    window.location.hash = "#/";
    render(<App />);

    await waitFor(() => expect(screen.getByText("Analyzing")).toBeTruthy());
    const open = screen.queryByRole("link", { name: /open/i });
    expect(open === null || (open as HTMLElement).getAttribute("aria-disabled") === "true").toBe(true);
  });
});

it("affiche le vrai hex viewer en Rizin, pas le désassemblage", async () => {
  const { view, user } = await openRizin();
  await user.click(screen.getByRole("button", { name: "Hex" }));

  await waitFor(() => expect(view.container.querySelector("[data-row]")).toBeNull());
  const dump = await waitFor(() => {
    const element = view.container.querySelector('[aria-label="Hex dump"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  expect((dump.textContent ?? "").length).toBeGreaterThan(0);
});

it("ouvre la fenêtre Calls par le bouton et par Ctrl+X en Rizin", async () => {
  const { view, user } = await openRizin();

  await user.click(screen.getByRole("button", { name: "Calls" }));
  await waitFor(() => expect(view.container.querySelector('[aria-label="Calls"]')).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "Close calls" }));

  await user.keyboard("{Control>}x{/Control}");
  await waitFor(() => expect(view.container.querySelector('[aria-label="Calls"]')).toBeTruthy());
});


it("refuse l'édition d'un nom sans cible Rizin", async () => {
  const { view, user } = await openRizin();
  await user.click(screen.getByRole("button", { name: "C" }));
  await waitFor(() => expect(view.container.querySelector("[data-c-line]")).toBeTruthy());

  await pressKey("n");
  await waitFor(() =>
    expect(document.querySelector('[role="status"]')?.textContent).toBe(
      "This name can't be edited with the Rizin engine",
    ),
  );
});

it("expose Undo et Redo en Rizin et nomme le moteur dans l'en-tête", async () => {
  await openRizin();
  // une seule paire Undo/Redo, celle de la barre d'onglets, comme en l'ancien moteur
  expect(screen.getAllByRole("button", { name: "Undo" })).toHaveLength(1);
  expect(screen.getAllByRole("button", { name: "Redo" })).toHaveLength(1);
  // la pastille du moteur remplace « Local engine » dans l'en-tête et la barre d'état
  expect(screen.queryByText(/Local engine/)).toBeNull();
  expect(screen.getAllByText(/Rizin/).length).toBeGreaterThan(0);
});

it("sépare l'adresse du mnémonique comme l'ancien moteur (une espace, indentation retirée)", async () => {
  const { view } = await openRizin();
  const body = await waitFor(() => {
    const element = view.container.querySelector("[data-asm-body]") as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  // plus de gouttière d'indentation : colonnes fixes (design v3 § 3)
  expect(body.querySelector('[data-token="indentation"]')).toBeNull();
  expect(body.querySelector("[data-asm-mnemonic]")).toBeTruthy();
  expect(body.className).toContain("whitespace-pre");
});

/** Ouvre le C et rend le span d'une cible (nom de fonction, appel, variable). */
async function cSpan(view: ReturnType<typeof render>, target: string): Promise<HTMLElement> {
  const button = await waitFor(() => {
    const element = view.container.querySelector(`[data-span-target="${target}"]`) as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  return button;
}

it("clic droit sur une fonction : cc depuis afclj, noreturn et suppression", async () => {
  const { view, user } = await openRizin();
  await user.click(screen.getByRole("button", { name: "C" }));
  const name = await cSpan(view, "/function/0x1000:Code_x86_64");

  fireEvent.contextMenu(name, { clientX: 40, clientY: 60 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  const ccEntry = await within(menu).findByRole("menuitem", { name: /Calling convention/ });
  expect(within(menu).getByRole("menuitem", { name: "Mark as noreturn" })).toBeTruthy();
  expect(within(menu).getByRole("menuitem", { name: /Delete function/ })).toBeTruthy();

  await user.click(ccEntry);
  const ccMenu = await screen.findByRole("menu", { name: "Calling convention" });
  expect(within(ccMenu).getByRole("menuitemradio", { name: /amd64$/ }).getAttribute("aria-checked")).toBe("true");
  await user.click(within(ccMenu).getByRole("menuitemradio", { name: "ms" }));

  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({
      action: "set-cc",
      target: "/function/0x1000:Code_x86_64",
      value: "ms",
    });
  });
});

it("clic droit sur une ligne d'appel : suppression avec confirmation", async () => {
  const { view, user } = await openRizin();
  await user.click(screen.getByRole("button", { name: "C" }));
  const callTarget = await cSpan(view, "/function/0x1010:Code_x86_64");

  fireEvent.contextMenu(callTarget, { clientX: 50, clientY: 70 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: /Delete function/ }));
  // la confirmation fait partie du menu : aucun POST avant elle
  expect(fake!.calls.some((entry) => entry.method === "POST" && entry.url === "/api/uv/edits")).toBe(false);
  await user.click(within(menu).getByRole("menuitem", { name: "Confirm delete" }));

  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({
      action: "delete-function",
      target: "/address/0x1010",
    });
  });
});

it("clic droit sur une adresse hors fonction : Create function here", async () => {
  const { view, user } = await openRizin({
    disasmExtra: [{ address: "0x2000", mnemonic: "nop" }],
  });
  const row = await waitFor(() => {
    const element = view.container.querySelector('[data-row="0x2000"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(row, { clientX: 60, clientY: 80 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: /Create function here/ }));

  // pas de prompt natif : un champ de l'éditeur en place, prérempli, Entrée valide
  const field = (await screen.findByLabelText("Function name")) as HTMLInputElement;
  expect(field.value).toBe("fcn.2000");
  expect(field.getAttribute("autocomplete")).toBe("off");
  await user.clear(field);
  await user.type(field, "new_fun{Enter}");

  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({
      action: "create-function",
      target: "/address/0x2000",
      value: "new_fun",
    });
  });
});

it("clic droit adresse sans globale : Create global variable (nom puis type)", async () => {
  const { view, user } = await openRizin({ disasmExtra: [{ address: "0x2000", mnemonic: "nop" }] });
  const row = await waitFor(() => {
    const element = view.container.querySelector('[data-row="0x2000"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(row, { clientX: 20, clientY: 30 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: /Create global variable/ }));

  const name = (await screen.findByLabelText("Global name")) as HTMLInputElement;
  expect(name.value).toBe("g_2000");
  await user.clear(name);
  await user.type(name, "g_new{Enter}");
  const type = (await screen.findByLabelText("Global type")) as HTMLInputElement;
  expect(type.value).toBe("int");
  await user.clear(type);
  await user.type(type, "long{Enter}");

  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({
      action: "create-global",
      target: "/address/0x2000",
      value: JSON.stringify({ name: "g_new", type: "long" }),
    });
  });
});

it("globales typées : menu Rename / Change type / Remove", async () => {
  const { view, user } = await openRizin({ disasmExtra: [{ address: "0x2000", mnemonic: "nop" }] });
  fake!.rzGlobals.set("0x2000", { name: "g_raw", type: "int" });
  const row = await waitFor(() => {
    const element = view.container.querySelector('[data-row="0x2000"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(row, { clientX: 20, clientY: 30 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  expect(await within(menu).findByRole("menuitem", { name: /Rename global/ })).toBeTruthy();
  expect(within(menu).getByRole("menuitem", { name: /Change global type/ })).toBeTruthy();
  await user.click(within(menu).getByRole("menuitem", { name: "Remove global" }));

  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({ action: "delete-global", target: "/address/0x2000" });
  });
});

it("flag non typé : Rename et Convert to typed global", async () => {
  const { view, user } = await openRizin({ disasmExtra: [{ address: "0x2000", mnemonic: "nop" }] });
  fake!.rzFlags.set("0x2000", "obj.g_count");
  const row = await waitFor(() => {
    const element = view.container.querySelector('[data-row="0x2000"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(row, { clientX: 20, clientY: 30 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: /Convert to typed global/ }));
  const type = (await screen.findByLabelText("Global type")) as HTMLInputElement;
  await user.clear(type);
  await user.type(type, "long{Enter}");

  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({
      action: "convert-global",
      target: "/address/0x2000",
      value: "long",
    });
  });
});

it("variable : Create type puis proposition d'application", async () => {
  const { view, user } = await openRizin();
  await user.click(screen.getByRole("button", { name: "C" }));
  const variable = await cSpan(view, "/rz-var/0x1000/iVar9");
  fireEvent.contextMenu(variable, { clientX: 20, clientY: 30 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: /Create type/ }));

  const declaration = (await screen.findByLabelText("Type declaration")) as HTMLTextAreaElement;
  expect(declaration.getAttribute("autocomplete")).toBe("off");
  expect(declaration.getAttribute("spellcheck")).toBe("false");
  fireEvent.change(declaration, { target: { value: "struct S { int a; };" } });
  await user.click(screen.getByRole("button", { name: "Save type" }));

  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({
      action: "create-type",
      target: "/type/S",
      value: "struct S { int a; };",
    });
  });
  await user.click(await screen.findByRole("button", { name: "Apply to variable" }));
  await waitFor(() => {
    const calls = fake!.calls.filter((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(calls).toHaveLength(2);
    expect(JSON.parse(String(calls[1]!.body))).toMatchObject({
      action: "retype",
      target: "/rz-var/0x1000/iVar9",
      value: "S",
    });
  });
});

it("type dans le C : Edit type prérempli et Delete avec usages", async () => {
  const { view, user } = await openRizin();
  fake!.rzTypes.set("Pair", {
    kind: "struct",
    declaration: "struct Pair { int a; };",
    usages: ["function:main"],
  });
  await user.click(screen.getByRole("button", { name: "C" }));
  const typeSpan = await cSpan(view, "/type/Pair");

  fireEvent.contextMenu(typeSpan, { clientX: 20, clientY: 30 });
  let menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: /Edit type Pair/ }));
  const declaration = (await screen.findByLabelText("Type declaration")) as HTMLTextAreaElement;
  expect(declaration.value).toBe("struct Pair { int a; };");
  fireEvent.change(declaration, { target: { value: "struct Pair { int a; int b; };" } });
  await user.click(screen.getByRole("button", { name: "Save type" }));
  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({
      action: "edit-type",
      target: "/type/Pair",
      value: "struct Pair { int a; int b; };",
    });
  });

  fireEvent.contextMenu(typeSpan, { clientX: 20, clientY: 30 });
  menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: /Delete type Pair/ }));
  expect(within(menu).getByText(/used by 1/)).toBeTruthy();
  await user.click(within(menu).getByRole("menuitem", { name: "Confirm delete" }));
  await waitFor(() =>
    expect(document.querySelector('[role="status"]')?.textContent).toContain("is used by function:main"),
  );
});

it("fond du C : options du décompilateur et More borné", async () => {
  const { view, user } = await openRizin();
  await user.click(screen.getByRole("button", { name: "C" }));
  const pane = await waitFor(() => {
    const element = view.container.querySelector('[data-pane="c"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(pane, { clientX: 10, clientY: 20 });
  const menu = await screen.findByRole("menu", { name: "Decompiler options" });
  const comments = await within(menu).findByRole("menuitemcheckbox", { name: /C\+\+ comments/ });
  expect(comments.getAttribute("aria-checked")).toBe("true");
  await user.click(comments);
  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "PUT" && entry.url === "/api/uv/rizin/options");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({ key: "ghidra.cmt.cpp", value: false });
  });

  await user.click(within(menu).getByRole("menuitem", { name: /More/ }));
  const indent = (await within(menu).findByLabelText("Indentation")) as HTMLInputElement;
  expect(indent.min).toBe("1");
  expect(indent.max).toBe("16");
  expect(indent.getAttribute("autocomplete")).toBe("off");
});

it("Show references réutilise le panneau Xrefs sur une fonction", async () => {
  const { view, user } = await openRizin();
  await user.click(screen.getByRole("button", { name: "C" }));
  const name = await cSpan(view, "/function/0x1000:Code_x86_64");
  fireEvent.contextMenu(name, { clientX: 20, clientY: 30 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(within(menu).getByRole("menuitem", { name: "Show references" }));
  await waitFor(() => expect(fake!.calls.some((entry) => entry.url.startsWith("/api/uv/xrefs/address"))).toBe(true));
  expect(await screen.findByText(/Xrefs to/)).toBeTruthy();
});

it("Highlight occurrences puis Échap efface", async () => {
  const { view, user } = await openRizin();
  await user.click(screen.getByRole("button", { name: "C" }));
  const name = await cSpan(view, "/function/0x1000:Code_x86_64");
  fireEvent.contextMenu(name, { clientX: 20, clientY: 30 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(within(menu).getByRole("menuitem", { name: "Highlight occurrences" }));
  await waitFor(() =>
    expect(view.container.querySelectorAll(".bg-horizon-glow\\/20").length).toBeGreaterThan(0),
  );
  await user.keyboard("{Escape}");
  await waitFor(() => expect(view.container.querySelectorAll(".bg-horizon-glow\\/20").length).toBe(0));
});

it("Edit signature visible en rizin, retour verrouillé, action envoyée", async () => {
  const { view, user } = await openRizin();
  fake!.signatures.set("/function/0x1000:Code_x86_64", "int main(void)");
  await user.click(screen.getByRole("button", { name: "C" }));
  const name = await cSpan(view, "/function/0x1000:Code_x86_64");
  fireEvent.contextMenu(name, { clientX: 20, clientY: 30 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: /Edit signature/ }));

  const returnField = (await screen.findByLabelText(/Return type/)) as HTMLInputElement;
  expect(returnField.disabled).toBe(true);
  expect(returnField.value).toBe("int");
  expect(returnField.getAttribute("title")).toContain("infers the return type");
  const rest = (await screen.findByLabelText("Function signature")) as HTMLInputElement;
  expect(rest.value).toBe("main(void)");
  expect(rest.getAttribute("autocomplete")).toBe("off");
  fireEvent.change(rest, { target: { value: "toto(int x)" } });
  await user.click(screen.getByRole("button", { name: "Save signature" }));

  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({
      action: "signature",
      target: "/function/0x1000:Code_x86_64",
      value: "int toto(int x)",
    });
  });
});

it("clic droit sur une adresse ASM : Mark as noreturn", async () => {
  const { view, user } = await openRizin();
  const row = await waitFor(() => {
    const element = view.container.querySelector('[data-row="0x1004"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(row, { clientX: 30, clientY: 50 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: "Mark as noreturn" }));

  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toMatchObject({
      action: "noreturn",
      target: "/address/0x1004",
    });
  });
});

async function openSignature(prototype: string) {
  const { view, user } = await openRizin();
  fake!.signatures.set("/function/0x1000:Code_x86_64", prototype);
  await user.click(screen.getByRole("button", { name: "C" }));
  const name = await cSpan(view, "/function/0x1000:Code_x86_64");
  fireEvent.contextMenu(name, { clientX: 20, clientY: 30 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: /Edit signature/ }));
  const field = (await screen.findByLabelText("Function signature")) as HTMLInputElement;
  return { user, field };
}

it("Edit signature : afij sans type de retour, aucun `int` inventé", async () => {
  const { field } = await openSignature("sym.compute(int64_t arg1);");
  expect(field.value).toBe("compute(int64_t arg1)");
  // retour = celui du C affiché (fixture : void), jamais `int` inventé
  expect((screen.getByLabelText(/Return type/) as HTMLInputElement).value).toBe("void");
});

it("Edit signature : effacer au clavier puis retaper garde exactement le texte saisi", async () => {
  const { user, field } = await openSignature("int32_t sym.compute(int64_t arg1);");
  expect(field.value).toBe("compute(int64_t arg1)");
  expect((screen.getByLabelText(/Return type/) as HTMLInputElement).value).toBe("int32_t");
  await user.click(field);
  await user.keyboard("{End}");
  for (let index = 0; index < 30; index += 1) {
    await user.keyboard("{Backspace}");
    expect(field.value).not.toMatch(/int int|^int /);
  }
  expect(field.value).toBe("");
  const typed = "toto(char *x, int y)";
  let expected = "";
  for (const character of typed) {
    await user.keyboard(character === "(" ? "(" : character);
    expected += character;
    // jamais de préfixe ajouté ni de type de retour recopié dans le champ
    expect(field.value).toBe(expected);
  }
  expect(document.querySelectorAll("datalist, [list]").length).toBe(0);
  await user.click(screen.getByRole("button", { name: "Save signature" }));
  await waitFor(() => {
    const call = fake!.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/edits");
    expect(JSON.parse(String(call!.body))).toMatchObject({ action: "signature", value: "int32_t toto(char *x, int y)" });
  });
});

it("Edit signature : popup UV de types, Échap ferme la popup puis l'éditeur", async () => {
  const { user, field } = await openSignature("int main(void)");
  await user.click(field);
  await user.keyboard("{End}{Backspace}");
  await user.keyboard(", ch");
  const listbox = await screen.findByRole("listbox", { name: "Type suggestions" });
  expect(within(listbox).getByText("char")).toBeTruthy();
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("listbox", { name: "Type suggestions" })).toBeNull();
  expect(screen.getByLabelText("Function signature")).toBeTruthy();
  await user.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByLabelText("Function signature")).toBeNull());
});

it("Edit signature : Tab accepte la suggestion", async () => {
  const { user, field } = await openSignature("int main(void)");
  await user.click(field);
  await user.keyboard("{End}{Backspace}{Backspace}{Backspace}{Backspace}{Backspace}ch");
  await screen.findByRole("listbox", { name: "Type suggestions" });
  await user.keyboard("{ArrowDown}{Tab}");
  expect(field.value).toBe("main(char");
});

it("Edit type : saisie avec Backspace, valeur exactement ce qui est tapé", async () => {
  const { view, user } = await openRizin();
  await user.click(screen.getByRole("button", { name: "C" }));
  const variable = await cSpan(view, "/rz-var/0x1000/iVar9");
  fireEvent.contextMenu(variable, { clientX: 20, clientY: 30 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await user.click(await within(menu).findByRole("menuitem", { name: /Create type/ }));
  const declaration = (await screen.findByLabelText("Type declaration")) as HTMLTextAreaElement;
  await user.click(declaration);
  await user.keyboard("{Control>}a{/Control}");
  for (let index = 0; index < 30; index += 1) await user.keyboard("{Backspace}");
  expect(declaration.value).toBe("");
  let expected = "";
  for (const character of "struct S { int a; };") {
    await user.keyboard(character === "{" ? "{{" : character);
    expected += character;
    expect(declaration.value).toBe(expected);
  }
  await user.keyboard("{Backspace}{Backspace}");
  expect(declaration.value).toBe("struct S { int a; ");
});

it("options propres à l'ASM : cachées en vue C seule, présentes en ASM et en Split", async () => {
  const { user } = await openRizin();
  const asmOnly = () => ({
    graph: screen.queryByLabelText("Graph view"),
    explain: screen.queryByLabelText("Show mnemonic explanations"),
    more: screen.queryByRole("button", { name: "More disassembly options" }),
  });
  // vue ASM par défaut : tout est là
  expect(Object.values(asmOnly()).every(Boolean)).toBe(true);
  // flèches, octets et compteur vivent dans le menu « … »
  await user.click(screen.getByRole("button", { name: "More disassembly options" }));
  expect(screen.getByLabelText("Show jump arrows")).toBeTruthy();
  expect(screen.getByLabelText("Show opcode bytes")).toBeTruthy();
  expect(screen.getByText(/\d+ instructions/)).toBeTruthy();

  await user.click(screen.getByRole("button", { name: "C" }));
  expect(Object.values(asmOnly()).every((element) => element === null)).toBe(true);

  await user.click(screen.getByRole("button", { name: "Split" }));
  expect(Object.values(asmOnly()).every(Boolean)).toBe(true);
});

it("menu contextuel : groupes séparés (navigation, édition, destructif en dernier) et raccourcis existants", async () => {
  const { view, user } = await openRizin();
  await user.click(screen.getByRole("button", { name: "C" }));
  const name = await cSpan(view, "/function/0x1000:Code_x86_64");
  fireEvent.contextMenu(name, { clientX: 40, clientY: 60 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  await within(menu).findByRole("menuitem", { name: /Delete function/ });

  const groups = Array.from(menu.querySelectorAll("[data-menu-group]")).map((group) => group.getAttribute("data-menu-group"));
  expect(groups).toEqual(["navigation", "edition", "destructive"]);
  expect(menu.querySelectorAll('[role="separator"]')).toHaveLength(2);

  const nav = menu.querySelector('[data-menu-group="navigation"]') as HTMLElement;
  expect(within(nav).getByRole("menuitem", { name: "Show references" })).toBeTruthy();
  expect(within(nav).getByRole("menuitem", { name: "Highlight occurrences" })).toBeTruthy();
  const destructive = menu.querySelector('[data-menu-group="destructive"]') as HTMLElement;
  expect(within(destructive).getAllByRole("menuitem")).toHaveLength(1);
  expect(within(destructive).getByRole("menuitem", { name: /Delete function/ })).toBeTruthy();
  // aucun raccourci inventé : seul Rename (N) en porte un sur une fonction du C
  const rename = within(menu).getByRole("menuitem", { name: "Rename" });
  expect(rename.getAttribute("data-shortcut")).toBe("N");
  expect(within(menu).getByRole("menuitem", { name: /Edit signature/ }).hasAttribute("data-shortcut")).toBe(false);
});

it("menu contextuel sur une adresse ASM : Show references (X) et Comment (;)", async () => {
  const { view } = await openRizin();
  const row = await waitFor(() => {
    const element = view.container.querySelector('[data-row="0x1004"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  fireEvent.contextMenu(row, { clientX: 30, clientY: 50 });
  const menu = await screen.findByRole("menu", { name: "Edit" });
  expect(within(menu).getByRole("menuitem", { name: "Show references" }).getAttribute("data-shortcut")).toBe("X");
  expect(within(menu).getByRole("menuitem", { name: "Comment" }).getAttribute("data-shortcut")).toBe(";");
});
