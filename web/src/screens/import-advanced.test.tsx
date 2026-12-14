/**
 * G5 : section « Advanced » de l'import (architecture, compilateur, loader, adresse de base) et
 * repli guidé sur `Raw binary` quand l'auto-détection échoue. `GET /api/uv/languages` et les champs
 * du `POST /api/uv/projects` sont servis par le faux service (le vrai est développé en parallèle).
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { Home } from "./Home";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
});

function install(options: ConstructorParameters<typeof FakeService>[0] = {}): FakeService {
  fake = new FakeService(options).install();
  return fake;
}

const file = (name = "firmware.bin") => new File(["\u0000\u0001"], name, { type: "application/octet-stream" });

/** Home ouvert sur Ghidra, « Advanced » déplié. */
async function openAdvanced() {
  const user = userEvent.setup();
  const view = render(<Home onOpen={() => {}} />);
  await screen.findByText(/No projects yet/i);
  await user.click(within(screen.getByRole("group", { name: "Analysis engine" })).getByRole("button", { name: "Ghidra" }));
  await user.click(screen.getByRole("button", { name: /Advanced/ }));
  return { user, view };
}

const list = () => within(screen.getByRole("listbox", { name: "Ghidra languages" }));
const langs = () => list().queryAllByRole("option");
const arch = () => screen.getByRole("group", { name: "Architecture" });
const loader = () => screen.getByRole("group", { name: "Loader" });
const importButton = () => screen.getByRole("button", { name: /Import a binary…|Uploading…/ }) as HTMLButtonElement;
const pressed = (group: HTMLElement) =>
  within(group)
    .getAllByRole("button")
    .filter((button) => button.getAttribute("aria-pressed") === "true")
    .map((button) => button.textContent);

describe("Import — sélecteur de moteur", () => {
  it("reste `Rizin + rz-ghidra | Ghidra`, sans option Auto, et « Advanced » n'existe que pour Ghidra", async () => {
    install();
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);
    const engines = screen.getByRole("group", { name: "Analysis engine" });
    expect(within(engines).getAllByRole("button").map((button) => button.textContent)).toEqual(["Rizin + rz-ghidra", "Ghidra"]);
    expect(screen.queryByRole("button", { name: /Advanced/ })).toBeNull();
    await user.click(within(engines).getByRole("button", { name: "Ghidra" }));
    expect(screen.getByRole("button", { name: /Advanced/ }).getAttribute("aria-expanded")).toBe("false");
  });
});

describe("Import — Advanced", () => {
  it("est replié par défaut ; l'import ne porte alors ni language, ni loader, ni baseAddress", async () => {
    const service = install();
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);
    await user.click(within(screen.getByRole("group", { name: "Analysis engine" })).getByRole("button", { name: "Ghidra" }));
    expect(screen.queryByRole("group", { name: "Architecture" })).toBeNull();
    // la liste des langages n'est pas demandée tant que la section est repliée
    expect(service.calls.some((call) => call.url === "/api/uv/languages")).toBe(false);

    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(Object.keys(service.uploadFields[0]).sort()).toEqual(["analysis", "engine"]);
  });

  it("propose Auto, x86, x86-64, ARM, ARM64 et Other… (minuscules pour x86) ; Auto est actif", async () => {
    install();
    await openAdvanced();
    expect(within(arch()).getAllByRole("button").map((button) => button.textContent)).toEqual([
      "Auto",
      "x86",
      "x86-64",
      "ARM",
      "ARM64",
      "Other…",
    ]);
    expect(pressed(arch())).toEqual(["Auto"]);
    expect(pressed(loader())).toEqual(["Auto-detect"]);
    // en Auto, Ghidra déduit tout : ni compilateur ni liste
    expect(screen.queryByLabelText("Compiler")).toBeNull();
  });

  it("un choix rapide envoie son langage ; le compilateur vient du langage choisi", async () => {
    const service = install();
    const { user } = await openAdvanced();
    await user.click(within(arch()).getByRole("button", { name: "ARM" }));
    const compiler = (await screen.findByLabelText("Compiler")) as HTMLSelectElement;
    await user.click(within(arch()).getByRole("button", { name: "x86-64" }));
    await waitFor(() => expect(within(screen.getByLabelText("Compiler")).getAllByRole("option").map((o) => o.textContent)).toEqual(["Default", "GCC", "clang"]));
    await user.selectOptions(screen.getByLabelText("Compiler"), "gcc");
    expect(compiler.value).toBe("gcc");

    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0]).toMatchObject({ engine: "ghidra", language: "x86:LE:64:default", compiler: "gcc" });
    expect(service.uploadFields[0]).not.toHaveProperty("loader");
    expect(service.uploadFields[0]).not.toHaveProperty("baseAddress");
  });

  it("Raw binary sans architecture : « Language is required… » et import désactivé", async () => {
    install();
    const { user } = await openAdvanced();
    await user.click(within(loader()).getByRole("button", { name: "Raw binary" }));
    expect((await screen.findByRole("alert")).textContent).toBe("Language is required for raw binary imports.");
    expect(importButton().disabled).toBe(true);
    await user.click(within(arch()).getByRole("button", { name: "ARM64" }));
    expect(screen.queryByText("Language is required for raw binary imports.")).toBeNull();
    expect(importButton().disabled).toBe(false);
  });

  it("valide l'adresse de base en hexadécimal, en ligne, et bloque l'import", async () => {
    const service = install();
    const { user } = await openAdvanced();
    const base = screen.getByLabelText("Base address") as HTMLInputElement;
    // hors Raw binary, le service refuserait l'adresse : le champ est inactif
    expect(base.disabled).toBe(true);
    expect(base.placeholder).toBe("0x08000000");
    await user.click(within(arch()).getByRole("button", { name: "ARM" }));
    await user.click(within(loader()).getByRole("button", { name: "Raw binary" }));

    await user.type(base, "0xZZ");
    expect(screen.getByText("Invalid hex address.")).toBeTruthy();
    expect(base.getAttribute("aria-invalid")).toBe("true");
    expect(base.className).toContain("border-danger-line");
    expect(importButton().disabled).toBe(true);

    await user.clear(base);
    await user.type(base, "08000000");
    expect(screen.getByText("Invalid hex address.")).toBeTruthy();

    await user.clear(base);
    await user.type(base, "0x08000000");
    expect(screen.queryByText("Invalid hex address.")).toBeNull();
    expect(importButton().disabled).toBe(false);

    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0]).toMatchObject({ language: "ARM:LE:32:v8", loader: "raw", baseAddress: "0x08000000" });
  });

  it("n'envoie rien de tout cela pour Rizin, même après avoir réglé Advanced", async () => {
    const service = install();
    const { user } = await openAdvanced();
    await user.click(within(arch()).getByRole("button", { name: "ARM" }));
    await user.click(within(screen.getByRole("group", { name: "Analysis engine" })).getByRole("button", { name: "Rizin + rz-ghidra" }));
    expect(screen.queryByRole("group", { name: "Architecture" })).toBeNull();
    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0]).toEqual({ engine: "rizin" });
  });
});

describe("Import — Other…", () => {
  it("liste les langages du service, filtre au clavier, signale « untested » et choisit avec Entrée", async () => {
    const service = install();
    const { user } = await openAdvanced();
    await user.click(within(arch()).getByRole("button", { name: "Other…" }));

    const filter = await screen.findByRole("combobox", { name: "Filter Ghidra languages" });
    await waitFor(() => expect(langs().length).toBe(7));
    expect(service.calls.filter((call) => call.url === "/api/uv/languages")).toHaveLength(1);
    // le focus est dans le filtre : on tape tout de suite
    expect(document.activeElement).toBe(filter);
    // « untested » seulement sur les langages non testés
    const mips = list().getByRole("option", { name: /MIPS:BE:32:default/ });
    expect(within(mips).getByText("untested")).toBeTruthy();
    expect(within(list().getByRole("option", { name: /^ARM:LE:32:v8/ })).queryByText("untested")).toBeNull();

    await user.type(filter, "mips");
    expect(langs().map((option) => option.textContent)).toEqual(["MIPS:BE:32:defaultuntested"]);
    await user.keyboard("{Enter}");
    expect(screen.getByText("Untested architecture — analysis may be incomplete.")).toBeTruthy();
    expect(screen.queryByRole("combobox", { name: "Filter Ghidra languages" })).toBeNull();
    expect(pressed(arch())).toEqual(["Other…"]);

    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0]).toMatchObject({ language: "MIPS:BE:32:default" });
  });

  it("↑ ↓ déplacent la sélection, Entrée choisit, Échap ferme la liste sans rien choisir", async () => {
    install();
    const { user } = await openAdvanced();
    await user.click(within(arch()).getByRole("button", { name: "Other…" }));
    const filter = await screen.findByRole("combobox", { name: "Filter Ghidra languages" });
    await waitFor(() => expect(langs().length).toBe(7));
    const active = () => langs().findIndex((option) => option.getAttribute("data-selected") === "true");
    expect(active()).toBe(0);
    await user.keyboard("{ArrowDown}{ArrowDown}");
    expect(active()).toBe(2);
    await user.keyboard("{ArrowUp}");
    expect(active()).toBe(1);
    await user.keyboard("{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}{ArrowDown}");
    expect(active()).toBe(6);
    await user.keyboard("{Enter}");
    expect(screen.getByText("RISCV:LE:64:RV64GC")).toBeTruthy();
    expect(screen.getByText("Untested architecture — analysis may be incomplete.")).toBeTruthy();

    // Échap referme la liste, la sélection reste
    await user.click(within(arch()).getByRole("button", { name: "Other…" }));
    const again = await screen.findByRole("combobox", { name: "Filter Ghidra languages" });
    expect(again).toBeTruthy();
    fireEvent.keyDown(again, { key: "Escape" });
    expect(screen.queryByRole("combobox", { name: "Filter Ghidra languages" })).toBeNull();
    expect(screen.getByText("RISCV:LE:64:RV64GC")).toBeTruthy();
    expect(filter.isConnected).toBe(false);
  });

  it("filtre sans résultat : message « No language matches »", async () => {
    install();
    const { user } = await openAdvanced();
    await user.click(within(arch()).getByRole("button", { name: "Other…" }));
    await user.type(await screen.findByRole("combobox", { name: "Filter Ghidra languages" }), "zzzz");
    expect(screen.getByText('No language matches "zzzz".')).toBeTruthy();
  });

  it("un langage testé ne porte ni « untested » ni avertissement", async () => {
    install();
    const { user } = await openAdvanced();
    await user.click(within(arch()).getByRole("button", { name: "Other…" }));
    await user.type(await screen.findByRole("combobox", { name: "Filter Ghidra languages" }), "aarch64");
    await user.keyboard("{Enter}");
    expect(screen.queryByText(/Untested architecture/)).toBeNull();
  });

  it("service sans la route : l'erreur est dite dans la liste, les choix rapides marchent", async () => {
    const service = install({ languages: null });
    const { user } = await openAdvanced();
    await user.click(within(arch()).getByRole("button", { name: "Other…" }));
    expect((await screen.findByText(/Not found/i)).closest("[role=alert]")).toBeTruthy();
    await user.click(within(arch()).getByRole("button", { name: "ARM64" }));
    await user.upload(screen.getByLabelText("Binary file"), file());
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0].language).toBe("AARCH64:LE:64:v8A");
  });
});

describe("Import — repli sur Raw binary (unknown-format)", () => {
  const BANNER = "Auto-detection failed: unknown binary format. Select an architecture and Raw binary loader, then retry.";

  it("réponse d'import en `unknown-format` : bandeau, Advanced déplié, Raw binary, focus sur Architecture", async () => {
    const service = install();
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);
    await user.click(within(screen.getByRole("group", { name: "Analysis engine" })).getByRole("button", { name: "Ghidra" }));
    service.nextUploadError = { status: 422, code: "unknown-format", message: "unknown format" };

    await user.upload(screen.getByLabelText("Binary file"), file());

    expect((await screen.findByText(BANNER)).getAttribute("role")).toBe("alert");
    expect(pressed(loader())).toEqual(["Raw binary"]);
    // le langage manque encore : on le demande, l'import reste fermé
    expect(screen.getByText("Language is required for raw binary imports.")).toBeTruthy();
    expect(importButton().disabled).toBe(true);
    await waitFor(() => expect(document.activeElement).toBe(within(arch()).getByRole("button", { name: "Auto" })));

    // on choisit, on réessaie : le bandeau part et l'import porte loader + language
    await user.click(within(arch()).getByRole("button", { name: "ARM" }));
    await user.upload(screen.getByLabelText("Binary file"), file("again.bin"));
    // (l'import refusé n'a pas été enregistré par le faux service : le seul enregistré est le second)
    await waitFor(() => expect(service.uploadFields).toHaveLength(1));
    expect(service.uploadFields[0]).toMatchObject({ language: "ARM:LE:32:v8", loader: "raw" });
    await waitFor(() => expect(screen.queryByText(BANNER)).toBeNull());
  });

  it("projet suivi qui passe en `failed` avec `unknown-format` : même repli", async () => {
    const service = install();
    const { user } = await openAdvanced();
    // Advanced est déplié, loader Auto : on importe tel quel
    await user.upload(screen.getByLabelText("Binary file"), file());
    // pas de toast de succès (UV-006) : on attend l'import réellement enregistré
    await waitFor(() => expect(service.projects).toHaveLength(1));
    expect(screen.queryByText(BANNER)).toBeNull();

    service.finish(service.projects[0].id, "failed", "Unknown binary format", "unknown-format");
    expect(await screen.findByText(BANNER, undefined, { timeout: 5000 })).toBeTruthy();
    await waitFor(() => expect(pressed(loader())).toEqual(["Raw binary"]));
  }, 10_000);

  it("un projet déjà en échec `unknown-format` au chargement de la page ne déclenche pas le bandeau", async () => {
    install({
      projects: [
        {
          id: "old",
          name: "old.bin",
          size: 10,
          sha256: "a".repeat(64),
          status: "failed",
          engine: "ghidra",
          error: "Unknown binary format",
          code: "unknown-format",
          createdAt: "2026-01-01T10:00:00.000Z",
          timeoutMs: 1000,
          elapsedMs: 1,
        },
      ],
    });
    render(<Home onOpen={() => {}} />);
    expect(await screen.findByText("Unknown binary format")).toBeTruthy();
    expect(screen.queryByText(BANNER)).toBeNull();
  });
});
