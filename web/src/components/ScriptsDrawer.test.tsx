/** Tiroir Scripts (G12) contre le faux service : bibliothèque, filtres, éditeur, Duplicate/New/Save, Run/Stop, sortie, Undo. */
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createCapabilityGate, CapabilityStore } from "../lib/capabilities";
import { scriptDrafts } from "../lib/script-templates";
import { useScriptRun } from "../lib/use-script-run";
import { CAPABILITIES_FIXTURE, FakeService } from "../test/fake-service";
import { ScriptsDrawer } from "./ScriptsDrawer";

let fake: FakeService | null = null;
const onClose = vi.fn();
const onUndo = vi.fn(async () => undefined);

function Harness({ gate }: { gate?: ReturnType<typeof createCapabilityGate> }) {
  const runner = useScriptRun(20);
  return <ScriptsDrawer capabilities={gate} runner={runner} onUndo={onUndo} onClose={onClose} />;
}

beforeEach(() => {
  fake = new FakeService({
    projects: [
      { id: "p1", name: "sample", size: 1, sha256: "a".repeat(64), status: "ready", engine: "ghidra", createdAt: "2026-01-01T10:00:00.000Z", timeoutMs: 1800000, elapsedMs: 1 },
    ],
  }).install();
  fake.activeProjectId = "p1";
  onClose.mockClear();
  onUndo.mockClear();
});

afterEach(() => {
  cleanup();
  fake?.uninstall();
  fake = null;
  scriptDrafts.clear();
});

const drawer = () => screen.findByRole("dialog", { name: "Scripts" });
const open = async () => {
  render(<Harness />);
  const dialog = await drawer();
  await screen.findByText("RenameMain.java");
  return { dialog, user: userEvent.setup() };
};

describe("ScriptsDrawer", () => {
  it("liste par catégorie, origine User / Built-in (jamais RO), compteur", async () => {
    await open();
    expect(screen.getByRole("region", { name: "User" })).toBeTruthy();
    expect(screen.getByRole("region", { name: "Examples" })).toBeTruthy();
    expect(screen.getAllByText("Built-in").length).toBeGreaterThan(1);
    expect(screen.queryByText("RO")).toBeNull();
    expect(screen.getByText("6 scripts")).toBeTruthy();
    // aucun titre en capitales espacées
    expect(document.body.innerHTML).not.toMatch(/uppercase|tracking-\[/);
  });

  it("le filtre All | User | Built-in et le champ texte réduisent la liste ; « No scripts match. »", async () => {
    const { user } = await open();
    await user.click(screen.getByRole("button", { name: "User" }));
    expect(screen.getByText("4 scripts")).toBeTruthy();
    expect(screen.queryByText("HelloWorldScript.java")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Built-in" }));
    expect(screen.getByText("2 scripts")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "All" }));
    await user.type(screen.getByLabelText("Filter scripts"), "zzz");
    expect(screen.getByText("No scripts match.")).toBeTruthy();
    expect(screen.getByText("0 scripts")).toBeTruthy();
  });

  it("la grille a trois colonnes 260 / flexible / 360 et les lignes font 26 px", async () => {
    const { dialog } = await open();
    expect(dialog.querySelector(".grid")!.className).toContain("grid-cols-[260px_minmax(0,1fr)_360px]");
    expect(screen.getByRole("button", { name: /RenameMain\.java/ }).className).toContain("h-[26px]");
    expect(dialog.className).not.toMatch(/11px/);
  });

  it("choisir un script charge son source dans l'éditeur, User sans modification", async () => {
    const { user } = await open();
    await user.click(screen.getByRole("button", { name: /RenameMain\.java/ }));
    const area = (await screen.findByLabelText("Source of scripts/RenameMain.java")) as HTMLTextAreaElement;
    expect(area.value).toContain("public class RenameMain");
    expect(screen.getByText("scripts/RenameMain.java")).toBeTruthy();
    expect(document.querySelector("[data-script-origin]")!.textContent).toBe("User");
    expect((screen.getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("modifier active Save et affiche « User · Modified » ; Ctrl+S enregistre (PUT /scripts)", async () => {
    const { user } = await open();
    await user.click(screen.getByRole("button", { name: /Quiet\.java/ }));
    const area = await screen.findByLabelText("Source of scripts/Quiet.java");
    await user.type(area, "// edit");
    expect(screen.getByText("User · Modified")).toBeTruthy();
    fireEvent.keyDown(area, { key: "s", ctrlKey: true });
    await waitFor(() => expect(fake!.calls.some((call) => call.method === "PUT" && call.url === "/api/uv/scripts")).toBe(true));
    await waitFor(() => expect(screen.queryByText("User · Modified")).toBeNull());
    expect(fake!.scripts.source("scripts/Quiet.java")).toContain("// edit");
  });

  it("un script Built-in est en lecture seule ; Duplicate crée scripts/<Nom>Copy.java, renomme la classe et sélectionne la copie", async () => {
    const { user } = await open();
    await user.click(screen.getByRole("button", { name: /HelloWorldScript\.java/ }));
    const area = (await screen.findByLabelText("Source of ghidra_scripts/Examples/HelloWorldScript.java")) as HTMLTextAreaElement;
    expect(area.readOnly).toBe(true);
    expect(screen.getByText("Built-in · Read-only")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Duplicate" }));
    const copy = (await screen.findByLabelText("Source of scripts/HelloWorldScriptCopy.java")) as HTMLTextAreaElement;
    expect(copy.value).toContain("public class HelloWorldScriptCopy");
    expect(copy.value).not.toMatch(/class HelloWorldScript\b/);
    expect(copy.readOnly).toBe(false);
    expect(fake!.scripts.source("scripts/HelloWorldScriptCopy.java")).toContain("HelloWorldScriptCopy");
  });

  it("New : saisie inline (jamais window.prompt), gabarit //@category User, nom invalide refusé", async () => {
    const prompt = vi.spyOn(window, "prompt");
    const { user } = await open();
    await user.click(screen.getByRole("button", { name: "New" }));
    const field = screen.getByLabelText("New script name");
    await user.type(field, "1bad{Enter}");
    expect(screen.getByRole("alert").textContent).toContain("starting with a letter");
    await user.clear(field);
    await user.type(field, "MyScript{Enter}");
    const area = (await screen.findByLabelText("Source of scripts/MyScript.java")) as HTMLTextAreaElement;
    expect(area.value.startsWith("//@category User")).toBe(true);
    expect(area.value).toContain("public class MyScript extends GhidraScript");
    expect(screen.queryByLabelText("New script name")).toBeNull();
    expect(prompt).not.toHaveBeenCalled();
    prompt.mockRestore();
  });

  it("Run : « Started … », sortie en flux, statut Done (N ms), bandeau Program modified + Undo", async () => {
    const { user } = await open();
    expect(screen.getByText("Idle")).toBeTruthy();
    expect(screen.getByText("No output yet.")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: /RenameMain\.java/ }));
    await screen.findByLabelText("Source of scripts/RenameMain.java");
    await user.type(screen.getByLabelText("Args"), "main entry_main");
    await user.click(screen.getByRole("button", { name: "Run" }));
    const log = await screen.findByRole("log", { name: "Script output" });
    await waitFor(() => expect(within(log).getByText("Started RenameMain.java")).toBeTruthy());
    await waitFor(() => expect(screen.getByText("Done (120 ms)")).toBeTruthy());
    expect(within(log).getByText("Renamed main to entry_main")).toBeTruthy();
    const body = JSON.parse(String(fake!.calls.find((call) => call.url === "/api/uv/scripts/run")!.body));
    expect(body).toEqual({ path: "scripts/RenameMain.java", args: "main entry_main" });
    expect(screen.getByText("Program modified")).toBeTruthy();
    expect(document.body.textContent).not.toMatch(/epoch|\[session\]/i);
    await user.click(screen.getByRole("button", { name: "Undo" }));
    await waitFor(() => expect(onUndo).toHaveBeenCalledTimes(1));
    await screen.findByText("Change undone");
  });

  it("un run modifiant le programme déclenche uv:function-changed à la fin", async () => {
    const changed = vi.fn();
    window.addEventListener("uv:function-changed", changed);
    const { user } = await open();
    await user.click(screen.getByRole("button", { name: /RenameMain\.java/ }));
    await screen.findByLabelText("Source of scripts/RenameMain.java");
    await user.click(screen.getByRole("button", { name: "Run" }));
    await waitFor(() => expect(screen.getByText("Done (120 ms)")).toBeTruthy());
    expect(changed).toHaveBeenCalledTimes(1);
    window.removeEventListener("uv:function-changed", changed);
  });

  it("Ctrl+Entrée lance ; Stop arrête un run long : statut Stopped", async () => {
    const { dialog, user } = await open();
    await user.click(screen.getByRole("button", { name: /LongRunning\.java/ }));
    await screen.findByLabelText("Source of scripts/LongRunning.java");
    fireEvent.keyDown(dialog, { key: "Enter", ctrlKey: true });
    await waitFor(() => expect(screen.getByText("Running...")).toBeTruthy());
    await screen.findByText(/tick 1/);
    await user.click(await screen.findByRole("button", { name: "Stop" }));
    await waitFor(() => expect(screen.getByText("Stopped")).toBeTruthy());
    expect(screen.getByRole("button", { name: "Run" })).toBeTruthy();
  });

  it("un script en échec : Failed (exit 1), trace en rouge, bandeau d'erreur", async () => {
    const { user } = await open();
    await user.click(screen.getByRole("button", { name: /Failing\.java/ }));
    await screen.findByLabelText("Source of scripts/Failing.java");
    await user.click(screen.getByRole("button", { name: "Run" }));
    await waitFor(() => expect(screen.getByText("Failed (exit 1)")).toBeTruthy());
    const log = screen.getByRole("log", { name: "Script output" });
    expect(log.querySelector('[data-fd="2"]')!.className).toContain("text-danger");
    expect(screen.getAllByRole("alert").some((node) => node.textContent === "The script threw an exception.")).toBe(true);
  });

  it("Clear vide la sortie, Copy copie le texte, Échap ferme", async () => {
    const { dialog, user } = await open();
    await user.click(screen.getByRole("button", { name: /Quiet\.java/ }));
    await screen.findByLabelText("Source of scripts/Quiet.java");
    await user.click(screen.getByRole("button", { name: "Run" }));
    await waitFor(() => expect(screen.getByText("Done (120 ms)")).toBeTruthy());
    await user.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(async () => expect(await navigator.clipboard.readText()).toBe("Started Quiet.java\nDone.\n"));
    await user.click(screen.getByRole("button", { name: "Clear" }));
    expect(screen.getByText("Idle")).toBeTruthy();
    expect(screen.getByText("No output yet.")).toBeTruthy();
    fireEvent.keyDown(dialog, { key: "Escape" });
    expect(onClose).toHaveBeenCalled();
  });

  it("un run déjà en cours (409 script-running) s'affiche en clair sous l'éditeur", async () => {
    fake!.scripts.hold = true;
    const { user } = await open();
    await act(async () => {
      await fetch("/api/uv/scripts/run", { method: "POST", body: JSON.stringify({ path: "scripts/Quiet.java" }) });
    });
    await user.click(screen.getByRole("button", { name: /RenameMain\.java/ }));
    await screen.findByLabelText("Source of scripts/RenameMain.java");
    await user.click(screen.getByRole("button", { name: "Run" }));
    expect((await screen.findByText("A script is already running.")).closest("[data-script-notice]")).toBeTruthy();
    fake!.scripts.release();
  });

  it("sans les actions d'écriture : ni New ni Save/Duplicate ; sans run : Run inactif", async () => {
    const actions = { ...CAPABILITIES_FIXTURE.ghidra.actions, scripts: ["list", "read"] };
    const gate = createCapabilityGate({ engine: "ghidra", actions }, new CapabilityStore());
    render(<Harness gate={gate} />);
    await screen.findByText("RenameMain.java");
    expect(screen.queryByRole("button", { name: "New" })).toBeNull();
    await userEvent.setup().click(screen.getByRole("button", { name: /RenameMain\.java/ }));
    await screen.findByLabelText("Source of scripts/RenameMain.java");
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect((screen.getByRole("button", { name: "Run" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("erreur de chargement de la liste : message + Retry", async () => {
    fake!.scripts.nextListError = { status: 500, code: "internal", message: "Scripts are unavailable." };
    render(<Harness />);
    expect(await screen.findByText("Scripts are unavailable.")).toBeTruthy();
    await userEvent.setup().click(screen.getByRole("button", { name: "Retry" }));
    await screen.findByText("RenameMain.java");
  });
});
