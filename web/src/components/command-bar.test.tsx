/**
 * B6 — barre de commandes.
 *
 * Le panneau vit en bas de l'espace de travail : `:` y met le focus, Entrée
 * envoie la ligne sur `POST /api/uv/command`, l'historique est par projet, Tab
 * complète les commandes puis les noms de fonctions.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { COMMAND_BAR_OPEN_KEY, commandHistoryKey, readHistory, writeHistory } from "../components/CommandBar";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

const project = (engine: "ghidra" | "rizin" | "revng", id = "p1") => ({
  id,
  name: "revchall",
  size: 1000,
  sha256: "e".repeat(64),
  status: "ready" as const,
  engine,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
});

async function open(engine: "ghidra" | "rizin" | "revng" = "ghidra") {
  const service = new FakeService({ projects: [project(engine)], functionCount: 2 }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await waitFor(() => expect(view.container.querySelector("[data-command-bar]")).toBeTruthy());
  return { service, view, user };
}

/** `:` donne le focus à la saisie de la barre. */
async function focusBar() {
  fireEvent.keyDown(window, { key: ":" });
  const input = (await screen.findByLabelText("Command line")) as HTMLInputElement;
  await waitFor(() => expect(document.activeElement).toBe(input));
  return input;
}

it("« : » donne le focus à la barre de commandes", async () => {
  await open();
  const input = await focusBar();
  expect(input.tagName).toBe("INPUT");
  expect(screen.getByText("uv>")).toBeTruthy();
});

it("Entrée envoie le bon corps", async () => {
  const { service, user } = await open();
  const input = await focusBar();
  await user.type(input, "p 0x10017c0{Enter}");

  await waitFor(() => {
    const call = service.calls.find((entry) => entry.method === "POST" && entry.url === "/api/uv/command");
    expect(call).toBeTruthy();
    expect(JSON.parse(String(call!.body))).toEqual({ line: "p 0x10017c0", mode: "uv" });
  });
  // plus de journal en bas du dock : état court seulement, jamais de zone de sortie
  await waitFor(() => expect(document.querySelector("[data-command-result]")).toBeTruthy());
  expect(document.querySelector("[data-command-output]")).toBeNull();
  expect(screen.queryByRole("button", { name: "Clear output" })).toBeNull();
});

it("↑ rappelle la commande précédente, et l'historique est par projet", async () => {
  const { user } = await open();
  const input = await focusBar();
  await user.type(input, "x 0x1000{Enter}");
  await waitFor(() => expect(readHistory("p1")).toEqual(["x 0x1000"]));

  await user.type(input, "{ArrowUp}");
  await waitFor(() => expect((screen.getByLabelText("Command line") as HTMLInputElement).value).toBe("x 0x1000"));
  // autre projet : historique distinct
  expect(readHistory("autre")).toEqual([]);
});

it("une erreur 403 s'affiche avec le message du service", async () => {
  const { service, user } = await open("rizin");
  service.nextCommandError = {
    status: 403,
    code: "forbidden-command",
    message: 'Command "!id" is not allowed.',
  };
  const input = await focusBar();
  await user.type(input, "!id{Enter}");

  await waitFor(() => {
    const output = document.querySelector("[data-rz-output]") as HTMLElement;
    expect(output.textContent).toContain('Command "!id" is not allowed.');
    expect(output.className).toContain("text-danger");
  });
  expect(document.querySelector("[data-command-result='error']")).toBeTruthy();
});

it("pas de bascule uv/rz sur un projet ghidra, présente sur rizin", async () => {
  const ghidra = await open("ghidra");
  expect(screen.queryByLabelText(/^Command mode/)).toBeNull();
  ghidra.view.unmount();
  fake?.uninstall();
  window.localStorage.clear();

  const rizin = await open("rizin");
  expect(screen.getByLabelText(/^Command mode: uv/)).toBeTruthy();
  // Ctrl+. bascule uv ↔ rz
  fireEvent.keyDown(window, { key: ".", ctrlKey: true });
  await waitFor(() => expect(screen.getByLabelText(/^Command mode: rz/)).toBeTruthy());
  expect(screen.getByText("rz>")).toBeTruthy();
  expect(rizin.service.calls.length).toBeGreaterThan(0);
});

it("Running… et saisie désactivée pendant une requête différée", async () => {
  const { service, user } = await open();
  service.deferCommands = true;
  const input = await focusBar();
  await user.type(input, "p 0x10017c0{Enter}");

  await waitFor(() =>
    expect((document.querySelector("[data-command-bar]") as HTMLElement).textContent).toContain("Running…"),
  );
  // `readOnly` et non `disabled` : le disabled ferait perdre le focus
  const runningInput = screen.getByLabelText("Command line") as HTMLInputElement;
  expect(runningInput.readOnly).toBe(true);
  expect(runningInput.disabled).toBe(false);

  service.releaseCommands();
  await waitFor(() =>
    expect((document.querySelector("[data-command-bar]") as HTMLElement).textContent).not.toContain("Running…"),
  );
  expect((screen.getByLabelText("Command line") as HTMLInputElement).readOnly).toBe(false);
});

it("functionsChanged recharge la liste des fonctions", async () => {
  const { service, user } = await open();
  const before = service.calls.filter((call) => call.url.startsWith("/api/uv/index/functions")).length;
  const input = await focusBar();
  await user.type(input, "p 0x10017c0{Enter}");

  await waitFor(() =>
    expect(service.calls.filter((call) => call.url.startsWith("/api/uv/index/functions")).length).toBeGreaterThan(before),
  );
});

it("Tab complète « fu » en « func »", async () => {
  const { user } = await open();
  const input = await focusBar();
  await user.type(input, "fu{Tab}");
  await waitFor(() => expect((screen.getByLabelText("Command line") as HTMLInputElement).value).toBe("func "));
});

it("la barre est repliée par défaut : un champ seul, sans message permanent", async () => {
  await open("rizin");
  const bar = document.querySelector("[data-command-bar]") as HTMLElement;
  expect(bar.getAttribute("data-command-bar")).toBe("closed");
  expect(screen.getByLabelText("Command line")).toBeTruthy();
  expect(document.querySelector("[data-command-output]")).toBeNull();
  expect(bar.textContent).not.toMatch(/commands for/);
  expect(screen.queryByLabelText("Clear output")).toBeNull();
});

it("le panneau se déplie, se plie, et l'état est mémorisé", async () => {
  const { user } = await open();
  await user.click(screen.getByRole("button", { name: "Expand command bar" }));
  expect(window.localStorage.getItem(COMMAND_BAR_OPEN_KEY)).toBe("true");
  expect(document.querySelector("[data-command-bar]")!.getAttribute("data-command-bar")).toBe("open");
  await user.click(screen.getByRole("button", { name: "Collapse command bar" }));
  await waitFor(() => expect(document.querySelector("[data-command-output]")).toBeNull());
  expect(window.localStorage.getItem(COMMAND_BAR_OPEN_KEY)).toBe("false");
});

it("l'état déplié est repris à la réouverture", async () => {
  window.localStorage.setItem(COMMAND_BAR_OPEN_KEY, "true");
  await open();
  expect(document.querySelector("[data-command-bar]")!.getAttribute("data-command-bar")).toBe("open");
});

it("l'historique est borné à 200 entrées", () => {
  const entries = Array.from({ length: 250 }, (_, index) => `x 0x${index.toString(16)}`);
  writeHistory("borne", entries);
  expect(readHistory("borne")).toHaveLength(200);
  expect(readHistory("borne")[0]).toBe("x 0x32");
  expect(commandHistoryKey("borne")).toBe("uv.commandHistory.borne");
});

it("une erreur de rendu affiche un message au lieu d'un écran noir", async () => {
  const { ErrorBoundary } = await import("./ErrorBoundary");
  const Boom = () => {
    throw new Error("boom in a view");
  };
  const view = render(
    <ErrorBoundary>
      <Boom />
    </ErrorBoundary>,
  );
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("Something went wrong");
  expect(alert.textContent).toContain("boom in a view");
  expect(view.container.querySelector("[data-error-boundary]")).toBeTruthy();
});

it("normalizeEditState accepte la forme réelle du service ghidra", async () => {
  const { normalizeEditState, undoLabel, redoLabel } = await import("../lib/edit-state");
  const structural = normalizeEditState({ action: "restore", value: "code", code: null, canUndo: true, canRedo: false });
  expect(structural).toEqual({ epoch: 0, undo: [], redo: [], canUndo: true, canRedo: false });
  expect(undoLabel(structural)).toBeNull();
  expect(redoLabel(structural)).toBeNull();

  const full = normalizeEditState({
    epoch: 3,
    undo: [{ id: "a", action: "rename", target: "/x", label: "Rename a → b", before: "a", after: "b", at: "2026-01-01T00:00:00Z" }],
    redo: [],
    canUndo: true,
    canRedo: false,
  });
  expect(full.epoch).toBe(3);
  expect(undoLabel(full)).toBe("Rename a → b");
  // une forme vide ne lève jamais
  expect(normalizeEditState(undefined)).toEqual({ epoch: 0, undo: [], redo: [], canUndo: false, canRedo: false });
});

/* ------------------------------------------------------------------------- *
 * C1 : focus conservé et autocomplétion expliquée.
 * ------------------------------------------------------------------------- */

/** Attend que le popup de complétion apparaisse (debounce 120 ms). */
async function waitPopup() {
  return waitFor(() => {
    const list = document.querySelector('[aria-label="Command completions"]') as HTMLElement | null;
    expect(list).toBeTruthy();
    return list!;
  });
}

it("le focus reste dans la barre après un succès", async () => {
  const { user } = await open();
  const input = await focusBar();
  await user.type(input, "p 0x10017c0{Enter}");

  await waitFor(() => expect(screen.queryByText("Running…")).toBeNull());
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Command line")));
});

it("le focus reste dans la barre après une erreur", async () => {
  const { service, user } = await open();
  service.nextCommandError = { status: 403, code: "forbidden-command", message: "Nope." };
  const input = await focusBar();
  await user.type(input, "!id{Enter}");

  await waitFor(() => expect(document.querySelector("[data-rz-output]")).toBeTruthy());
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Command line")));
});

it("le focus reste dans la barre quand la commande navigue vers une fonction", async () => {
  const { user } = await open();
  const input = await focusBar();
  await user.type(input, "p 0x10017c0{Enter}");

  await waitFor(() => expect(window.location.hash).toContain("0x10017c0"));
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Command line")));
});

it("le popup apparaît sur « af », ↓ puis Tab insère l'entrée", async () => {
  const { user } = await open("rizin");
  const input = await focusBar();
  await user.type(input, "af");

  const list = await waitPopup();
  const options = within(list).getAllByRole("option");
  expect(options.length).toBeGreaterThan(1);
  // aucune sélection : ↓ sélectionne « af », un second ↓ passe à « afn »
  fireEvent.keyDown(input, { key: "ArrowDown" });
  await waitFor(() => expect(options[0].getAttribute("aria-selected")).toBe("true"));
  fireEvent.keyDown(input, { key: "ArrowDown" });
  await waitFor(() => expect(options[1].getAttribute("aria-selected")).toBe("true"));
  fireEvent.keyDown(input, { key: "Tab" });

  await waitFor(() => expect((screen.getByLabelText("Command line") as HTMLInputElement).value).toBe("afn "));
  // le popup s'est fermé et le focus est resté dans la barre
  expect(document.querySelector('[aria-label="Command completions"]')).toBeNull();
  expect(document.activeElement).toBe(screen.getByLabelText("Command line"));
});

it("la ligne d'aide de la commande courante s'affiche", async () => {
  const { user } = await open("rizin");
  const input = await focusBar();
  await user.type(input, "af");

  await waitFor(() => {
    const help = document.querySelector("[data-completion-help]") as HTMLElement | null;
    expect(help?.textContent).toContain("af @ <addr>");
  });
  // elle reste pendant la frappe des arguments
  await user.type(input, " @ 0x10019a0");
  await waitFor(() => {
    const help = document.querySelector("[data-completion-help]") as HTMLElement | null;
    expect(help?.textContent).toContain("afn <new name> @ <addr>");
  });
});

it("Échap ferme le popup sans perdre le focus, le second le rend à la vue", async () => {
  const { user } = await open("rizin");
  const input = await focusBar();
  await user.type(input, "af");
  await waitPopup();

  fireEvent.keyDown(input, { key: "Escape" });
  await waitFor(() => expect(document.querySelector('[aria-label="Command completions"]')).toBeNull());
  expect(document.activeElement).toBe(screen.getByLabelText("Command line"));

  fireEvent.keyDown(input, { key: "Escape" });
  // 2ᵉ Échap : le focus revient à une vue réelle, jamais à <body>
  await waitFor(() => {
    const active = document.activeElement as HTMLElement | null;
    expect(active).not.toBe(screen.getByLabelText("Command line"));
    expect(active?.tagName).not.toBe("BODY");
    expect(active?.getAttribute("data-pane")).toBeTruthy();
  });
});

it("popup fermé, ↑ rappelle l'historique", async () => {
  const { user } = await open();
  const input = await focusBar();
  await user.type(input, "x 0x1000{Enter}");
  await waitFor(() => expect(readHistory("p1")).toEqual(["x 0x1000"]));
  // on efface et on ferme le popup
  await user.clear(input);
  await waitFor(() => expect(document.querySelector('[aria-label="Command completions"]')).toBeNull());

  fireEvent.keyDown(input, { key: "ArrowUp" });
  await waitFor(() => expect((screen.getByLabelText("Command line") as HTMLInputElement).value).toBe("x 0x1000"));
});

it("une erreur de /complete ne montre rien et ne bloque pas la saisie", async () => {
  const { service, user } = await open("rizin");
  service.completeFails = true;
  const input = await focusBar();
  await user.type(input, "af");
  await new Promise((resolve) => setTimeout(resolve, 250));

  expect(document.querySelector('[aria-label="Command completions"]')).toBeNull();
  expect(document.querySelector("[data-completion-help]")).toBeNull();
  expect((screen.getByLabelText("Command line") as HTMLInputElement).value).toBe("af");
  expect(document.querySelectorAll('[role="alert"]')).toHaveLength(0);
});

it("le popup est borné à 8 lignes et garde l'entrée sélectionnée visible", async () => {
  const { user } = await open("rizin");
  const input = await focusBar();
  await user.type(input, "af");
  const list = await waitPopup();

  // hauteur bornée + défilement interne
  expect(list.className).toContain("max-h-[160px]");
  expect(list.className).toContain("overflow-y-auto");

  // ↓ jusqu'à la dernière entrée : elle devient sélectionnée sans déborder
  const options = within(list).getAllByRole("option");
  for (let step = 0; step < options.length; step += 1) {
    fireEvent.keyDown(input, { key: "ArrowDown" });
  }
  const selected = options.filter((entry) => entry.getAttribute("aria-selected") === "true");
  expect(selected).toHaveLength(1);
  expect(selected[0]).toBe(options[options.length - 1]);
});

it("le 2ᵉ Échap rend le focus au panneau C quand aucune vue ne l'avait", async () => {
  await open("ghidra");
  await focusBar();
  // aucune vue n'avait le focus avant `:` : repli sur le panneau C
  fireEvent.keyDown(screen.getByLabelText("Command line"), { key: "Escape" });
  await waitFor(() => {
    const active = document.activeElement as HTMLElement | null;
    expect(active?.tagName).not.toBe("BODY");
    expect(active?.tagName).not.toBe("INPUT");
  });
});
