/**
 * Isolation par projet.
 *
 * Deux binaires peuvent partager le même epoch et exactement les mêmes adresses
 * de fonctions : si le cache d'artefacts ou un état d'écran survit au changement
 * de projet, on affiche le code du précédent — c'est le symptôme « je vois
 * toujours le code de ls ». Ces tests reproduisent ce cas : A et B ont le même
 * epoch, les mêmes adresses, mais des contenus différents.
 */
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { inertIndex } from "../test/inert-index";
import { Workspace } from "./Workspace";
import { FakeService } from "../test/fake-service";
import type { Edit } from "../api/types";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
});

function project(id: string, name: string) {
  return {
    id,
    name,
    size: 1000,
    sha256: "a".repeat(64),
    status: "ready" as const,
    createdAt: "2026-01-01T10:00:00.000Z",
    timeoutMs: 30 * 60 * 1000,
    elapsedMs: 10,
  };
}

/** Deux projets, même epoch (1) et mêmes adresses, contenus différents. */
function install(extra: { alphaEdits?: { undo?: Edit[] }; alphaDelayMs?: number } = {}): FakeService {
  fake = new FakeService({
    projects: [project("pA", "alpha.bin"), project("pB", "beta.bin")],
    artifactDelayMs: 0,
    projectContent: {
      pA: { prefix: "alpha_", functionCount: 3, epoch: 1, artifactDelayMs: extra.alphaDelayMs ?? 0, edits: extra.alphaEdits },
      pB: { prefix: "beta_", functionCount: 3, epoch: 1 },
    },
  }).install();
  return fake;
}

function panelText(): string {
  return document.querySelector(".ptml")?.textContent ?? "";
}

function listText(): string {
  return Array.from(document.querySelectorAll('[role="option"]')).map((node) => node.textContent ?? "").join("|");
}

function artifactCalls(service: FakeService): number {
  return service.calls.filter((call) => call.url.endsWith("/api/artifact")).length;
}

describe("deux projets aux mêmes adresses et au même epoch", () => {
  it("ouvrir A puis B affiche le C et la liste de B, sans cache resservi", async () => {
    const service = install();
    const user = userEvent.setup();
    window.location.hash = "#/project/pA";
    render(<App />);

    await waitFor(() => expect(panelText()).toContain("alpha_entry"), { timeout: 5000 });
    expect(listText()).toContain("alpha_helper");
    const callsAfterA = artifactCalls(service);
    expect(callsAfterA).toBeGreaterThan(0);

    // retour à l'accueil, puis ouverture de B
    await user.click(screen.getByRole("button", { name: /Projects/ }));
    await waitFor(() => expect(screen.getByText("beta.bin")).toBeTruthy());
    const rows = screen.getAllByRole("button", { name: "Open" });
    await user.click(rows[rows.length - 1]);

    await waitFor(() => expect(panelText()).toContain("beta_entry"), { timeout: 5000 });
    expect(panelText()).not.toContain("alpha_entry");
    expect(listText()).toContain("beta_helper");
    expect(listText()).not.toContain("alpha_helper");

    // B a bien redemandé ses artefacts : rien n'a été resservi du cache de A
    expect(artifactCalls(service)).toBeGreaterThan(callsAfterA);
  });

  it("une réponse tardive de A n'écrase pas B", async () => {
    const service = install({ alphaDelayMs: 250 });
    window.location.hash = "#/project/pA";
    render(<App />);

    // on quitte A avant que son artefact ne revienne
    await waitFor(() => expect(service.calls.some((call) => call.url === "/api/uv/projects/pA/open")).toBe(true));
    await act(async () => {
      window.location.hash = "#/project/pB";
    });

    await waitFor(() => expect(panelText()).toContain("beta_entry"), { timeout: 5000 });

    // la réponse de A arrive après coup : elle doit être ignorée
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 400));
    });
    expect(panelText()).toContain("beta_entry");
    expect(panelText()).not.toContain("alpha_entry");
  });

  it("l'historique undo/redo de B vient de B, pas de A", async () => {
    const edit: Edit = {
      id: "eA",
      action: "rename",
      target: "/function/0x1000:Code_x86_64",
      label: "Rename alpha_entry → alpha_renamed",
      before: "alpha_entry",
      after: "alpha_renamed",
      at: "2026-01-01T10:00:00.000Z",
    };
    const service = install({ alphaEdits: { undo: [edit] } });
    const user = userEvent.setup();

    // A a un historique
    window.location.hash = "#/project/pA";
    render(<App />);
    await waitFor(() => expect(panelText()).toContain("alpha_entry"), { timeout: 5000 });
    await waitFor(() => expect((screen.getByRole("button", { name: "Undo" }) as HTMLButtonElement).disabled).toBe(false));
    expect(screen.getByRole("button", { name: "Undo" }).getAttribute("title")).toBe(
      "Undo: Rename alpha_entry → alpha_renamed",
    );

    // B n'en a aucun : les boutons repartent désactivés
    await user.click(screen.getByRole("button", { name: /Projects/ }));
    await waitFor(() => expect(screen.getByText("beta.bin")).toBeTruthy());
    const rows = screen.getAllByRole("button", { name: "Open" });
    await user.click(rows[rows.length - 1]);

    await waitFor(() => expect(panelText()).toContain("beta_entry"), { timeout: 5000 });
    const undoB = screen.getByRole("button", { name: "Undo" }) as HTMLButtonElement;
    await waitFor(() => expect(undoB.disabled).toBe(true));
    expect(undoB.getAttribute("title")).toBe("Nothing to undo");
    expect(screen.getByRole("button", { name: "Redo" }).getAttribute("title")).toBe("Nothing to redo");

    // et l'historique relu est bien celui de B (une seule lecture par projet)
    const editsReads = service.calls.filter((call) => call.url === "/api/uv/edits" && call.method === "GET");
    expect(editsReads.length).toBeGreaterThanOrEqual(2);
  });

  it("recharger sur #/project/pB/fn/<id> affiche B", async () => {
    install();
    window.location.hash = "#/project/pB/fn/%2Ffunction%2F0x1000%3ACode_x86_64";
    render(<App />);

    await waitFor(() => expect(panelText()).toContain("beta_entry"), { timeout: 5000 });
    expect(listText()).toContain("beta_helper");
    expect(listText()).not.toContain("alpha_");
    // le nom du projet ouvert est affiché, pas celui d'un autre
    expect(document.querySelector("header")?.textContent).toContain("beta.bin");
  });
});

describe("clé de cache", () => {
  it("le même écran réutilisé pour un autre projet redemande l'artefact", async () => {
    // Ce cas reproduit exactement la faille : le composant n'est PAS recréé
    // (mêmes props sauf projectId), mêmes adresses, même epoch. Si la clé de
    // cache n'inclut pas le projet, le code de A est resservi pour B.
    const fakeService = install();
    const { createDaemonSource } = await import("../api/daemon");
    const { ENGINE_BASE, service } = await import("../api/service");

    await service.openProject("pA");
    const source = createDaemonSource({ baseUrl: ENGINE_BASE });
    const functions = await source.listFunctions();
    expect(functions[0].name).toBe("alpha_entry");

    const view = render(
      <Workspace
        projectId="pA"
        index={inertIndex}
        projectName="alpha.bin"
        functions={functions}
        source={source}
        status={source.status}
        loading={false}
        error={null}
        selectedId={functions[0].id}
        onSelect={() => {}}
        onHome={() => {}}
      />,
    );

    await waitFor(() => expect(panelText()).toContain("alpha_entry"), { timeout: 5000 });
    const callsAfterA = artifactCalls(fakeService);

    // on bascule sur B sans remonter le composant
    await act(async () => {
      await service.openProject("pB");
    });
    view.rerender(
      <Workspace
        projectId="pB"
        index={inertIndex}
        projectName="beta.bin"
        functions={functions}
        source={source}
        status={source.status}
        loading={false}
        error={null}
        selectedId={functions[0].id}
        onSelect={() => {}}
        onHome={() => {}}
      />,
    );

    await waitFor(() => expect(panelText()).toContain("beta_entry"), { timeout: 5000 });
    expect(panelText()).not.toContain("alpha_entry");
    expect(artifactCalls(fakeService)).toBeGreaterThan(callsAfterA);
  });
});
