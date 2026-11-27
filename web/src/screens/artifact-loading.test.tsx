/**
 * Charge envoyée au moteur et résistance aux pannes.
 *
 * Le daemon ne supporte pas les requêtes simultanées : on vérifie ici qu'un
 * seul `/api/artifact` est en vol, que les onglets se chargent à la demande avec
 * cache, et que 502/503 produisent un message + une reprise contrôlée.
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { inertIndex } from "../test/inert-index";
import { Workspace } from "./Workspace";
import { createDaemonSource } from "../api/daemon";
import { ENGINE_BASE, service } from "../api/service";
import { FakeService, type FakeServiceOptions } from "../test/fake-service";
import type { FunctionSummary, ProjectSource } from "../api";

let fake: FakeService;
let source: ProjectSource;
let functions: FunctionSummary[];

function project(overrides: Record<string, unknown> = {}) {
  return {
    id: "p1",
    name: "ls",
    size: 1000,
    sha256: "a".repeat(64),
    status: "ready" as const,
    createdAt: "2026-01-01T10:00:00.000Z",
    timeoutMs: 30 * 60 * 1000,
    elapsedMs: 10,
    ...overrides,
  };
}

async function setup(options: FakeServiceOptions = {}) {
  fake = new FakeService({ projects: [project()], functionCount: 3, artifactDelayMs: 15, ...options }).install();
  await service.openProject("p1");
  source = createDaemonSource({ baseUrl: ENGINE_BASE });
  functions = await source.listFunctions();
  fake.artifactCalls = 0;
  fake.maxArtifactConcurrency = 0;
}

/** Délai court : on teste le parcours, pas les 2 s réelles. */
const RETRY_DELAY = 20;

/** Enveloppe minimale : la sélection courante est un état local. */
function Harness() {
  const [selected, setSelected] = useState(functions[0].id);
  return (
    <Workspace
      projectId="p1"
      index={inertIndex}
      functions={functions}
      projectName="ls"
      source={source}
      status={source.status}
      loading={false}
      error={null}
      selectedId={selected}
      onSelect={setSelected}
      onHome={() => {}}
      autoRetryDelayMs={RETRY_DELAY}
    />
  );
}

afterEach(() => {
  fake.uninstall();
  vi.useRealTimers();
});

describe("une seule requête d'artefact en vol", () => {
  it("sérialise même en changeant vite de fonction et d'onglet", async () => {
    await setup();
    const user = userEvent.setup();
    render(<Harness />);

    // rafale : les deux onglets, puis deux autres fonctions
    for (const name of ["Disassembly", "C", "Disassembly", "C"]) {
      await user.click(screen.getByRole("button", { name }));
    }
    await user.click(screen.getByRole("option", { name: /demo_helper/ }));
    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    await user.click(screen.getByRole("option", { name: /demo_tail/ }));

    await waitFor(() => expect(fake.artifactInFlight).toBe(0), { timeout: 5000 });

    expect(fake.artifactCalls).toBeGreaterThan(1);
    expect(fake.maxArtifactConcurrency).toBe(1);
  });

  it("charge l'onglet affiché, une fois, puis sert le cache", async () => {
    await setup({ artifactDelayMs: 0 });
    const user = userEvent.setup();
    const { container } = render(<Harness />);

    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    expect(fake.artifactCalls).toBe(1); // C à l'ouverture, seul artefact demandé

    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    await waitFor(() => expect(fake.artifactCalls).toBe(2));
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());

    // retour au C : déjà en cache, aucune requête
    await user.click(screen.getByRole("button", { name: "C" }));
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    expect(fake.artifactCalls).toBe(2);

    // retour au désassemblage : en cache aussi
    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    expect(fake.artifactCalls).toBe(2);
  });
});

describe("pannes du moteur", () => {
  it("502 : message puis reprise automatique unique et succès", async () => {
    await setup({ artifactDelayMs: 0, artifactFailuresLeft: 1, artifactFailureStatus: 502 });
    const { container } = render(<Harness />);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("The engine stopped unexpectedly. Retrying…");
    expect(fake.artifactCalls).toBe(1);

    // la reprise automatique arrive (délai de test), puis le succès
    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy(), { timeout: 3000 });
    expect(screen.queryByRole("alert")).toBeNull();
    expect(fake.artifactCalls).toBe(2);
  });

  it("503 : après la reprise automatique, bouton Retry et succès au clic", async () => {
    await setup({ artifactDelayMs: 0, artifactFailuresLeft: 2, artifactFailureStatus: 503 });
    const user = userEvent.setup();
    const { container } = render(<Harness />);

    await screen.findByText(/The engine stopped unexpectedly/);

    // deuxième échec : plus de reprise automatique, on attend un clic
    const alert = await screen.findByText("Engine unavailable", undefined, { timeout: 3000 });
    expect(alert).toBeTruthy();
    const retry = screen.getByRole("button", { name: "Retry" });
    expect(fake.artifactCalls).toBe(2);

    // le moteur revient : un clic suffit
    fake.artifactFailuresLeft = 0;
    await user.click(retry);

    await waitFor(() => expect(container.querySelector(".ptml")).toBeTruthy());
    expect(screen.queryByRole("alert")).toBeNull();
    expect(fake.artifactCalls).toBe(3);
  });

  it("une erreur non moteur affiche le message sans reprise automatique", async () => {
    await setup({ artifactDelayMs: 0 });
    fake.engineFails = true; // 500 : traceback texte, pas une panne « 502/503 »
    render(<Harness />);

    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("engine internal error"));
    expect(screen.getByRole("button", { name: "Retry" })).toBeTruthy();
    expect(fake.artifactCalls).toBe(1);
  });
});
