/**
 * Garde-fous de la couche réseau du bloc 1 :
 *  - l'interface ne parle jamais directement au daemon (127.0.0.1:8000) ;
 *  - toutes les requêtes passent par le service, même origine (`/api/uv/*`) ;
 *  - recharger la page sur `#/project/<id>` rouvre bien ce projet.
 */
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import App from "../App";
import { ENGINE_BASE, engineSource } from "./index";
import { FakeService } from "../test/fake-service";
import type { Project } from "../api/types";

let fake: FakeService;

function readyProject(overrides: Partial<Project> = {}): Project {
  return {
    id: "p1",
    name: "ls",
    size: 138_216,
    sha256: "a".repeat(64),
    status: "ready",
    createdAt: "2026-01-01T10:00:00.000Z",
    timeoutMs: 30 * 60 * 1000,
    elapsedMs: 1000,
    ...overrides,
  };
}

beforeEach(() => {
  window.location.hash = "#/";
  window.history.replaceState(null, "", "/");
  fake = new FakeService({ projects: [readyProject()] }).install();
});

afterEach(() => {
  fake.uninstall();
});

describe("couche réseau", () => {
  it("pointe le relais du service, pas une URL de daemon", () => {
    expect(ENGINE_BASE).toBe("/api/uv/engine");
    const status = engineSource().status;
    expect(status.detail).not.toContain("127.0.0.1:8000");
    expect(status.detail.startsWith("/api/uv/engine")).toBe(true);
  });

  it("n'émet aucune requête vers 127.0.0.1:8000 depuis l'accueil", async () => {
    render(<App />);
    await screen.findByText("ls");

    expect(fake.calls.length).toBeGreaterThan(0);
    for (const call of fake.calls) {
      expect(call.url).not.toContain("127.0.0.1:8000");
      expect(call.url.startsWith("/api/uv/")).toBe(true);
    }
  });

  it("ouvre l'espace de travail et garde le projet dans l'URL", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(await screen.findByRole("button", { name: "Open" }));

    // le projet est dans l'URL, et la fonction par défaut y est inscrite
    await waitFor(() => expect(window.location.hash.startsWith("#/project/p1")).toBe(true));
    await waitFor(() => expect(window.location.hash).toContain("/fn/"), { timeout: 5000 });
    // le projet est rendu actif puis le modèle est lu par le relais
    await waitFor(() => expect(screen.getAllByText("demo_entry").length).toBeGreaterThan(0), { timeout: 5000 });

    const urls = fake.calls.map((call) => call.url);
    expect(urls).toContain("/api/uv/projects/p1/open");
    expect(urls).toContain("/api/uv/index/functions");
    expect(urls.every((url) => url.startsWith("/api/uv/"))).toBe(true);
  });

  it("recharge la page sur #/project/p1 et rouvre le projet", async () => {
    window.location.hash = "#/project/p1";

    render(<App />);

    // POST /open est rejoué au montage : c'est ce qui rend le projet actif
    await waitFor(() => expect(fake.calls.some((call) => call.url === "/api/uv/projects/p1/open")).toBe(true));
    await waitFor(() => expect(screen.getAllByText("demo_entry").length).toBeGreaterThan(0), { timeout: 5000 });
    expect(fake.activeProjectId).toBe("p1");
  });

  it("affiche l'erreur du relais quand aucun projet n'est actif", async () => {
    window.location.hash = "#/project/inconnu";

    render(<App />);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Project not found");
  });
});

describe("démo explicite", () => {
  it("?demo=1 n'appelle jamais le service", async () => {
    window.history.replaceState(null, "", "/?demo=1");
    window.location.hash = "#/";

    render(<App />);

    await act(async () => {
      await Promise.resolve();
    });

    expect((await screen.findAllByText(/Demo mode/i)).length).toBeGreaterThan(0);
    expect(fake.calls).toHaveLength(0);
  });
});
