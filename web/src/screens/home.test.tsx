/**
 * Accueil des projets : import, suivi, annulation, ouverture, suppression.
 * Tout passe par la vraie couche `src/api` contre le faux service du contrat.
 */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Home } from "./Home";
import { FakeService } from "../test/fake-service";
import type { Project } from "../api/types";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  vi.useRealTimers();
});

function project(overrides: Partial<Project> = {}): Project {
  return {
    id: "p1",
    name: "ls",
    size: 138_216,
    sha256: "a".repeat(64),
    status: "ready",
    createdAt: "2026-01-01T10:00:00.000Z",
    timeoutMs: 30 * 60 * 1000,
    elapsedMs: 65_000,
    ...overrides,
  };
}

function install(options: ConstructorParameters<typeof FakeService>[0] = {}): FakeService {
  fake = new FakeService(options).install();
  return fake;
}

describe("Home — liste des projets", () => {
  it("affiche l'état vide", async () => {
    install();
    render(<Home onOpen={() => {}} />);
    expect(await screen.findByText(/No projects yet/i)).toBeTruthy();
  });

  it("affiche nom, taille, statut et durée", async () => {
    install({ projects: [project()] });
    render(<Home onOpen={() => {}} />);

    const row = (await screen.findByText("ls")).closest("li")!;
    // état normal : aucune pastille « Ready »
    expect(within(row).queryByText("Ready")).toBeNull();
    expect(row.textContent).toContain("135 KB");
    expect(row.textContent).toContain("analysed in 1m 05s");
    expect(row.textContent).not.toContain("of 30 min");
  });

  it("une analyse en cours garde sa pastille et sa durée", async () => {
    install({ projects: [project({ status: "analyzing", elapsedMs: 45_000 })] });
    render(<Home onOpen={() => {}} />);
    const row = (await screen.findByText("ls")).closest("li")!;
    expect(within(row).getByText("Analyzing")).toBeTruthy();
    expect(row.textContent).toMatch(/running for \d+s/);
  });

  it("le texte d'aide suit le moteur choisi", async () => {
    install();
    const user = userEvent.setup();
    const { container } = render(<Home onOpen={() => {}} />);
    const help = () => container.querySelector("[data-engine-help]")!.textContent ?? "";
    expect(help()).toMatch(/Default engine/);
    await user.selectOptions(screen.getByLabelText("Analysis engine"), "rizin");
    expect(help()).toMatch(/Rizin/);
    expect(help()).not.toMatch(/not available/);
    await user.selectOptions(screen.getByLabelText("Analysis engine"), "ghidra");
    expect(help()).toMatch(/Ghidra analysis at import/);
  });

  it("l'import et la liste précèdent release info et greetz", async () => {
    install({ projects: [project()] });
    const { container } = render(<Home onOpen={() => {}} />);
    await screen.findByText("ls");
    const text = container.textContent ?? "";
    expect(text.indexOf("Choose a binary")).toBeLessThan(text.indexOf("release info"));
    expect(text.indexOf("Projects")).toBeLessThan(text.indexOf("release info"));
    expect(text.indexOf("release info")).toBeLessThan(text.indexOf("greetz"));
  });

  it("montre l'erreur d'une analyse échouée", async () => {
    install({ projects: [project({ status: "failed", error: "Analysis timed out after 30 min" })] });
    render(<Home onOpen={() => {}} />);

    expect(await screen.findByText("Failed")).toBeTruthy();
    expect(screen.getByText("Analysis timed out after 30 min")).toBeTruthy();
  });
});

describe("Home — import", () => {
  it("importe par le bouton (multipart, champ file)", async () => {
    const service = install();
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);

    await user.upload(screen.getByLabelText("Binary file"), new File(["ELF"], "ls", { type: "application/octet-stream" }));

    await waitFor(() => expect(screen.getByText(/Imported ls — analysis queued/i)).toBeTruthy());
    const upload = service.calls.find((call) => call.method === "POST" && call.url === "/api/uv/projects");
    expect((upload!.body as FormData).get("file")).toBeInstanceOf(File);
    // le service passe le projet en `analyzing` dès la première lecture
    expect(await screen.findByText("Analyzing")).toBeTruthy();
  });

  it("importe par glisser-déposer", async () => {
    const service = install();
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);

    fireEvent.drop(screen.getByLabelText("Import a binary"), {
      dataTransfer: { files: [new File(["ELF"], "dropme", { type: "application/octet-stream" })] },
    });

    await waitFor(() => expect(screen.getByText(/Imported dropme/i)).toBeTruthy());
    expect(service.calls.some((call) => call.method === "POST")).toBe(true);
  });

  it("affiche clairement l'erreur 413", async () => {
    install({ maxUploadBytes: 1024 * 1024 });
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);

    const big = new File([new Uint8Array(2 * 1024 * 1024)], "huge.bin");
    await user.upload(screen.getByLabelText("Binary file"), big);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("File too large");
    expect(alert.textContent).toContain("HTTP 413");
    expect(alert.textContent).toContain("1 MB limit");
  });
});

describe("Home — suivi et actions", () => {
  it("suit l'analyse toutes les 2 s et s'arrête quand tout est fini", async () => {
    vi.useFakeTimers();
    const service = install({
      projects: [project({ id: "p1", name: "ls", status: "queued", elapsedMs: undefined })],
    });

    render(<Home onOpen={() => {}} />);
    await act(async () => {
      await Promise.resolve();
    });

    expect(screen.getByText("Analysis in progress").textContent).toBeTruthy();

    service.tick(4000);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(screen.getByText("Analysis in progress")).toBeTruthy();
    const callsDuringAnalysis = service.calls.filter((call) => call.url === "/api/uv/projects").length;
    expect(callsDuringAnalysis).toBeGreaterThanOrEqual(2);

    // Analyse terminée : plus aucun suivi.
    service.finish("p1", "ready");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    const callsAfterReady = service.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    expect(service.calls.length).toBe(callsAfterReady);
  });

  it("annule une analyse en cours", async () => {
    const service = install({ projects: [project({ status: "analyzing", elapsedMs: 1000 })] });
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);

    await user.click(await screen.findByRole("button", { name: "Cancel" }));

    await waitFor(() => expect(screen.getByText("Cancelled")).toBeTruthy());
    expect(service.calls.some((call) => call.url === "/api/uv/projects/p1/cancel")).toBe(true);
  });

  it("propose Open seulement pour un projet prêt et délègue l'ouverture", async () => {
    install({ projects: [project({ id: "p1", status: "ready" }), project({ id: "p2", name: "busy", status: "analyzing" })] });
    const onOpen = vi.fn();
    const user = userEvent.setup();
    render(<Home onOpen={onOpen} />);

    // la liste arrive en asynchrone : on attend la première ligne prête
    const open = await screen.findByRole("button", { name: "Open" });
    expect(screen.getAllByRole("button", { name: "Open" })).toHaveLength(1);
    await user.click(open);

    expect(onOpen).toHaveBeenCalledWith("p1");
  });

  it("supprime après confirmation", async () => {
    const service = install({ projects: [project({ status: "ready" })] });
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);

    await user.click(await screen.findByRole("button", { name: "Delete" }));
    expect(service.calls.some((call) => call.method === "DELETE")).toBe(false);

    await user.click(screen.getByRole("button", { name: "Confirm delete" }));

    await waitFor(() => expect(screen.queryByText("ls")).toBeNull());
    expect(service.calls.some((call) => call.method === "DELETE" && call.url === "/api/uv/projects/p1")).toBe(true);
  });

  it("en mode démo, ne touche pas au service", async () => {
    const service = install();
    const onOpen = vi.fn();
    const user = userEvent.setup();
    render(<Home demo onOpen={onOpen} />);

    expect(screen.getByText(/Demo mode/i)).toBeTruthy();
    expect(screen.queryByLabelText("Binary file")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Open demo workspace" }));

    expect(onOpen).toHaveBeenCalledWith("demo");
    expect(service.calls).toHaveLength(0);
  });
});
