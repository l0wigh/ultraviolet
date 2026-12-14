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
    // l'état est toujours affiché (menthe pour Ready)
    expect(within(row).getByText("Ready")).toBeTruthy();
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

  it("le moteur par défaut est Rizin", async () => {
    install();
    const { container } = render(<Home onOpen={() => {}} />);
    const help = () => container.querySelector("[data-engine-help]")!.textContent ?? "";
    expect(help()).toMatch(/Rizin/);
    const engines = screen.getByRole("group", { name: "Analysis engine" });
    expect(within(engines).getByRole("button", { name: "Rizin + rz-ghidra" }).getAttribute("aria-pressed")).toBe("true");
  });

  it("ne propose que deux moteurs : Rizin et Ghidra", async () => {
    install();
    render(<Home onOpen={() => {}} />);
    const engines = screen.getByRole("group", { name: "Analysis engine" });
    const labels = within(engines)
      .getAllByRole("button")
      .map((button) => button.textContent);
    expect(labels).toEqual(["Rizin + rz-ghidra", "Ghidra"]);
    expect(within(engines).queryByText(/rev\.ng/i)).toBeNull();
  });

  it("un projet dont le moteur a été retiré affiche le message du service", async () => {
    install({
      projects: [
        project({
          status: "failed",
          error: "Engine removed. Delete this project and import the binary again.",
        }),
      ],
    });
    render(<Home onOpen={() => {}} />);
    expect(await screen.findByText("Failed")).toBeTruthy();
    expect(
      screen.getByText("Engine removed. Delete this project and import the binary again."),
    ).toBeTruthy();
  });

  it("le texte d'aide suit le moteur choisi", async () => {
    install();
    const user = userEvent.setup();
    const { container } = render(<Home onOpen={() => {}} />);
    const help = () => container.querySelector("[data-engine-help]")!.textContent ?? "";
    expect(help()).toMatch(/Rizin/);
    const engines = screen.getByRole("group", { name: "Analysis engine" });
    await user.click(within(engines).getByRole("button", { name: "Rizin + rz-ghidra" }));
    expect(help()).toMatch(/Rizin/);
    expect(help()).not.toMatch(/not available/);
    await user.click(within(engines).getByRole("button", { name: "Ghidra" }));
    expect(help()).toMatch(/Ghidra analysis at import/);
  });

  it("la carte d'import précède la liste des projets, et la carte NFO a disparu", async () => {
    install({ projects: [project()] });
    const { container } = render(<Home onOpen={() => {}} />);
    await screen.findByText("ls");
    const text = container.textContent ?? "";
    expect(text.indexOf("Import a binary…")).toBeGreaterThan(-1);
    expect(text).not.toMatch(/release info|greetz|docker volume persisted/);
    expect(screen.queryByLabelText("Release NFO and credits")).toBeNull();
  });

  it("montre l'erreur d'une analyse échouée", async () => {
    install({ projects: [project({ status: "failed", error: "Analysis timed out after 30 min" })] });
    render(<Home onOpen={() => {}} />);

    expect(await screen.findByText("Failed")).toBeTruthy();
    expect(screen.getByText("Analysis timed out after 30 min")).toBeTruthy();
  });
});

describe("Home — accueil compact (1024×600)", () => {

  it("Identity ne garde que le logo, centré et réduit (~50 % de l'ancien 374 px)", async () => {
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);
    const identity = screen.getByLabelText("Identity");
    expect(identity.className).not.toContain("uv-island");
    expect(identity.className).toContain("flex flex-col");
    expect(identity.className).toContain("items-center");
    expect(identity.className).toContain("justify-center");
    expect(identity.querySelector("h1")!.className).toContain("w-[clamp(170px,13vw,187px)]");
    expect(identity.textContent).not.toMatch(/public release|never leaves/);
  });

  it("Projects prend toute la hauteur de sa colonne (liste défilante)", async () => {
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);
    expect(screen.getByLabelText("Projects").className).toContain("min-h-[200px]");
    expect(screen.getByLabelText("Projects").className).toContain("flex-1");
  });

  it("la carte d'import défile en interne, boutons et pied restent fixes", async () => {
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);
    const card = screen.getByLabelText("Import a binary");
    expect(card.className).toContain("min-h-0");
    const body = card.querySelector(".overflow-y-auto") as HTMLElement | null;
    expect(body).not.toBeNull();
    expect(body!.className).toContain("min-h-0");
    expect(body!.className).toContain("overscroll-contain");
    // bouton d'import et pied HORS du corps défilant : toujours visibles
    expect(body!.contains(screen.getByRole("button", { name: "Import a binary…" }))).toBe(false);
    expect(card.contains(screen.getByRole("button", { name: "Import a binary…" }))).toBe(true);
    expect(body!.textContent).not.toMatch(/Local container ready/);
    expect(card.textContent).toMatch(/Local container ready/);
  });
});

describe("Home — import", () => {
  it("importe par le bouton (multipart, champ file)", async () => {
    const service = install();
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);

    await user.upload(screen.getByLabelText("Binary file"), new File(["ELF"], "ls", { type: "application/octet-stream" }));

    // UV-006 : un import réussi n'affiche aucun message (ni status, ni alert)
    const upload = service.calls.find((call) => call.method === "POST" && call.url === "/api/uv/projects");
    await waitFor(() => expect(upload).toBeTruthy());
    expect((upload!.body as FormData).get("file")).toBeInstanceOf(File);
    expect(await screen.findByText("Analyzing")).toBeTruthy();
    // le seul role="status" autorisé est l'indicateur d'état « Analysis in progress » (liste), pas un toast
    expect(screen.queryByText(/Imported ls/)).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getAllByRole("status").every((el) => el.textContent === "Analysis in progress")).toBe(true);
  });

  it("un dépôt de fichier sur la carte ne lance aucun import", async () => {
    const service = install();
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);

    fireEvent.drop(screen.getByLabelText("Import a binary"), {
      dataTransfer: { files: [new File(["ELF"], "dropme", { type: "application/octet-stream" })] },
    });

    expect(service.calls.some((call) => call.method === "POST")).toBe(false);
    expect(screen.queryByText(/Imported dropme/i)).toBeNull();
  });

  it("« Import a binary… » est le premier bouton de la carte, avant le choix du moteur", async () => {
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);

    const card = screen.getByLabelText("Import a binary");
    const buttons = within(card).getAllByRole("button");
    expect(buttons[0].textContent).toBe("Import a binary…");
    const engine = within(card).getByRole("button", { name: /Rizin/ });
    expect(buttons[0].compareDocumentPosition(engine) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("au clavier, l'input fichier caché est sauté : Import a binary… est le seul point d'entrée", async () => {
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);
    const input = screen.getByLabelText("Binary file");
    const card = screen.getByLabelText("Import a binary");
    const button = within(card).getByRole("button", { name: "Import a binary…" });
    const user = userEvent.setup();

    within(card).getByRole("button", { name: "Rizin + rz-ghidra" }).focus();
    await user.tab({ shift: true });
    expect(document.activeElement).toBe(button);

    await user.tab({ shift: true });
    expect(document.activeElement).not.toBe(input);
    expect(input.getAttribute("tabindex")).toBe("-1");
  });

  it("le bouton « Import a binary… » ouvre le sélecteur de fichier", async () => {
    render(<Home onOpen={() => {}} />);
    await screen.findByText(/No projects yet/i);
    const click = vi.spyOn(screen.getByLabelText("Binary file"), "click");

    await userEvent.setup().click(screen.getByRole("button", { name: "Import a binary…" }));

    expect(click).toHaveBeenCalledTimes(1);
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

});

describe("Home — filtre, recherche rapide, Ghidra", () => {
  const list = () => [
    project({ id: "a", name: "alpha.bin", status: "ready" }),
    project({ id: "b", name: "beta.so", status: "analyzing", elapsedMs: 3000 }),
    project({ id: "c", name: "gamma.exe", status: "failed", error: "boom" }),
  ];

  it("filtre All | Ready | Active", async () => {
    install({ projects: list() });
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);
    await screen.findByText("alpha.bin");
    const filter = screen.getByRole("group", { name: "Filter projects" });

    await user.click(within(filter).getByRole("button", { name: "Ready" }));
    expect(screen.getByText("alpha.bin")).toBeTruthy();
    expect(screen.queryByText("beta.so")).toBeNull();
    expect(screen.queryByText("gamma.exe")).toBeNull();

    await user.click(within(filter).getByRole("button", { name: "Active" }));
    expect(screen.getByText("beta.so")).toBeTruthy();
    expect(screen.queryByText("alpha.bin")).toBeNull();

    await user.click(within(filter).getByRole("button", { name: "All" }));
    expect(screen.getByText("gamma.exe")).toBeTruthy();
    expect(screen.getByText("alpha.bin")).toBeTruthy();
  });

  it("la recherche rapide filtre la liste par nom et Ctrl P la focalise", async () => {
    install({ projects: list() });
    const user = userEvent.setup();
    render(<Home onOpen={() => {}} />);
    await screen.findByText("alpha.bin");

    fireEvent.keyDown(window, { key: "p", ctrlKey: true });
    const search = screen.getByRole("searchbox", { name: "Search projects" });
    expect(document.activeElement).toBe(search);

    await user.type(search, "BETA");
    expect(screen.getByText("beta.so")).toBeTruthy();
    expect(screen.queryByText("alpha.bin")).toBeNull();
    expect(screen.getByText(/1 of 3/)).toBeTruthy();

    await user.clear(search);
    await user.type(search, "zzz");
    expect(screen.getByText(/No project matches/)).toBeTruthy();
  });

  it("affiche l'hôte réel dans la marque et « Full analysis » seulement pour Ghidra", async () => {
    install();
    const user = userEvent.setup();
    const { container } = render(<Home onOpen={() => {}} />);
    expect(container.querySelector("[data-host-tag]")!.textContent).toBe(window.location.host);
    expect(screen.queryByLabelText("Full analysis")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Ghidra" }));
    expect(screen.getByLabelText("Full analysis")).toBeTruthy();
  });
});
