/**
 * Défilement du C (et du désassemblage) après une édition.
 *
 * Une édition recharge l'artefact : la vue ne doit **pas** remonter en haut si
 * c'est la même fonction. Changer de fonction, en revanche, repart du haut.
 *
 * jsdom ne calcule pas de mise en page : `scrollTop` est une propriété libre,
 * ce qui suffit — si le nœud est démonté/remonté ou si le code remet 0, la
 * valeur posée disparaît, et c'est exactement ce qu'on veut détecter.
 */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

const base = {
  size: 1000,
  sha256: "c".repeat(64),
  status: "ready" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

/** Une entrée d'historique, pour que le bouton Undo soit actif. */
const historyEntry = {
  id: "e1",
  action: "rename" as const,
  target: "/function/0x1000:Code_x86_64",
  label: "Rename demo_entry → renamed_entry",
  before: "demo_entry",
  after: "renamed_entry",
  at: "2026-01-01T10:00:00.000Z",
};

async function openProject(engine: "revng" | "rizin" | "ghidra") {
  const project = { ...base, id: "p1", name: "ls", engine };
  const service = new FakeService({
    projects: [project],
    functionCount: 3,
    edits: { undo: [historyEntry] },
  }).install();
  fake = service;
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy());
  return { service, view, user };
}

/** Clic sur Undo : une édition qui recharge l'artefact courant. */
async function undo(user: ReturnType<typeof userEvent.setup>, service: FakeService) {
  const before = service.calls.filter((call) => call.method === "POST" && call.url.includes("/edits/undo")).length;
  await user.click(screen.getByRole("button", { name: "Undo" }));
  await waitFor(() =>
    expect(service.calls.filter((call) => call.method === "POST" && call.url.includes("/edits/undo")).length).toBe(
      before + 1,
    ),
  );
}

for (const engine of ["revng", "rizin", "ghidra"] as const) {
  it(`garde le défilement du C après une édition (${engine})`, async () => {
    const { service, view, user } = await openProject(engine);
    const pane = view.container.querySelector('[data-pane="c"]') as HTMLElement;
    pane.scrollTop = 140;
    pane.scrollLeft = 12;

    await undo(user, service);

    // le contenu a bien été rechargé…
    await waitFor(() => expect(service.calls.some((call) => call.url.includes("/edits/undo"))).toBe(true));
    // …et la vue est restée où elle était
    const after = view.container.querySelector('[data-pane="c"]') as HTMLElement;
    expect(after.scrollTop).toBe(140);
    expect(after.scrollLeft).toBe(12);
  });
}

it("changer de fonction remet le défilement du C en haut", async () => {
  const { view, user } = await openProject("ghidra");
  const pane = view.container.querySelector('[data-pane="c"]') as HTMLElement;
  pane.scrollTop = 140;

  // deuxième fonction de la liste
  const list = await waitFor(() => {
    const element = view.container.querySelector('[aria-label="Function list"], [data-row]')?.closest("div") ?? null;
    expect(element).toBeTruthy();
    return element as HTMLElement;
  });
  const rows = within(list).getAllByRole("button");
  await user.click(rows[1]);

  await waitFor(() => expect(view.container.querySelector('[data-pane="c"]')).toBeTruthy());
  expect((view.container.querySelector('[data-pane="c"]') as HTMLElement).scrollTop).toBe(0);
});

it("garde le défilement du désassemblage après une édition", async () => {
  const { service, view, user } = await openProject("ghidra");
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  const pane = await waitFor(() => {
    const element = view.container.querySelector('[data-pane="asm"]') as HTMLElement | null;
    expect(element).toBeTruthy();
    return element!;
  });
  pane.scrollTop = 90;

  await undo(user, service);

  await waitFor(() => expect(view.container.querySelector('[data-pane="asm"]')).toBeTruthy());
  expect((view.container.querySelector('[data-pane="asm"]') as HTMLElement).scrollTop).toBe(90);
});
