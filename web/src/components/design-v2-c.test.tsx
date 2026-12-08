/**
 * Lot C du design v2 : roving tabindex (Segmented, SidePanel, tiroir Debug),
 * accueil sans cartes, Fork & regen qui attend le projet prêt.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Home } from "../screens/Home";
import { FakeService } from "../test/fake-service";
import { inertIndex } from "../test/inert-index";
import { forkAndWait, type ForkApi } from "../lib/fork-patched";
import { PatchBanner } from "./PatchBanner";
import { Segmented } from "./Segmented";
import { SidePanel } from "./SidePanel";
import type { NavSource } from "../api/nav";
import type { Project } from "../api/types";

const group = (name: string) => screen.getByRole("group", { name });
const buttons = (root: HTMLElement) => Array.from(root.querySelectorAll<HTMLButtonElement>("button[data-roving-item]"));
const tabIndexes = (root: HTMLElement) => buttons(root).map((button) => button.tabIndex);

describe("roving tabindex : Segmented", () => {
  const onClick = vi.fn();
  const segments = [
    { id: "c", label: "C", pressed: false, onClick },
    { id: "asm", label: "ASM", pressed: true, onClick },
    { id: "hex", label: "Hex", pressed: false, onClick },
    { id: "debug", label: "Debug", live: true, onClick },
  ];

  it("un seul tabIndex=0 : le segment actif", () => {
    render(<Segmented label="View" segments={segments} />);
    expect(tabIndexes(group("View"))).toEqual([-1, 0, -1, -1]);
  });

  it("sans segment actif, le premier est tabulable", () => {
    render(<Segmented label="View" segments={segments.map((segment) => ({ ...segment, pressed: false }))} />);
    expect(tabIndexes(group("View"))).toEqual([0, -1, -1, -1]);
  });

  it("flèches avec bouclage, Home et End déplacent le focus sans activer", () => {
    render(<Segmented label="View" segments={segments} />);
    const items = buttons(group("View"));
    items[1]!.focus();
    fireEvent.keyDown(items[1]!, { key: "ArrowRight" });
    expect(document.activeElement).toBe(items[2]);
    fireEvent.keyDown(items[2]!, { key: "End" });
    expect(document.activeElement).toBe(items[3]);
    fireEvent.keyDown(items[3]!, { key: "ArrowRight" });
    expect(document.activeElement).toBe(items[0]);
    fireEvent.keyDown(items[0]!, { key: "ArrowLeft" });
    expect(document.activeElement).toBe(items[3]);
    fireEvent.keyDown(items[3]!, { key: "Home" });
    expect(document.activeElement).toBe(items[0]);
    expect(onClick).not.toHaveBeenCalled();
  });
});

describe("roving tabindex : onglets du panneau latéral", () => {
  const nav: NavSource = {
    xrefsFrom: async (functionId) => ({ epoch: 0, function: functionId, callees: [], data: [] }),
    callGraph: async (functionId) => ({ epoch: 0, root: { target: functionId, name: "root", kind: "function" } }),
    names: async () => ({ epoch: 0, names: [] }),
    exports: async () => ({ epoch: 0, exports: [] }),
    segments: async () => ({ epoch: 0, segments: [] }),
  };

  it("Functions tabulable seul ; les flèches parcourent Imports, Strings…", async () => {
    const { container } = render(
      <SidePanel
        functions={[]}
        selectedId={null}
        onSelect={() => {}}
        index={inertIndex}
        epochToken="p1:0"
        onCallers={() => {}}
        onStringUses={() => {}}
        onCopyString={() => {}}
        onShowInHex={() => {}}
        nav={nav}
        onOpenName={() => {}}
        onOpenSegment={() => {}}
        loadingFunctions={false}
        errorFunctions={null}
      />,
    );
    const bar = await waitFor(() => {
      const found = container.querySelector<HTMLElement>("[data-side-tabs]");
      expect(found).toBeTruthy();
      return found!;
    });
    const items = buttons(bar);
    expect(items.length).toBeGreaterThanOrEqual(5);
    expect(items.map((button) => button.tabIndex).filter((value) => value === 0)).toHaveLength(1);
    expect(items[0]!.tabIndex).toBe(0);
    items[0]!.focus();
    fireEvent.keyDown(items[0]!, { key: "ArrowRight" });
    expect(document.activeElement).toBe(items[1]);
    expect(items[0]!.getAttribute("aria-pressed")).toBe("true");
    fireEvent.keyDown(items[1]!, { key: "ArrowLeft" });
    fireEvent.keyDown(items[0]!, { key: "ArrowLeft" });
    expect(document.activeElement).toBe(items[items.length - 1]);
    fireEvent.keyDown(items[items.length - 1]!, { key: "Home" });
    expect(document.activeElement).toBe(items[0]);
  });
});

describe("accueil sans cartes", () => {
  it("projets, import et état vide : filet fin en haut, ni fond ni cadre arrondi", async () => {
    const fake = new FakeService({
      projects: [
        {
          id: "p1",
          name: "ls",
          size: 100,
          sha256: "a".repeat(64),
          status: "ready",
          createdAt: "2026-01-01T10:00:00.000Z",
          timeoutMs: 1,
        } as Project,
      ],
    }).install();
    try {
      const { container } = render(<Home onOpen={() => {}} />);
      const row = (await screen.findByText("ls")).closest("li")!;
      expect(row.className).toContain("border-t");
      expect(row.className).not.toMatch(/rounded|bg-night-violet/);
      const importZone = screen.getByLabelText("Import a binary");
      expect(importZone.className).toContain("border-t");
      expect(importZone.className).not.toMatch(/rounded|border-dashed/);
      expect(container.querySelector(".rounded-2xl")).toBeNull();
      expect(screen.getByText("Projects")).toBeTruthy();
      expect(screen.getByRole("button", { name: "Open" })).toBeTruthy();
    } finally {
      fake.uninstall();
    }
  });

  it("mode démo : plus de carte non plus", () => {
    const { container } = render(<Home demo onOpen={() => {}} />);
    expect(container.querySelector(".rounded-2xl")).toBeNull();
    expect(screen.getByRole("button", { name: "Open demo workspace" })).toBeTruthy();
  });
});

describe("Fork & regen attend le projet prêt", () => {
  const project = (status: Project["status"], error?: string) => ({ id: "f1", status, error }) as Project;

  it("ne rend l'id qu'une fois le projet prêt, en passant par forking puis analyzing", async () => {
    const statuses: Project["status"][] = ["queued", "analyzing", "ready"];
    const api: ForkApi = {
      forkPatched: vi.fn(async () => ({ id: "f1", name: "x-patched", engine: "revng" as const })),
      getProject: vi.fn(async () => project(statuses.shift()!)),
    };
    const phases: string[] = [];
    const id = await forkAndWait(api, (phase) => phases.push(phase), undefined, 1);
    expect(id).toBe("f1");
    expect(api.getProject).toHaveBeenCalledTimes(3);
    expect(phases).toEqual(["forking", "analyzing"]);
  });

  it("une analyse en échec ou un fork refusé rejette", async () => {
    const failing: ForkApi = {
      forkPatched: async () => ({ id: "f1", name: "x", engine: "revng" as const }),
      getProject: async () => project("failed", "boom"),
    };
    await expect(forkAndWait(failing, () => {}, undefined, 1)).rejects.toThrow(/failed: boom/);
    const refused: ForkApi = {
      forkPatched: async () => {
        throw new Error("no patches");
      },
      getProject: async () => project("ready"),
    };
    await expect(forkAndWait(refused, () => {}, undefined, 1)).rejects.toThrow("no patches");
  });

  const base = { engine: "revng" as const, patchCount: 1, stale: true, dismissed: false, onDismiss: () => {} };

  it("le bouton affiche Forking… puis Analysing…, désactivé : pas de double clic", () => {
    const onFork = vi.fn();
    const view = render(<PatchBanner {...base} onFork={onFork} forkPhase="forking" />);
    const forking = screen.getByRole("button", { name: "Forking…" }) as HTMLButtonElement;
    expect(forking.disabled).toBe(true);
    fireEvent.click(forking);
    expect(onFork).not.toHaveBeenCalled();
    view.rerender(<PatchBanner {...base} onFork={onFork} forkPhase="analyzing" />);
    expect((screen.getByRole("button", { name: "Analysing…" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("l'erreur du fork est annoncée dans le bandeau", () => {
    render(<PatchBanner {...base} onFork={() => {}} forkError="Fork analysis failed: boom" />);
    expect(screen.getByRole("alert").textContent).toContain("boom");
    expect((screen.getByRole("button", { name: "Fork & regen" }) as HTMLButtonElement).disabled).toBe(false);
  });
});

