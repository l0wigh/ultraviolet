/**
 * Design v3, lot 2 : l'espace de travail en îlots opaques.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import App from "../App";
import { DisasmLineRow } from "../components/DisasmLineRow";
import { HexDiffStrip } from "../components/HexDiffStrip";
import { JumpArrowGutter } from "../components/JumpArrowGutter";
import type { Patch } from "../api/types";
import type { AsmLine } from "../lib/branch";
import { parseDisasmRows } from "../lib/disasm";
import { FakeService } from "../test/fake-service";

let fake: FakeService | null = null;

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.sessionStorage.clear();
  window.location.hash = "#/";
});

const project = (engine: "ghidra" | "rizin" | "revng") => ({
  id: "p1",
  name: "revchall",
  size: 4096,
  sha256: "f".repeat(64),
  status: "ready" as const,
  engine,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
});

const patch: Patch = {
  id: "p_000000000001",
  address: "0x1001846",
  offset: 0x846,
  original: "0f85",
  patched: "0f84",
  kind: "invert",
  source: "invert",
  at: "2026-01-01T10:00:00.000Z",
};

async function open(engine: "ghidra" | "rizin" | "revng", patches: Patch[] = []) {
  fake = new FakeService({ projects: [project(engine)], functionCount: 2, patches }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  return { view, user };
}

describe("barre du haut : quatre blocs opaques", () => {
  it("expose identité, lanceur, vues et actions, dans des blocs séparés", async () => {
    const { view } = await open("ghidra");
    const blocks = [...view.container.querySelectorAll("[data-topbar] [data-topbar-block]")].map((element) =>
      element.getAttribute("data-topbar-block"),
    );
    expect(blocks).toEqual(["identity", "launcher", "views", "actions"]);
    for (const element of view.container.querySelectorAll("[data-topbar-block]")) {
      expect(element.className).toContain("uv-cluster");
    }
    // le sélecteur de vue est autonome : il n'est pas dans le bloc d'actions
    const views = view.container.querySelector('[data-topbar-block="views"]')!;
    const actions = view.container.querySelector('[data-topbar-block="actions"]')!;
    expect(views.contains(screen.getByRole("button", { name: "Debug" }))).toBe(true);
    expect(actions.contains(views)).toBe(false);
    expect(actions.querySelector('[aria-label="Undo"]')).toBeTruthy();
    expect(actions.querySelector('[aria-label="Redo"]')).toBeTruthy();
    expect(actions.querySelector('[aria-label="Animated background"]')).toBeTruthy();
  });

  it("le lanceur Ctrl P ouvre la palette existante", async () => {
    const { view } = await open("ghidra");
    const launcher = view.container.querySelector('[data-topbar-block="launcher"]') as HTMLElement;
    expect(launcher.textContent).toContain("Ctrl P");
    fireEvent.click(launcher);
    await waitFor(() => expect(screen.getByRole("dialog")).toBeTruthy());
  });

  it("monte le fond génératif et son bouton de pause sur l'espace de travail", async () => {
    const { view } = await open("rizin");
    expect(document.querySelector("[data-generative-backdrop]")).toBeTruthy();
    const pause = view.container.querySelector('[aria-label="Animated background"]') as HTMLElement;
    expect(pause.getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(pause);
    expect(pause.getAttribute("aria-pressed")).toBe("false");
  });
});

describe("îlots", () => {
  it("Split = deux îlots opaques, C puis ASM", async () => {
    const { view, user } = await open("ghidra");
    await user.click(screen.getByRole("button", { name: "Split" }));
    await waitFor(() => expect(view.container.querySelectorAll("[data-split-pane]").length).toBe(2));
    const panes = [...view.container.querySelectorAll("[data-split-pane]")];
    expect(panes.map((pane) => pane.getAttribute("data-split-pane"))).toEqual(["c", "asm"]);
    for (const pane of panes) {
      expect(pane.className).toContain("uv-island");
      expect(pane.querySelector("[data-island-head]")).toBeTruthy();
    }
  });

  it("le navigateur est un îlot de 244 px qui garde ses sept onglets", async () => {
    const { view } = await open("rizin");
    const sidebar = view.container.querySelector("[data-sidebar]") as HTMLElement;
    expect(sidebar.className).toContain("uv-island");
    expect(sidebar.style.width).toBe("244px");
  });
});

describe("Fork & regen dans l'en-tête de l'îlot C", () => {
  it("rev.ng + patch + sortie périmée : bouton dans l'en-tête C", async () => {
    const { view, user } = await open("revng", [patch]);
    await user.click(screen.getByRole("button", { name: "C" }));
    await waitFor(() => expect(view.container.querySelector("[data-patch-banner='revng']")).toBeTruthy());
    const banner = view.container.querySelector("[data-patch-banner='revng']")!;
    expect(banner.closest("[data-island-head]")).toBeTruthy();
    expect(banner.textContent).toContain("Fork & regen");
  });

  it("Ghidra : rappel neutre dans l'en-tête C, sans bouton Fork", async () => {
    const { view, user } = await open("ghidra", [patch]);
    await user.click(screen.getByRole("button", { name: "Split" }));
    await waitFor(() => expect(view.container.querySelector("[data-patch-banner='ghidra']")).toBeTruthy());
    const banner = view.container.querySelector("[data-patch-banner='ghidra']")!;
    expect(banner.closest("[data-split-pane='c'] [data-island-head]")).toBeTruthy();
    expect(banner.textContent).not.toContain("Fork & regen");
  });

  it("Rizin : aucun bandeau", async () => {
    const { view, user } = await open("rizin", [patch]);
    await user.click(screen.getByRole("button", { name: "C" }));
    await waitFor(() => expect(view.container.querySelector("[data-island-head]")).toBeTruthy());
    expect(view.container.querySelector("[data-patch-banner]")).toBeNull();
  });
});

describe("assembleur : colonnes, flèches, ligne active", () => {
  const PTML =
    '<div data-scope="asm.instruction" data-action-context-location="/instruction/0x401000:Code_x86_64">' +
    '<span data-token="asm.mnemonic">cmp</span> <span data-token="asm.register">rsi</span>' +
    '<span data-token="asm.punctuation">,</span> <span data-token="asm.immediate-value">8</span></div>';

  it("rend « cmp rsi, 8 » exactement : mnémonique et opérandes contigus", () => {
    const [row] = parseDisasmRows(PTML, []);
    expect(row.text).toBe("cmp rsi, 8");
    const { container } = render(<DisasmLineRow row={row!} />);
    expect(container.querySelector("[data-asm-mnemonic]")?.textContent).toBe("cmp ");
    expect(container.querySelector("[data-asm-operands]")?.textContent).toBe("rsi, 8");
    expect(container.querySelector("[data-asm-body]")?.textContent).toBe("cmp rsi, 8");
  });

  it("la flèche de saut est orthogonale, coins arrondis en Q, sans C ni S", () => {
    const line = (address: string, kind: AsmLine["kind"] = "other", target: string | null = null): AsmLine => ({
      mnemonic: "",
      address,
      kind,
      target,
      targetFunction: null,
    });
    const lines = [line("0x10"), line("0x11", "cjump", "0x15"), line("0x12"), line("0x13"), line("0x14"), line("0x15")];
    const { container } = render(
      <JumpArrowGutter lines={lines} selected={null} rowHeight={24} onFollow={() => undefined} />,
    );
    const path = container.querySelector("path[data-arrow-from]")!;
    const d = path.getAttribute("d") ?? "";
    expect(d).toMatch(/^M [\d.]+ [\d.]+ H [\d.]+ Q [\d.]+ [\d.]+ [\d.]+ [\d.]+ V [\d.]+ Q [\d.]+ [\d.]+ [\d.]+ [\d.]+ H [\d.]+$/);
    expect(d).not.toMatch(/[CcSsAaTt]/);
    // saut conditionnel non sélectionné : indigo
    expect(path.getAttribute("stroke")).toBe("var(--color-arrow-cjump)");
  });

  it("la flèche du saut sélectionné est flare, celle d'une boucle ambre", () => {
    const line = (address: string, kind: AsmLine["kind"] = "other", target: string | null = null): AsmLine => ({
      mnemonic: "",
      address,
      kind,
      target,
      targetFunction: null,
    });
    const lines = [line("0x10"), line("0x11"), line("0x12", "cjump", "0x10"), line("0x13", "jump", "0x15"), line("0x14"), line("0x15")];
    const { container } = render(
      <JumpArrowGutter lines={lines} selected="0x13" rowHeight={24} onFollow={() => undefined} />,
    );
    expect(container.querySelector('path[data-arrow-from="0x13"]')?.getAttribute("stroke")).toBe("var(--color-arrow-active)");
    expect(container.querySelector('path[data-arrow-from="0x12"]')?.getAttribute("stroke")).toBe("var(--color-arrow-loop)");
  });

  it("la ligne active n'a aucun liseré latéral coloré : fond elevated seulement", () => {
    const [row] = parseDisasmRows(PTML, []);
    const { container } = render(<DisasmLineRow row={row!} selected />);
    const element = container.querySelector("[data-row]") as HTMLElement;
    expect(element.className).toContain("bg-elevated");
    expect(element.className).not.toMatch(/\bborder(-[lrsx])?\b|border-l|border-s/);
    expect(container.querySelector("[data-selection-bar]")).toBeNull();
    for (const child of element.querySelectorAll("*")) {
      expect(child.className?.toString() ?? "").not.toMatch(/border-l|bg-lilac-beam/);
    }
  });
});

describe("bandeau d'octets (diff hexadécimal)", () => {
  it("montre l'octet modifié « 75 -> 74 » en ambre après un patch", () => {
    const changed: Patch = { ...patch, address: "0x4011a7", original: "75", patched: "74" };
    const { container } = render(
      <HexDiffStrip instruction={{ address: "0x4011a7", bytes: "74 04" }} patch={changed} />,
    );
    const hit = container.querySelector("[data-hex-changed]")!;
    expect(hit.textContent).toBe("75 -> 74");
    expect(hit.className).toContain("text-amber");
    expect(container.textContent).toContain("04");
  });

  it("sans patch, montre les octets ; sans octets, ne rend rien", () => {
    const plain = render(<HexDiffStrip instruction={{ address: "0x1", bytes: "4889e5" }} patch={null} />);
    expect(plain.container.textContent).toContain("48");
    expect(plain.container.querySelector("[data-hex-changed]")).toBeNull();
    const none = render(<HexDiffStrip instruction={{ address: "0x1", bytes: "" }} patch={null} />);
    expect(none.container.querySelector("[data-hex-diff]")).toBeNull();
  });
});
