/**
 * Mise en page modulable (L1/L2/L3) : préférences, poignées, seuils et
 * **hauteur de ligne dérivée de la taille du code**.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";
import { ResizeHandle } from "../components/ResizeHandle";
import {
  CODE_SIZE_KEY,
  CODE_FONT_KEY,
  SIDEBAR_KEY,
  SIDEBAR_WIDTH_KEY,
  SPLIT_KEY,
  UI_SIZE_KEY,
  codeRowHeight,
  readLayoutPrefs,
  resetLayoutPrefs,
  setLayoutPrefs,
} from "../lib/layout-prefs";

let fake: FakeService | null = null;

const project = {
  id: "p1",
  name: "revchall",
  size: 4096,
  sha256: "a".repeat(64),
  status: "ready" as const,
  engine: "rizin" as const,
  createdAt: "2026-01-01T10:00:00.000Z",
  timeoutMs: 30 * 60 * 1000,
  elapsedMs: 10,
};

beforeEach(() => {
  window.localStorage.clear();
  resetLayoutPrefs();
});

afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  resetLayoutPrefs();
  window.location.hash = "#/";
});

async function openWorkspace() {
  fake = new FakeService({
    projects: [project],
    functionCount: 3,
    disasmExtra: [{ address: "0x1001846", mnemonic: "nop" }],
  }).install();
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  return { view, user };
}

describe("préférences", () => {
  it("a des valeurs par défaut et les borne", () => {
    expect(readLayoutPrefs()).toMatchObject({ sidebarOpen: true, split: 0.5, codeSize: 12, uiSize: 13 });
    setLayoutPrefs({ split: 3, codeSize: 99, uiSize: 1, sidebarWidth: 10 });
    expect(readLayoutPrefs()).toMatchObject({ split: 0.85, codeSize: 20, uiSize: 11, sidebarWidth: 180 });
  });

  it("mémorise chaque clé au format attendu", () => {
    setLayoutPrefs({
      sidebarOpen: false,
      sidebarWidth: 320,
      split: 0.25,
      codeFont: "Fira Code",
      codeSize: 16,
      uiSize: 14,
    });
    expect(window.localStorage.getItem(SIDEBAR_KEY)).toBe("0");
    expect(window.localStorage.getItem(SIDEBAR_WIDTH_KEY)).toBe("320");
    expect(window.localStorage.getItem(SPLIT_KEY)).toBe("0.25");
    expect(window.localStorage.getItem(CODE_FONT_KEY)).toBe("Fira Code");
    expect(window.localStorage.getItem(CODE_SIZE_KEY)).toBe("16");
    expect(window.localStorage.getItem(UI_SIZE_KEY)).toBe("14");
  });

  it("dérive la hauteur de ligne de la taille du code", () => {
    expect(codeRowHeight(12)).toBe(20);
    expect(codeRowHeight(16)).toBe(27);
    expect(codeRowHeight(10)).toBe(17);
  });

  it("applique les variables CSS", () => {
    setLayoutPrefs({ codeFont: "IBM Plex Mono", codeSize: 15, uiSize: 14 });
    const style = document.documentElement.style;
    expect(style.getPropertyValue("--uv-code-font")).toBe("IBM Plex Mono");
    expect(style.getPropertyValue("--uv-code-size")).toBe("15px");
    expect(style.getPropertyValue("--uv-code-row")).toBe("25px");
    expect(style.getPropertyValue("--uv-ui-size")).toBe("14px");
  });
});

describe("ResizeHandle", () => {
  it("expose le rôle séparateur et la valeur courante", () => {
    render(<ResizeHandle label="Resize split" value={0.5} min={0.15} max={0.85} onChange={() => undefined} />);
    const handle = screen.getByRole("separator", { name: "Resize split" });
    expect(handle.getAttribute("aria-orientation")).toBe("vertical");
    expect(Number(handle.getAttribute("aria-valuenow"))).toBeCloseTo(0.5, 3);
  });

  it("avance de 2 % au clavier et se réinitialise au double-clic", () => {
    const seen: number[] = [];
    let reset = 0;
    render(
      <ResizeHandle
        label="Resize split"
        value={0.5}
        min={0.15}
        max={0.85}
        onChange={(value) => seen.push(value)}
        onReset={() => {
          reset += 1;
        }}
      />,
    );
    const handle = screen.getByRole("separator", { name: "Resize split" });
    fireEvent.keyDown(handle, { key: "ArrowRight" });
    // pas de 2 % de la plage complète (0,7), pas 2 % de la valeur
    expect(seen.at(-1)).toBeCloseTo(0.5 + 0.02 * 0.7, 5);
    fireEvent.keyDown(handle, { key: "ArrowLeft" });
    expect(seen.at(-1)).toBeCloseTo(0.5 - 0.02 * 0.7, 5);
    fireEvent.doubleClick(handle);
    expect(reset).toBe(1);
  });

  it("glisse avec les pointer events et capture le pointeur", () => {
    const seen: number[] = [];
    render(<ResizeHandle label="Resize sidebar" value={300} min={180} max={900} onChange={(value) => seen.push(value)} />);
    const handle = screen.getByRole("separator", { name: "Resize sidebar" });
    let captured = 0;
    handle.setPointerCapture = () => {
      captured += 1;
    };
    handle.hasPointerCapture = () => true;
    handle.releasePointerCapture = () => undefined;

    fireEvent.pointerDown(handle, { pointerId: 1, clientX: 300 });
    expect(captured).toBe(1);
    expect(document.body.style.userSelect).toBe("none");
    fireEvent.pointerMove(handle, { pointerId: 1, clientX: 400 });
    expect(seen.at(-1)).toBeGreaterThan(300);
    fireEvent.pointerUp(handle, { pointerId: 1 });
    expect(document.body.style.userSelect).toBe("");
  });
});

describe("barre latérale", () => {
  it("se ferme par le bouton, ne prend plus de largeur, et se rouvre par la bande", async () => {
    const { view, user } = await openWorkspace();
    expect(view.container.querySelector("[data-sidebar]")).toBeTruthy();

    await user.click(screen.getByLabelText("Toggle sidebar"));
    await waitFor(() => expect(view.container.querySelector("[data-sidebar]")).toBeNull());
    expect(window.localStorage.getItem(SIDEBAR_KEY)).toBe("0");
    // la bande de 6 px reste cliquable
    const strip = screen.getByLabelText("Show sidebar");
    expect(strip.className).toContain("w-[6px]");

    await user.click(strip);
    await waitFor(() => expect(view.container.querySelector("[data-sidebar]")).toBeTruthy());
    expect(window.localStorage.getItem(SIDEBAR_KEY)).toBe("1");
  });

  it("Ctrl+B plie et déplie", async () => {
    const { view } = await openWorkspace();
    fireEvent.keyDown(window, { key: "b", ctrlKey: true });
    await waitFor(() => expect(view.container.querySelector("[data-sidebar]")).toBeNull());
    fireEvent.keyDown(window, { key: "b", ctrlKey: true });
    await waitFor(() => expect(view.container.querySelector("[data-sidebar]")).toBeTruthy());
  });

  it("se redimensionne par sa poignée et mémorise la largeur", async () => {
    const { view } = await openWorkspace();
    const handle = screen.getByRole("separator", { name: "Resize sidebar" });
    fireEvent.pointerDown(handle, { pointerId: 1, clientX: 280 });
    fireEvent.pointerMove(handle, { pointerId: 1, clientX: 380 });
    fireEvent.pointerUp(handle, { pointerId: 1 });
    const width = Number(window.localStorage.getItem(SIDEBAR_WIDTH_KEY));
    expect(width).toBeGreaterThan(280);
    const sidebar = view.container.querySelector("[data-sidebar]") as HTMLElement;
    expect(sidebar.style.width).toBe(`${width}px`);
  });
});

describe("Settings", () => {
  it("change la police, les tailles, et restaure les valeurs par défaut", async () => {
    const { user } = await openWorkspace();
    await user.click(screen.getByLabelText("Settings"));
    const popover = await screen.findByRole("dialog", { name: "Settings" });
    expect(popover).toBeTruthy();

    await user.selectOptions(screen.getByLabelText("Code font"), "Fira Code");
    expect(window.localStorage.getItem(CODE_FONT_KEY)).toBe("Fira Code");
    expect(document.documentElement.style.getPropertyValue("--uv-code-font")).toBe("Fira Code");

    fireEvent.change(screen.getByLabelText("Code size"), { target: { value: "16" } });
    expect(window.localStorage.getItem(CODE_SIZE_KEY)).toBe("16");
    expect(document.documentElement.style.getPropertyValue("--uv-code-row")).toBe("27px");

    fireEvent.change(screen.getByLabelText("UI size"), { target: { value: "15" } });
    expect(window.localStorage.getItem(UI_SIZE_KEY)).toBe("15");
    // la taille de l'UI ne touche pas celle du code
    expect(window.localStorage.getItem(CODE_SIZE_KEY)).toBe("16");

    await user.click(screen.getByRole("button", { name: "Reset" }));
    expect(window.localStorage.getItem(CODE_SIZE_KEY)).toBe("12");
    expect(window.localStorage.getItem(CODE_FONT_KEY)).toBe("JetBrains Mono");
  });

  it("accepte une police personnalisée", async () => {
    const { user } = await openWorkspace();
    await user.click(screen.getByLabelText("Settings"));
    await user.selectOptions(screen.getByLabelText("Code font"), "custom");
    const field = await screen.findByLabelText("Custom code font");
    await user.type(field, "Iosevka");
    expect(window.localStorage.getItem(CODE_FONT_KEY)).toBe("Iosevka");
  });
});

describe("hauteur de ligne dérivée (L3)", () => {
  it("la gouttière et les lignes suivent la taille du code", async () => {
    const { view, user } = await openWorkspace();
    await user.click(screen.getByRole("button", { name: "Disassembly" }));
    await waitFor(() => expect(view.container.querySelector("svg[data-jump-arrows]")).toBeTruthy());

    const gutterHeight = () =>
      Number((view.container.querySelector("svg[data-jump-arrows]") as SVGSVGElement).getAttribute("height"));
    const rows = () =>
      view.container.querySelectorAll(
        '[data-pane="asm"] [data-row], [data-pane="asm"] [data-visual], [data-pane="asm"] [data-block-label]',
      ).length;

    const before = gutterHeight();
    expect(before).toBe(rows() * 20);

    setLayoutPrefs({ codeSize: 16 });
    await waitFor(() => expect(gutterHeight()).toBe(rows() * 27));
  });
});
