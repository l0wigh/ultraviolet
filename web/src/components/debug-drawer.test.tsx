/**
 * Tiroir Debug compact : hauteur par défaut = onglets + eflags + cinq lignes
 * de registres, poignée accessible (clavier, bornes, mémorisation).
 *
 * jsdom ne calcule pas la mise en page : la hauteur initiale vient de la
 * formule partagée `defaultDebugDrawerHeight` (les mesures réelles du
 * navigateur la corrigent à l'exécution).
 */
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DebugDrawer, defaultDebugDrawerHeight } from "./DebugDrawer";
import { DEBUG_DRAWER_KEY, resetLayoutPrefs, setLayoutPrefs } from "../lib/layout-prefs";
import type { EmuState } from "../lib/emu-api";

const state: EmuState = {
  seq: 1,
  status: "paused",
  reason: "breakpoint",
  pc: "0x401020",
  regs: {
    rax: "0x1",
    rbx: "0x2",
    rcx: "0x3",
    rdx: "0x4",
    rsi: "0x5",
    rdi: "0x6",
    rip: "0x401020",
  },
  flags: { CF: 0, PF: 0, AF: 0, ZF: 1, SF: 0, TF: 0, IF: 1, DF: 0, OF: 0 },
  changed: [],
  exitCode: null,
  fault: null,
  steps: 1,
  historyDepth: 0,
};

const noop = () => undefined;

function renderDrawer(tab: "registers" | "stack" = "registers") {
  return render(
    <DebugDrawer
      state={state}
      active
      breakpoints={[]}
      tab={tab}
      onTab={noop}
      memoryAddress="0x0"
      onSetRegister={noop}
      onFollow={noop}
      onOpenData={noop}
      onEditBreakpoint={noop}
      onRemoveBreakpoint={noop}
      onGoTo={noop}
      onStdin={noop}
    />,
  );
}

const drawer = () => document.querySelector("[data-debug-drawer]") as HTMLElement;
const handle = () => screen.getByRole("separator", { name: "Resize debug drawer" });
const DEFAULT = defaultDebugDrawerHeight(18, 24, 24);

beforeEach(() => {
  window.localStorage.clear();
  resetLayoutPrefs();
});

afterEach(() => {
  window.localStorage.clear();
  resetLayoutPrefs();
});

describe("tiroir Debug compact", () => {
  it("hauteur par défaut = onglets + eflags + 5 lignes de registres", () => {
    renderDrawer();
    // 31 px d'onglets + 28 px d'eflags + 5 × 24 px + 24 px de châssis
    expect(DEFAULT).toBe(203);
    expect(drawer().style.height).toBe(`${DEFAULT}px`);
    expect(handle().getAttribute("aria-valuemin")).toBe(String(DEFAULT));
    expect(handle().getAttribute("aria-valuenow")).toBe(String(DEFAULT));
  });

  it("les autres onglets gardent la même hauteur totale", () => {
    renderDrawer("stack");
    expect(drawer().style.height).toBe(`${DEFAULT}px`);
  });

  it("les flèches haut/bas changent la hauteur et la mémorisent", () => {
    renderDrawer();
    fireEvent.keyDown(handle(), { key: "ArrowUp" });
    expect(handle().getAttribute("aria-valuenow")).toBe(String(DEFAULT + 16));
    expect(window.localStorage.getItem(DEBUG_DRAWER_KEY)).toBe(String(DEFAULT + 16));
    fireEvent.keyDown(handle(), { key: "ArrowDown" });
    expect(handle().getAttribute("aria-valuenow")).toBe(String(DEFAULT));
    expect(window.localStorage.getItem(DEBUG_DRAWER_KEY)).toBe(String(DEFAULT));
  });

  it("respecte le minimum et la moitié de la fenêtre au maximum", () => {
    renderDrawer();
    for (let index = 0; index < 100; index += 1) fireEvent.keyDown(handle(), { key: "ArrowUp" });
    expect(Number(handle().getAttribute("aria-valuenow"))).toBe(Math.round(window.innerHeight * 0.5));
    for (let index = 0; index < 100; index += 1) fireEvent.keyDown(handle(), { key: "ArrowDown" });
    expect(Number(handle().getAttribute("aria-valuenow"))).toBe(DEFAULT);
  });

  it("le double-clic revient à la hauteur par défaut", () => {
    setLayoutPrefs({ debugDrawerHeight: 360 });
    renderDrawer();
    expect(drawer().style.height).toBe("360px");
    fireEvent.doubleClick(handle());
    expect(drawer().style.height).toBe(`${DEFAULT}px`);
    expect(window.localStorage.getItem(DEBUG_DRAWER_KEY)).toBe("0");
  });

  it("reprend la hauteur mémorisée au rendu suivant", () => {
    setLayoutPrefs({ debugDrawerHeight: 300 });
    const first = renderDrawer();
    expect(drawer().style.height).toBe("300px");
    first.unmount();
    renderDrawer();
    expect(drawer().style.height).toBe("300px");
  });
});
