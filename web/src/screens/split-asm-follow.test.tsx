/**
 * L2 : en Split, un clic dans le C amène l'instruction dans le volet ASM, **centrée** quand elle
 * sort de la vue (même règle que le C qui suit l'ASM : `lib/follow.ts`), et sans sauter quand
 * elle est déjà visible. Un second clic sur la **même** instruction, après un défilement manuel
 * de l'ASM, ramène la vue.
 */
import { fireEvent, render, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";
import { resetLayoutPrefs, setLayoutPrefs } from "../lib/layout-prefs";

let fake: FakeService | null = null;
const ROW = 32; // police 16 px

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

async function openSplit() {
  fake = new FakeService({
    projects: [
      {
        id: "p1", name: "revchall", size: 4096, sha256: "a".repeat(64), status: "ready" as const,
        engine: "ghidra" as const, createdAt: "2026-01-01T10:00:00.000Z", timeoutMs: 30 * 60 * 1000, elapsedMs: 10,
      },
    ],
    functionCount: 3,
    disasmExtra: [
      { address: "0x3000", mnemonic: "nop" },
      { address: "0x3002", mnemonic: "nop" },
      { address: "0x3004", mnemonic: "nop" },
      { address: "0x3006", mnemonic: "nop" },
      { address: "0x3008", mnemonic: "nop" },
      { address: "0x300a", mnemonic: "nop" },
      { address: "0x300c", mnemonic: "nop" },
      { address: "0x300e", mnemonic: "nop" },
      { address: "0x3010", mnemonic: "nop" },
      { address: "0x3012", mnemonic: "nop" },
      { address: "0x3014", mnemonic: "nop" },
      { address: "0x3016", mnemonic: "nop" },
      { address: "0x3018", mnemonic: "nop" },
      { address: "0x301a", mnemonic: "nop" },
      { address: "0x301c", mnemonic: "nop" },
      { address: "0x301e", mnemonic: "nop" },
      { address: "0x3020", mnemonic: "nop" },
      { address: "0x3022", mnemonic: "nop" },
      { address: "0x3024", mnemonic: "nop" },
      { address: "0x3026", mnemonic: "nop" },
      { address: "0x3028", mnemonic: "nop" },
      { address: "0x302a", mnemonic: "nop" },
      { address: "0x302c", mnemonic: "nop" },
      { address: "0x302e", mnemonic: "nop" },
      { address: "0x3030", mnemonic: "nop" },
      { address: "0x3032", mnemonic: "nop" },
      { address: "0x3034", mnemonic: "nop" },
      { address: "0x3036", mnemonic: "nop" },
      { address: "0x3038", mnemonic: "nop" },
      { address: "0x303a", mnemonic: "nop" },
      { address: "0x303c", mnemonic: "nop" },
      { address: "0x303e", mnemonic: "nop" },
      { address: "0x3040", mnemonic: "nop" },
      { address: "0x3042", mnemonic: "nop" },
      { address: "0x3044", mnemonic: "nop" },
      { address: "0x3046", mnemonic: "nop" },
      { address: "0x3048", mnemonic: "nop" },
      { address: "0x304a", mnemonic: "nop" },
      { address: "0x304c", mnemonic: "nop" },
      { address: "0x304e", mnemonic: "nop" },
      { address: "0x3050", mnemonic: "nop" },
      { address: "0x3052", mnemonic: "nop" },
      { address: "0x3054", mnemonic: "nop" },
      { address: "0x3056", mnemonic: "nop" },
      { address: "0x3058", mnemonic: "nop" },
      { address: "0x305a", mnemonic: "nop" },
      { address: "0x305c", mnemonic: "nop" },
      { address: "0x305e", mnemonic: "nop" },
      { address: "0x3060", mnemonic: "nop" },
      { address: "0x3062", mnemonic: "nop" },
      { address: "0x3064", mnemonic: "nop" },
      { address: "0x3066", mnemonic: "nop" },
      { address: "0x3068", mnemonic: "nop" },
      { address: "0x306a", mnemonic: "nop" },
      { address: "0x306c", mnemonic: "nop" },
      { address: "0x306e", mnemonic: "nop" },
      { address: "0x3070", mnemonic: "nop" },
      { address: "0x3072", mnemonic: "nop" },
      { address: "0x3074", mnemonic: "nop" },
      { address: "0x3076", mnemonic: "nop" },
      { address: "0x3078", mnemonic: "nop" },
      { address: "0x307a", mnemonic: "nop" },
      { address: "0x307c", mnemonic: "nop" },
      { address: "0x307e", mnemonic: "nop" },
      { address: "0x3080", mnemonic: "nop" },
      { address: "0x3082", mnemonic: "nop" },
      { address: "0x3084", mnemonic: "nop" },
      { address: "0x3086", mnemonic: "nop" },
      { address: "0x3088", mnemonic: "nop" },
      { address: "0x308a", mnemonic: "nop" },
      { address: "0x308c", mnemonic: "nop" },
      { address: "0x308e", mnemonic: "nop" },
      { address: "0x3090", mnemonic: "nop" },
      { address: "0x3092", mnemonic: "nop" },
      { address: "0x3094", mnemonic: "nop" },
      { address: "0x3096", mnemonic: "nop" },
      { address: "0x3098", mnemonic: "nop" },
      { address: "0x309a", mnemonic: "nop" },
      { address: "0x309c", mnemonic: "nop" },
      { address: "0x309e", mnemonic: "nop" }
    ],
  }).install();
  window.localStorage.setItem("ultraviolet.split", "1");
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy(), { timeout: 5000 });
  setLayoutPrefs({ codeSize: 16 });
  await waitFor(() => expect(view.container.querySelector('[data-pane="asm"] [data-row]')).toBeTruthy());
  const scroller = view.container.querySelector('[data-pane="asm"][data-asm-scroller]') as HTMLElement;
  Object.defineProperty(scroller, "clientHeight", { value: 400, configurable: true });
  const rowTop = (address: string) => {
    const rows = [...scroller.querySelectorAll("[data-row]")];
    return rows.indexOf(scroller.querySelector(`[data-row="${address}"]`) as Element) * ROW;
  };
  /** Clic sur la ligne C `helper();` (instruction 0x1008). */
  const clickC = async () => {
    const line = (await waitFor(() => {
      const el = view.container.querySelector('[data-c-line="4"] button') as HTMLElement | null;
      expect(el).toBeTruthy();
      return el!;
    })) as HTMLElement;
    fireEvent.click(line);
  };
  return { view, scroller, rowTop, clickC };
}

describe("L2 : le clic dans le C fait suivre l'ASM en split", () => {
  it("centre l'instruction quand elle est hors de la vue", async () => {
    const { scroller, rowTop, clickC } = await openSplit();
    const top = rowTop("0x1008");
    expect(top).toBeGreaterThan(1000); // hors de la vue initiale
    await clickC();
    await waitFor(() => expect(scroller.querySelector('[data-row="0x1008"]')?.getAttribute("data-selected")).toBe("true"));
    expect(Math.abs(scroller.scrollTop - (top - (400 - ROW) / 2))).toBeLessThanOrEqual(1);
  });

  it("un second clic sur la même instruction, après un défilement manuel, ramène la vue", async () => {
    const { scroller, rowTop, clickC } = await openSplit();
    const top = rowTop("0x1008");
    await clickC();
    await waitFor(() => expect(scroller.scrollTop).toBeGreaterThan(0));
    scroller.scrollTop = 0;
    await clickC();
    await waitFor(() => expect(Math.abs(scroller.scrollTop - (top - (400 - ROW) / 2))).toBeLessThanOrEqual(1));
  });

  it("ne bouge pas quand l'instruction est déjà entièrement visible", async () => {
    const { scroller, rowTop, clickC } = await openSplit();
    const top = rowTop("0x1008");
    await clickC();
    await waitFor(() => expect(scroller.scrollTop).toBeGreaterThan(0));
    const shifted = top - 100; // la ligne reste dans la vue de 400 px
    scroller.scrollTop = shifted;
    await clickC();
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(scroller.scrollTop).toBe(shifted);
  });
});
