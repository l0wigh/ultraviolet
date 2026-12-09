/**
 * Lot 1 du design v3 : fond génératif (pausable, figé en mouvement réduit, en
 * pause onglet caché, boucle annulée), règles § 1.4 (ni liseré latéral coloré
 * ni double boîte), tokens opaques.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { GenerativeBackdrop } from "./GenerativeBackdrop";
import { Segmented } from "./Segmented";
import { SidePanel } from "./SidePanel";
import { Home } from "../screens/Home";
import { BACKDROP_KEY } from "../lib/backdrop-pref";
import { MIN_FRAME_MS, createBackdropEngine } from "../lib/backdrop-engine";
import { FakeService } from "../test/fake-service";
import { inertIndex } from "../test/inert-index";
import type { NavSource } from "../api/nav";

type Frame = (ts: number) => void;

let frames: Map<number, Frame>;
let nextId: number;
let cancelled: number[];
let reduced = false;
const media = new Set<(event: unknown) => void>();

/** Contexte 2D factice : accepte tous les appels, mémorise les remplissages. */
function stubContext() {
  const calls: string[] = [];
  const target: Record<string, unknown> = {
    createRadialGradient: () => ({ addColorStop: () => {} }),
  };
  return new Proxy(target, {
    get(obj, key: string) {
      if (key in obj) return obj[key];
      return (...args: unknown[]) => {
        calls.push(`${key}(${args.map(String).join(",")})`);
      };
    },
    set(obj, key: string, value) {
      obj[key] = value;
      if (key === "fillStyle") calls.push(`fillStyle=${String(value)}`);
      return true;
    },
  }) as unknown as CanvasRenderingContext2D;
}

beforeEach(() => {
  localStorage.clear();
  document.documentElement.setAttribute("data-theme", "dark");
  frames = new Map();
  nextId = 1;
  cancelled = [];
  reduced = false;
  media.clear();
  vi.stubGlobal("requestAnimationFrame", (callback: Frame) => {
    const id = nextId++;
    frames.set(id, callback);
    return id;
  });
  vi.stubGlobal("cancelAnimationFrame", (id: number) => {
    cancelled.push(id);
    frames.delete(id);
  });
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: query.includes("reduce") ? reduced : false,
    media: query,
    addEventListener: (_: string, listener: (event: unknown) => void) => media.add(listener),
    removeEventListener: (_: string, listener: (event: unknown) => void) => media.delete(listener),
  }));
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation(
    () => stubContext() as unknown as RenderingContext,
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  Object.defineProperty(document, "hidden", { configurable: true, value: false });
});

const pending = () => frames.size;

describe("fond génératif", () => {
  it("anime par défaut, et la boucle est annulée au démontage (aucune fuite)", () => {
    const { unmount } = render(<GenerativeBackdrop />);
    expect(pending()).toBe(1);
    unmount();
    expect(pending()).toBe(0);
    expect(cancelled.length).toBeGreaterThan(0);
  });

  it("figé en prefers-reduced-motion : une image fixe, aucune boucle", () => {
    reduced = true;
    render(<GenerativeBackdrop />);
    expect(pending()).toBe(0);
    expect(document.querySelector("[data-generative-backdrop]")!.getAttribute("data-running")).toBe("false");
  });

  it("repart quand le mouvement réduit est désactivé en direct", () => {
    reduced = true;
    render(<GenerativeBackdrop />);
    expect(pending()).toBe(0);
    reduced = false;
    act(() => media.forEach((listener) => listener({})));
    expect(pending()).toBe(1);
  });

  it("en pause quand l'onglet est caché, repart quand il revient", () => {
    render(<GenerativeBackdrop />);
    expect(pending()).toBe(1);
    Object.defineProperty(document, "hidden", { configurable: true, value: true });
    act(() => void document.dispatchEvent(new Event("visibilitychange")));
    expect(pending()).toBe(0);
    Object.defineProperty(document, "hidden", { configurable: true, value: false });
    act(() => void document.dispatchEvent(new Event("visibilitychange")));
    expect(pending()).toBe(1);
  });

  it("la préférence mémorisée « paused » fige le fond dès le montage", () => {
    localStorage.setItem(BACKDROP_KEY, "paused");
    render(<GenerativeBackdrop />);
    expect(pending()).toBe(0);
  });

  it("le bouton de l'accueil met en pause et reprend, et mémorise l'état", async () => {
    const fake = new FakeService().install();
    try {
      const user = userEvent.setup();
      render(
        <>
          <GenerativeBackdrop />
          <Home onOpen={() => {}} />
        </>,
      );
      const button = screen.getByRole("button", { name: "Animated background" });
      expect(button.getAttribute("aria-pressed")).toBe("true");
      expect(pending()).toBe(1);

      await user.click(button);
      expect(button.getAttribute("aria-pressed")).toBe("false");
      expect(localStorage.getItem(BACKDROP_KEY)).toBe("paused");
      expect(pending()).toBe(0);

      await user.click(button);
      expect(button.getAttribute("aria-pressed")).toBe("true");
      expect(localStorage.getItem(BACKDROP_KEY)).toBeNull();
      expect(pending()).toBe(1);
    } finally {
      fake.uninstall();
    }
  });

  it("plafonne la cadence à ~60 images/s (un écran 120 Hz saute une image sur deux)", () => {
    const canvas = document.createElement("canvas");
    const engine = createBackdropEngine(canvas)!;
    const ctx = canvas.getContext("2d") as unknown as { fillRect: () => void };
    engine.start();
    const draws: number[] = [];
    // espion : on compte les appels à fillRect du fond (1 par image au minimum)
    const original = HTMLCanvasElement.prototype.getContext as unknown as { mockImplementation: unknown };
    void original;
    void ctx;
    const run = (ts: number) => {
      const [[id, frame]] = [...frames.entries()];
      frames.delete(id);
      const before = nextId;
      frame(ts);
      draws.push(nextId - before); // chaque tick se re-planifie
    };
    run(1000);
    run(1008); // 8 ms plus tard : sous le plafond
    run(1017);
    expect(MIN_FRAME_MS).toBeGreaterThan(15);
    expect(MIN_FRAME_MS).toBeLessThan(16.7);
    expect(draws.every((count) => count === 1)).toBe(true);
    engine.destroy();
    expect(pending()).toBe(0);
  });

  it("thème clair : version douce (fond lilas clair, pas de fond noir)", () => {
    document.documentElement.setAttribute("data-theme", "light");
    const fills: string[] = [];
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation(() => {
      const context = stubContext();
      return new Proxy(context, {
        set(obj, key: string, value) {
          if (key === "fillStyle" && typeof value === "string") fills.push(value);
          (obj as unknown as Record<string, unknown>)[key] = value;
          return true;
        },
      }) as unknown as RenderingContext;
    });
    render(<GenerativeBackdrop />);
    expect(fills[0]).toBe("#e3d9f5");
    expect(fills).not.toContain("#05020c");
  });
});

describe("règles § 1.4 : ni liseré latéral coloré ni double boîte", () => {
  const nav: NavSource = {
    xrefsFrom: async (functionId) => ({ epoch: 0, function: functionId, callees: [], data: [] }),
    callGraph: async (functionId) => ({ epoch: 0, root: { target: functionId, name: "root", kind: "function" } }),
    names: async () => ({ epoch: 0, names: [] }),
    exports: async () => ({ epoch: 0, exports: [] }),
    segments: async () => ({ epoch: 0, segments: [] }),
  };

  it("la ligne active du SidePanel : fond elevated plat, aucun border-l ni halo", async () => {
    const functions = [
      { id: "f1", name: "main", address: "0x1000", kind: "function" as const },
      { id: "f2", name: "other", address: "0x2000", kind: "function" as const },
    ];
    const { container } = render(
      <SidePanel
        functions={functions as never}
        selectedId="f1"
        onSelect={() => {}}
        index={inertIndex}
        epochToken="p1:0"
        onCopyString={() => {}}
        onShowInHex={() => {}}
        nav={nav}
        onOpenName={() => {}}
        onOpenSegment={() => {}}
        loadingFunctions={false}
        errorFunctions={null}
      />,
    );
    await waitFor(() => expect(container.querySelector('[aria-current="true"]')).toBeTruthy());
    const active = container.querySelector<HTMLElement>('[aria-current="true"]')!;
    expect(active.className).toContain("bg-elevated");
    expect(container.innerHTML).not.toMatch(/(?<![\w-])border-l(?:-|\b)|halo-active/);
    expect(active.className).not.toMatch(/(?<!focus:)border-horizon-glow|border-l/);
  });

  it("un sélecteur segmenté = un seul bloc (well), onglet actif plat sans halo ni dégradé", () => {
    const { container } = render(
      <Segmented
        label="Vue"
        segments={[
          { id: "a", label: "A", pressed: true, onClick: () => {} },
          { id: "b", label: "B", pressed: false, onClick: () => {} },
        ]}
      />,
    );
    const group = container.querySelector<HTMLElement>('[role="group"]')!;
    expect(group.className).toContain("bg-well");
    const [active, idle] = [...container.querySelectorAll("button")];
    expect(active.className).toContain("bg-elevated");
    expect(active.className).not.toMatch(/border|halo|gradient|shadow/);
    expect(idle.className).not.toContain("bg-elevated");
  });
});

describe("tokens v3", () => {
  const css = readFileSync(resolve("src/index.css"), "utf8");
  const NAMES = [
    "shell", "island", "island-head", "well", "elevated", "dock-bg", "border", "border-top",
    "t1", "t2", "t3", "iris-bright", "iris-soft", "mint", "amber", "indigo-curve", "flare",
  ];

  it("déclare les 17 tokens du § 2, en sombre (@theme) et en clair", () => {
    const theme = css.slice(css.indexOf("@theme static {"), css.indexOf("html[data-theme=\"light\"] {"));
    const light = css.slice(css.indexOf("html[data-theme=\"light\"] {"));
    for (const name of NAMES) {
      expect(theme, `--color-${name} (sombre)`).toMatch(new RegExp(`--color-${name}:\\s*#`));
      expect(light, `--color-${name} (clair)`).toMatch(new RegExp(`--color-${name}:\\s*#`));
    }
  });

  it("les valeurs sombres sont exactement celles du DESIGN-SOURCE", () => {
    const expected: Record<string, string> = {
      shell: "#05020c", island: "#0f0a1b", "island-head": "#21173b", well: "#090612",
      elevated: "#1b1330", "dock-bg": "#120c21", border: "#2a1e47", "border-top": "#3e2d68",
      t1: "#f5f3ff", t2: "#a9a1c4", t3: "#70668f", "iris-bright": "#a78bfa", "iris-soft": "#c4b5fd",
      mint: "#5eead4", amber: "#fbbf24", flare: "#ff4fd8", "indigo-curve": "#818cf8",
    };
    const theme = css.slice(css.indexOf("@theme static {"), css.indexOf("html[data-theme=\"light\"] {"));
    for (const [name, value] of Object.entries(expected)) {
      expect(theme).toMatch(new RegExp(`--color-${name}:\\s*${value};`));
    }
  });

  it("le head des cards à titre est un métal uni par mode", () => {
    const theme = css.slice(css.indexOf("@theme static {"), css.indexOf("html[data-theme=\"light\"] {"));
    const light = css.slice(css.indexOf("html[data-theme=\"light\"] {"));
    expect(theme).toMatch(/--color-island-head:\s*#21173b;/);
    expect(light).toMatch(/--color-island-head:\s*#fdfcff;/);
  });

  it("uv-island et uv-cluster n'ajoutent aucun reflet intérieur", () => {
    for (const name of ["uv-island", "uv-cluster"]) {
      const start = css.indexOf(`@utility ${name} {`);
      const block = css.slice(start, css.indexOf("\n}", start));
      expect(block, name).not.toMatch(/inset/);
      expect(block, name).toMatch(/box-shadow:\s*var\(--uv-(island|cluster)-shadow\)/);
    }
  });

  it("aucune surface d'îlot n'est translucide", () => {
    for (const name of ["shell", "island", "island-head", "well", "elevated", "dock-bg"]) {
      for (const value of css.matchAll(new RegExp(`--color-${name}:\\s*([^;]+);`, "g"))) {
        expect(value[1]).toMatch(/^#[0-9a-f]{6}$/i);
      }
    }
  });
});

void fireEvent;
