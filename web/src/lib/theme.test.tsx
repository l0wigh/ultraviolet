import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import {
  THEME_KEY,
  applyTheme,
  readThemeChoice,
  resolveTheme,
  setThemeChoice,
  systemTheme,
  watchSystemTheme,
} from "./theme";
import { ThemeSelect } from "../components/ThemeSelect";

/** `matchMedia` pilotable : dit si le système est sombre, et peut changer. */
function stubMatchMedia(dark: boolean) {
  const listeners = new Set<(event: MediaQueryListEvent) => void>();
  const state = { dark };
  const query = {
    get matches() {
      return state.dark;
    },
    media: "(prefers-color-scheme: dark)",
    addEventListener: (_: string, listener: (event: MediaQueryListEvent) => void) => listeners.add(listener),
    removeEventListener: (_: string, listener: (event: MediaQueryListEvent) => void) => listeners.delete(listener),
  };
  window.matchMedia = ((media: string) => ({ ...query, media })) as unknown as typeof window.matchMedia;
  return {
    set(dark: boolean) {
      state.dark = dark;
      for (const listener of listeners) listener({ matches: dark } as MediaQueryListEvent);
    },
    listeners,
  };
}

beforeEach(() => {
  window.localStorage.clear();
  const root = document.documentElement;
  root.removeAttribute("data-theme");
  root.style.colorScheme = "";
});

afterEach(() => {
  vi.restoreAllMocks();
  window.localStorage.clear();
});

describe("choix de thème", () => {
  it("vaut System par défaut, et pour une valeur mémorisée inconnue", () => {
    expect(readThemeChoice()).toBe("system");
    window.localStorage.setItem(THEME_KEY, "neon");
    expect(readThemeChoice()).toBe("system");
  });

  it("mémorise le choix et applique data-theme", () => {
    setThemeChoice("light");
    expect(window.localStorage.getItem(THEME_KEY)).toBe("light");
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(document.documentElement.style.colorScheme).toBe("light");

    setThemeChoice("dark");
    expect(window.localStorage.getItem(THEME_KEY)).toBe("dark");
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
  });

  it("System suit prefers-color-scheme", () => {
    const media = stubMatchMedia(true);
    expect(systemTheme()).toBe("dark");
    expect(resolveTheme("system")).toBe("dark");

    media.set(false);
    expect(systemTheme()).toBe("light");
    expect(resolveTheme("system")).toBe("light");
  });

  it("watchSystemTheme prévient au changement et se désabonne", () => {
    const media = stubMatchMedia(false);
    const seen: string[] = [];
    const stop = watchSystemTheme((theme) => seen.push(theme));
    media.set(true);
    media.set(false);
    stop();
    media.set(true);
    expect(seen).toEqual(["dark", "light"]);
    expect(media.listeners.size).toBe(0);
  });

  it("applyTheme pose l'attribut et color-scheme, sans toucher au choix mémorisé", () => {
    window.localStorage.setItem(THEME_KEY, "system");
    applyTheme("light");
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(window.localStorage.getItem(THEME_KEY)).toBe("system");
  });
});

describe("sélecteur", () => {
  it("change le thème et le mémorise", () => {
    stubMatchMedia(true);
    render(<ThemeSelect />);
    const select = screen.getByLabelText("Theme") as HTMLSelectElement;
    expect(select.value).toBe("system");

    fireEvent.change(select, { target: { value: "light" } });
    expect(select.value).toBe("light");
    expect(window.localStorage.getItem(THEME_KEY)).toBe("light");
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
  });

  it("reprend le choix mémorisé au montage", () => {
    window.localStorage.setItem(THEME_KEY, "light");
    render(<ThemeSelect />);
    expect((screen.getByLabelText("Theme") as HTMLSelectElement).value).toBe("light");
  });

  it("en mode System, suit le système en direct", () => {
    const media = stubMatchMedia(true);
    window.localStorage.setItem(THEME_KEY, "system");
    render(<ThemeSelect />);
    expect(document.documentElement.getAttribute("data-theme") ?? "dark").toBe("dark");

    media.set(false);
    // l'écouteur React applique le thème système
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
  });
});
