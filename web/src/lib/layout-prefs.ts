/**
 * Préférences de mise en page (L1/L2/L3), mémorisées dans `localStorage`.
 *
 * Un seul magasin, écouté par toutes les surfaces : barre latérale, poignées de
 * redimensionnement et popover « Settings » partagent donc le même état, et
 * chaque clé est un texte simple (rapportables tels quels) :
 *
 *   uv.layout.sidebar      "1" | "0"                     (défaut "1")
 *   uv.layout.split        ratio décimal, "0.15"…"0.85"   (défaut "0.5")
 *   uv.layout.codeFont     nom de police CSS             (défaut "JetBrains Mono")
 *   uv.layout.codeSize     entier px 10…20               (défaut "12")
 *   uv.layout.uiSize       entier px 11…16               (défaut "13")
 *   uv.layout.debugDrawer  hauteur px du tiroir Debug, 0 = auto (défaut "0")
 *
 * La barre latérale n'est **pas** redimensionnable (retour de Thomas) : sa
 * largeur est fixe (`SIDEBAR_WIDTH`), aucune préférence n'est mémorisée.
 */
import { useSyncExternalStore } from "react";

export const SIDEBAR_KEY = "uv.layout.sidebar";
export const SPLIT_KEY = "uv.layout.split";
export const CODE_FONT_KEY = "uv.layout.codeFont";
export const CODE_SIZE_KEY = "uv.layout.codeSize";
export const UI_SIZE_KEY = "uv.layout.uiSize";
export const DEBUG_DRAWER_KEY = "uv.layout.debugDrawer";

/** Bornes, exportées pour les tests et les poignées. */
/**
 * Largeur fixe de la barre latérale : la largeur d'origine de `SidePanel`
 * (`w-[320px]` avant la PR #48). C'est la **seule** source : l'`<aside>` est en
 * `w-full` et se contente de remplir ce wrapper.
 */
export const SIDEBAR_WIDTH = 244;
export const SPLIT_MIN = 0.15;
export const SPLIT_MAX = 0.85;
export const CODE_SIZE_MIN = 10;
export const CODE_SIZE_MAX = 20;
export const UI_SIZE_MIN = 11;
export const UI_SIZE_MAX = 16;

/** Tailles par défaut : celles de l'application avant ce bloc. */
export const DEFAULT_CODE_SIZE = 12;
export const DEFAULT_UI_SIZE = 13;
export const DEFAULT_CODE_FONT = "JetBrains Mono";
/** C 0.87fr / ASM 1.13fr (design v3 § 4.A). */
export const DEFAULT_SPLIT = 0.435;

export interface LayoutPrefs {
  sidebarOpen: boolean;
  split: number;
  codeFont: string;
  codeSize: number;
  uiSize: number;
  /** Hauteur du tiroir Debug en px ; 0 = hauteur par défaut calculée. */
  debugDrawerHeight: number;
}

const clamp = (value: number, min: number, max: number) => Math.min(max, Math.max(min, value));

function readBoolean(key: string, fallback: boolean): boolean {
  try {
    const raw = window.localStorage.getItem(key);
    return raw === null ? fallback : raw === "1";
  } catch {
    return fallback;
  }
}

function readNumber(key: string, fallback: number, min: number, max: number, integer = true): number {
  try {
    const raw = window.localStorage.getItem(key);
    if (raw === null) return fallback;
    const value = Number(raw);
    if (!Number.isFinite(value)) return fallback;
    return clamp(integer ? Math.round(value) : value, min, max);
  } catch {
    return fallback;
  }
}

function readString(key: string, fallback: string): string {
  try {
    const raw = window.localStorage.getItem(key);
    return raw && raw.trim().length > 0 ? raw : fallback;
  } catch {
    return fallback;
  }
}

export function readLayoutPrefs(): LayoutPrefs {
  return {
    sidebarOpen: readBoolean(SIDEBAR_KEY, true),
    split: readNumber(SPLIT_KEY, DEFAULT_SPLIT, SPLIT_MIN, SPLIT_MAX, false),
    codeFont: readString(CODE_FONT_KEY, DEFAULT_CODE_FONT),
    codeSize: readNumber(CODE_SIZE_KEY, DEFAULT_CODE_SIZE, CODE_SIZE_MIN, CODE_SIZE_MAX),
    uiSize: readNumber(UI_SIZE_KEY, DEFAULT_UI_SIZE, UI_SIZE_MIN, UI_SIZE_MAX),
    debugDrawerHeight: readNumber(DEBUG_DRAWER_KEY, 0, 0, 10000),
  };
}

/* --- magasin partagé (comme le thème et l'explication) --- */

const listeners = new Set<() => void>();
let current: LayoutPrefs = typeof window === "undefined" ? {
  sidebarOpen: true,
  split: DEFAULT_SPLIT,
  codeFont: DEFAULT_CODE_FONT,
  codeSize: DEFAULT_CODE_SIZE,
  uiSize: DEFAULT_UI_SIZE,
  debugDrawerHeight: 0,
} : readLayoutPrefs();

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Hauteur de ligne du code : 24 px pour 12 px de police (design v3 § 3). */
export function codeRowHeight(codeSize: number): number {
  return Math.round(codeSize * 2);
}

/**
 * Échelle de l'interface : 1 à 13 px (la taille de référence). Les tailles de
 * texte de l'UI sont écrites `calc(Npx * var(--uv-ui-scale))`, donc à 13 px le
 * rendu est **identique au pixel** à celui d'avant.
 */
export function uiScale(uiSize: number): number {
  return Math.round((uiSize / DEFAULT_UI_SIZE) * 10000) / 10000;
}

/** Applique les variables CSS utilisées par la feuille de style. */
export function applyLayoutVars(prefs: LayoutPrefs = current, root: HTMLElement = document.documentElement): void {
  root.style.setProperty("--uv-code-font", prefs.codeFont);
  root.style.setProperty("--uv-code-size", `${prefs.codeSize}px`);
  root.style.setProperty("--uv-code-row", `${codeRowHeight(prefs.codeSize)}px`);
  root.style.setProperty("--uv-ui-size", `${prefs.uiSize}px`);
  root.style.setProperty("--uv-ui-scale", String(uiScale(prefs.uiSize)));
}

function persist(prefs: LayoutPrefs): void {
  try {
    window.localStorage.setItem(SIDEBAR_KEY, prefs.sidebarOpen ? "1" : "0");
    window.localStorage.setItem(SPLIT_KEY, String(prefs.split));
    window.localStorage.setItem(CODE_FONT_KEY, prefs.codeFont);
    window.localStorage.setItem(CODE_SIZE_KEY, String(prefs.codeSize));
    window.localStorage.setItem(UI_SIZE_KEY, String(prefs.uiSize));
    window.localStorage.setItem(DEBUG_DRAWER_KEY, String(prefs.debugDrawerHeight));
  } catch {
    // stockage bloqué : la préférence vaut pour la session
  }
}

/** Écrit les préférences (bornées), applique les variables, prévient les vues. */
export function setLayoutPrefs(patch: Partial<LayoutPrefs>): LayoutPrefs {
  const next: LayoutPrefs = {
    sidebarOpen: patch.sidebarOpen ?? current.sidebarOpen,
    split: clamp(patch.split ?? current.split, SPLIT_MIN, SPLIT_MAX),
    codeFont: patch.codeFont ?? current.codeFont,
    codeSize: clamp(Math.round(patch.codeSize ?? current.codeSize), CODE_SIZE_MIN, CODE_SIZE_MAX),
    uiSize: clamp(Math.round(patch.uiSize ?? current.uiSize), UI_SIZE_MIN, UI_SIZE_MAX),
    debugDrawerHeight: clamp(Math.round(patch.debugDrawerHeight ?? current.debugDrawerHeight), 0, 10000),
  };
  current = next;
  persist(next);
  applyLayoutVars(next);
  for (const listener of listeners) listener();
  return next;
}

export function readLayout(): LayoutPrefs {
  return current;
}

/** Rétablit les valeurs par défaut (bouton Reset). */
export function resetLayoutPrefs(): LayoutPrefs {
  return setLayoutPrefs({
    sidebarOpen: true,
    split: DEFAULT_SPLIT,
    codeFont: DEFAULT_CODE_FONT,
    codeSize: DEFAULT_CODE_SIZE,
    uiSize: DEFAULT_UI_SIZE,
    debugDrawerHeight: 0,
  });
}

/** Préférences courantes, re-rendues dans chaque composant qui les lit. */
export function useLayoutPrefs(): LayoutPrefs {
  return useSyncExternalStore(subscribe, readLayout, readLayout);
}

/** Métriques du code dérivées de la taille de police. */
export function useCodeMetrics(): { codeSize: number; rowHeight: number } {
  const { codeSize } = useLayoutPrefs();
  return { codeSize, rowHeight: codeRowHeight(codeSize) };
}
