/**
 * Popover « Settings » (icône engrenage de l'en-tête) : police du code, taille
 * du code et taille de l'interface, plus un bouton Reset.
 *
 * Tout est appliqué par variables CSS (`--uv-code-*`, `--uv-ui-size`) et
 * mémorisé dans `localStorage` (voir `lib/layout-prefs.ts`). Les polices
 * proposées sont **embarquées** (fontsource) : aucun chargement réseau, l'app
 * tourne hors ligne dans Docker. `System monospace` et `Custom…` couvrent le
 * reste.
 */
import { useEffect, useRef, useState } from "react";
import { ThemeSelect } from "./ThemeSelect";
import {
  CODE_SIZE_MAX,
  CODE_SIZE_MIN,
  DEFAULT_CODE_FONT,
  DEFAULT_CODE_SIZE,
  DEFAULT_UI_SIZE,
  UI_SIZE_MAX,
  UI_SIZE_MIN,
  resetLayoutPrefs,
  setLayoutPrefs,
  useLayoutPrefs,
} from "../lib/layout-prefs";

/** Polices embarquées (importées dans `main.tsx`) + génériques. */
export const CODE_FONTS = [
  "JetBrains Mono",
  "Fira Code",
  "Source Code Pro",
  "IBM Plex Mono",
  "ui-monospace",
] as const;

export function SettingsPopover({ functionCount }: { functionCount?: number } = {}) {
  const prefs = useLayoutPrefs();
  const [open, setOpen] = useState(false);
  /**
   * Le champ « Custom » est **sa propre source** : initialisé une fois avec la
   * police custom en cours, jamais réécrit par une préférence. `value` ne
   * retombe donc pas sur `prefs.codeFont` quand on efface le dernier caractère
   * (`""` est falsy : c'était le défaut signalé par Thomas).
   */
  const [customFont, setCustomFont] = useState(() =>
    CODE_FONTS.includes(prefs.codeFont as never) ? "" : prefs.codeFont,
  );
  const [customActive, setCustomActive] = useState(!CODE_FONTS.includes(prefs.codeFont as never));
  const root = useRef<HTMLDivElement | null>(null);

  // fermeture au clic extérieur
  /** Rend le focus à la vue (le popover ne doit pas garder le clavier). */
  const releaseFocus = () => {
    const pane = document.querySelector<HTMLElement>('[data-pane="asm"], [data-pane="c"], [data-pane="listing"]');
    pane?.focus({ preventScroll: true });
  };

  useEffect(() => {
    if (!open) return;
    const close = () => {
      setOpen(false);
      releaseFocus();
    };
    // clic extérieur (capture : aucune vue n'arrête l'événement) et Échap
    const onPointerDown = (event: MouseEvent) => {
      if (root.current && !root.current.contains(event.target as Node)) close();
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      // Échap ferme le popover, pas la vue
      event.preventDefault();
      event.stopPropagation();
      close();
    };
    window.addEventListener("mousedown", onPointerDown, true);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("mousedown", onPointerDown, true);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [open]);

  const setFont = (font: string) => {
    setCustomActive(false);
    setCustomFont("");
    setLayoutPrefs({ codeFont: font });
  };

  return (
    <div className="relative" ref={root}>
      <button
        type="button"
        aria-label="Settings"
        aria-expanded={open}
        onClick={() => {
          setOpen((value) => {
            if (value) releaseFocus();
            return !value;
          });
        }}
        className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-t2 transition hover:bg-elevated hover:text-t1"
        title="Settings"
      >
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
          <circle cx="8" cy="8" r="2.1" />
          <path d="M8 2.2v1.4M8 12.4v1.4M2.2 8h1.4M12.4 8h1.4M3.9 3.9l1 1M11.1 11.1l1 1M12.1 3.9l-1 1M4.9 11.1l-1 1" strokeLinecap="round" />
        </svg>
      </button>

      {open ? (
        <div
          data-settings-popover
          role="dialog"
          aria-label="Settings"
          className="absolute right-0 top-[26px] z-40 flex w-[280px] flex-col gap-3 rounded-xl border border-glass-white-10 bg-void-plum p-3 text-[var(--uv-ui-size)] text-muted-steel shadow-lg"
        >
          <label className="flex flex-col gap-1">
            <span className="text-dim-fog">Code font</span>
            <select
              aria-label="Code font"
              value={customActive ? "custom" : prefs.codeFont}
              onChange={(event) => {
                const value = event.target.value;
                if (value === "custom") {
                  setCustomActive(true);
                  return;
                }
                setFont(value);
              }}
              className="rounded-md border border-glass-white-10 bg-glass-white-04 px-2 py-1 text-soft-quartz"
            >
              {CODE_FONTS.map((font) => (
                <option key={font} value={font}>
                  {font === "ui-monospace" ? "System monospace" : font}
                </option>
              ))}
              <option value="custom">Custom…</option>
            </select>
          </label>

          {customActive ? (
            <input
              autoComplete="off"
              aria-label="Custom code font"
              placeholder="Font name on this machine"
              value={customFont}
              onChange={(event) => {
                const value = event.target.value;
                setCustomFont(value);
                // un champ vide n'applique rien et ne réécrit pas la préférence :
                // le code garde la police en cours
                if (value.trim().length > 0) setLayoutPrefs({ codeFont: value.trim() });
              }}
              className="rounded-md border border-glass-white-10 bg-glass-white-04 px-2 py-1 text-soft-quartz"
            />
          ) : null}

          <label className="flex items-center justify-between gap-2">
            <span className="text-dim-fog">Code size</span>
            <span className="flex items-center gap-2">
              <input
                type="range"
                aria-label="Code size"
                min={CODE_SIZE_MIN}
                max={CODE_SIZE_MAX}
                step={1}
                value={prefs.codeSize}
                onChange={(event) => setLayoutPrefs({ codeSize: Number(event.target.value) })}
                className="w-[120px]"
              />
              <span className="w-8 text-right font-mono text-soft-quartz">{prefs.codeSize}</span>
            </span>
          </label>

          <label className="flex items-center justify-between gap-2">
            <span className="text-dim-fog">UI size</span>
            <span className="flex items-center gap-2">
              <input
                type="range"
                aria-label="UI size"
                min={UI_SIZE_MIN}
                max={UI_SIZE_MAX}
                step={1}
                value={prefs.uiSize}
                onChange={(event) => setLayoutPrefs({ uiSize: Number(event.target.value) })}
                className="w-[120px]"
              />
              <span className="w-8 text-right font-mono text-soft-quartz">{prefs.uiSize}</span>
            </span>
          </label>

          <div className="flex items-center justify-between gap-2">
            <span aria-hidden="true" className="text-dim-fog">Theme</span>
            <ThemeSelect />
          </div>

          <button
            type="button"
            onClick={() => {
              resetLayoutPrefs();
              setCustomActive(false);
              setCustomFont("");
            }}
            className="w-fit rounded-md border border-glass-white-10 px-3 py-[2px] text-ash-lilac hover:text-soft-quartz"
          >
            Reset
          </button>

          <p className="text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
            {DEFAULT_CODE_FONT} {DEFAULT_CODE_SIZE} px · UI {DEFAULT_UI_SIZE} px by default.
          </p>
          {functionCount !== undefined ? (
            <p data-function-count="" className="text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
              {functionCount.toLocaleString("en-US")} functions
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
