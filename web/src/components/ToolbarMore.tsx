/**
 * Menu « More » de la barre d'actions du workspace : porte les actions secondaires (Analysis, Scripts,
 * Compare) quand la fenêtre est trop étroite pour les afficher en ligne (`useCompactToolbar`).
 *
 * Même ancrage et même panneau que le menu Export ; entrées = `MenuItem`. Clavier : Entrée / Espace / ↓
 * ouvrent et placent le focus sur la première entrée, ↑ ↓ Début Fin déplacent, Échap ferme et rend le focus
 * au bouton, Tab ou un clic ailleurs ferment. Les entrées gardent le nom accessible des boutons en ligne.
 */
import { useCallback, useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { useMenuEscape } from "../lib/use-menu-escape";
import { MenuItem } from "./MenuItem";

export interface ToolbarMoreEntry {
  id: string;
  label: string;
  title?: string;
  /** Raccourci clavier existant, affiché à droite. */
  shortcut?: string;
  /** Tiroir déjà ouvert : l'entrée est une case cochée. */
  checked?: boolean;
  onSelect: () => void;
}

export function ToolbarMore({ entries }: { entries: readonly ToolbarMoreEntry[] }) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement | null>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const menu = useRef<HTMLDivElement | null>(null);

  const close = useCallback(() => setOpen(false), []);
  useMenuEscape(open, close, () => trigger.current?.focus());

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (root.current && !root.current.contains(event.target as Node)) close();
    };
    window.addEventListener("mousedown", onPointerDown, true);
    return () => window.removeEventListener("mousedown", onPointerDown, true);
  }, [open, close]);

  // à l'ouverture, le focus va à la première entrée
  useEffect(() => {
    if (open) menu.current?.querySelector<HTMLElement>('[role^="menuitem"]')?.focus();
  }, [open]);

  if (entries.length === 0) return null;

  const onTriggerKey = (event: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (event.key === "ArrowDown" && !open) {
      event.preventDefault();
      setOpen(true);
    }
  };

  const onMenuKey = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Tab") {
      close();
      return;
    }
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp" && event.key !== "Home" && event.key !== "End") return;
    const items = [...(menu.current?.querySelectorAll<HTMLElement>('[role^="menuitem"]') ?? [])];
    if (items.length === 0) return;
    event.preventDefault();
    const at = items.indexOf(document.activeElement as HTMLElement);
    const next =
      event.key === "Home" ? 0 : event.key === "End" ? items.length - 1 : event.key === "ArrowDown" ? (at + 1) % items.length : (at <= 0 ? items.length : at) - 1;
    items[next]?.focus();
  };

  return (
    <div className="relative" ref={root} data-toolbar-more="">
      <button
        ref={trigger}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
        onKeyDown={onTriggerKey}
        title="More actions"
        className={`inline-flex h-6 shrink-0 items-center rounded-md px-2 text-[calc(11.5px*var(--uv-ui-scale))] font-medium transition hover:text-t1 ${open ? "bg-elevated text-iris-soft" : "text-t2 hover:bg-elevated"}`}
      >
        More
      </button>
      {open ? (
        <div
          ref={menu}
          role="menu"
          aria-label="More"
          onKeyDown={onMenuKey}
          className="absolute right-0 top-[26px] z-40 flex w-[200px] flex-col rounded-lg border border-border bg-island p-1 shadow-[inset_0_1px_0_var(--color-border-top),var(--uv-island-shadow)]"
        >
          {entries.map((entry) => (
            <MenuItem
              key={entry.id}
              {...(entry.shortcut ? { shortcut: entry.shortcut } : {})}
              {...(entry.checked !== undefined ? { checked: entry.checked } : {})}
              {...(entry.title ? { title: entry.title } : {})}
              onClick={() => {
                close();
                entry.onSelect();
              }}
            >
              {entry.label}
            </MenuItem>
          ))}
        </div>
      ) : null}
    </div>
  );
}
