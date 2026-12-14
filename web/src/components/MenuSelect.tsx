/**
 * Sélecteur à menu de l'app (remplace le `<select>` natif, dont la liste suit le thème du système) :
 * un bouton `combobox` qui affiche la valeur courante et ouvre une liste `listbox` de même rendu que les
 * autres menus (bordure, fond `elevated`, entrée active en `bg-elevated`).
 *
 * Clavier : Entrée / Espace / ↓ ouvrent ; ↑ ↓ Début Fin déplacent ; Entrée choisit ; Échap ferme (sans fermer
 * le panneau qui porte le sélecteur) ; un clic ailleurs ferme.
 */
import { useEffect, useId, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";

export interface MenuSelectProps {
  label: string;
  value: string;
  options: readonly string[];
  disabled?: boolean;
  className?: string;
  onChange: (value: string) => void;
}

const TRIGGER_CLASS =
  "flex h-[26px] items-center justify-between gap-2 rounded-md border border-border bg-well px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 hover:border-border-top focus:border-horizon-glow focus:outline-none disabled:opacity-50";

export function MenuSelect({ label, value, options, disabled = false, className = "", onChange }: MenuSelectProps) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const [box, setBox] = useState<{ left: number; top: number; width: number } | null>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const list = useRef<HTMLUListElement | null>(null);
  const id = useId();

  function show() {
    const rect = trigger.current?.getBoundingClientRect();
    if (rect) setBox({ left: rect.left, top: rect.bottom + 2, width: rect.width });
    setActive(Math.max(0, options.indexOf(value)));
    setOpen(true);
  }

  function hide(restoreFocus = true) {
    setOpen(false);
    if (restoreFocus) trigger.current?.focus();
  }

  function choose(next: string) {
    hide();
    if (next !== value) onChange(next);
  }

  useEffect(() => {
    if (!open) return;
    list.current?.focus();
    const outside = (event: MouseEvent) => {
      if (event.target instanceof Node && (list.current?.contains(event.target) || trigger.current?.contains(event.target))) return;
      setOpen(false);
    };
    document.addEventListener("mousedown", outside, true);
    return () => document.removeEventListener("mousedown", outside, true);
  }, [open]);

  function onTriggerKey(event: ReactKeyboardEvent<HTMLButtonElement>) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (!open) show();
    }
  }

  function onListKey(event: ReactKeyboardEvent<HTMLUListElement>) {
    // Les touches du menu ne remontent ni au panneau (Échap le fermerait) ni aux raccourcis de la vue.
    event.stopPropagation();
    switch (event.key) {
      case "Escape":
        event.preventDefault();
        hide();
        break;
      case "ArrowDown":
        event.preventDefault();
        setActive((index) => Math.min(index + 1, options.length - 1));
        break;
      case "ArrowUp":
        event.preventDefault();
        setActive((index) => Math.max(index - 1, 0));
        break;
      case "Home":
        event.preventDefault();
        setActive(0);
        break;
      case "End":
        event.preventDefault();
        setActive(options.length - 1);
        break;
      case "Enter":
      case " ":
        event.preventDefault();
        if (options[active] !== undefined) choose(options[active]!);
        break;
      case "Tab":
        hide(false);
        break;
      default:
    }
  }

  return (
    <>
      <button
        ref={trigger}
        type="button"
        role="combobox"
        aria-label={label}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        disabled={disabled}
        data-value={value}
        onClick={() => (open ? hide() : show())}
        onKeyDown={onTriggerKey}
        className={`${TRIGGER_CLASS} ${className}`}
      >
        <span className="truncate">{value}</span>
        <span aria-hidden="true" className="text-t3">▾</span>
      </button>
      {open && box ? (
        <ul
          ref={list}
          id={id}
          role="listbox"
          aria-label={label}
          tabIndex={-1}
          aria-activedescendant={`${id}-${active}`}
          onKeyDown={onListKey}
          style={{ position: "fixed", left: box.left, top: box.top, minWidth: box.width }}
          className="z-50 max-h-[240px] overflow-y-auto rounded-md border border-border bg-elevated p-1 font-mono text-[calc(12px*var(--uv-ui-scale))] shadow-xl focus:outline-none"
        >
          {options.map((option, index) => (
            <li
              key={option}
              id={`${id}-${index}`}
              role="option"
              aria-selected={option === value}
              onMouseEnter={() => setActive(index)}
              onClick={() => choose(option)}
              className={`flex cursor-pointer items-center justify-between gap-4 rounded-sm px-2 py-1 text-t1 ${index === active ? "bg-well" : ""}`}
            >
              <span>{option}</span>
              {option === value ? <span aria-hidden="true">✓</span> : null}
            </li>
          ))}
        </ul>
      ) : null}
    </>
  );
}
