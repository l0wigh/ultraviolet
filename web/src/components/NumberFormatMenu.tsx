/**
 * Menu contextuel de format d'un littéral numérique (comme IDA) : clic droit
 * sur un `c.constant` du C ou un `asm.immediate-value` du désassemblage.
 *
 * Le menu ne change rien au moteur : il rend un choix à l'appelant, qui
 * réaffiche le littéral et persiste la préférence via `/api/uv/display`.
 * Interface en anglais, fermeture par Échap ou clic ailleurs, navigation au
 * clavier (flèches, Home/End, Entrée).
 *
 * Projet Ghidra (G8, prop `persistent`) : « Convert constant ». Les choix ne se réaffichent pas
 * localement, ils appellent le service (convert / equate, journalisés) et le C est rechargé ;
 * `Enum…` choisit une énumération du gestionnaire de types, `Set equate…` ouvre un champ de nom.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import {
  FORMAT_LABELS,
  availableFormats,
  formatExample,
  otherBases,
  type NumberFormat,
  type NumericLiteral,
} from "../lib/number";

/** Actions persistantes d'un projet Ghidra : chacune rejette avec le message du service. */
export interface PersistentConstantActions {
  /** `hex | dec | oct | bin | char | default | enum:<type>` (contrat G8, `decompiler.convert`). */
  convert: (format: string) => Promise<void>;
  /** Pose (ou, avec `""`, efface) un nom d'equate sur la constante. */
  equate: (name: string) => Promise<void>;
  /** Noms des énumérations du gestionnaire de types. */
  loadEnumTypes: () => Promise<string[]>;
}

export interface NumberFormatMenuProps {
  literal: NumericLiteral;
  /** Format courant (`null` = rendu du moteur). */
  current: NumberFormat | null;
  /** Position du clic, en coordonnées de fenêtre. */
  x: number;
  y: number;
  onPick: (format: NumberFormat | null) => void;
  onClose: () => void;
  /** Projet Ghidra : conversions persistantes, `Enum…` et `Set equate…` (voir plus haut). */
  persistent?: PersistentConstantActions;
}

/** Formats du menu Ghidra, dans l'ordre de la SPEC (valeur du contrat). Pas de « signé » : le contrat n'en a pas. */
const PERSISTENT_FORMATS: ReadonlyArray<{ id: NumberFormat | "octal"; value: string; label: string }> = [
  { id: "hex", value: "hex", label: "Hexadecimal" },
  { id: "dec", value: "dec", label: "Decimal" },
  { id: "octal", value: "oct", label: "Octal" },
  { id: "binary", value: "bin", label: "Binary" },
  { id: "char", value: "char", label: "Char" },
];

function persistentExample(literal: NumericLiteral, id: NumberFormat | "octal"): string {
  return id === "octal" ? `0${literal.value.toString(8)}${literal.suffix}` : formatExample(literal, id);
}

const ITEM_CLASS = "flex w-full items-center justify-between gap-6 px-3 py-[3px] text-left transition";
const ACTIVE_ITEM = "bg-glass-white-10 text-soft-quartz";
const IDLE_ITEM = "text-muted-steel hover:bg-glass-white-04";
const SAVE_BUTTON =
  "h-[26px] rounded-md bg-uv-solid px-3 text-[calc(12px*var(--uv-ui-scale))] font-medium text-soft-quartz hover:bg-uv-solid-hover disabled:opacity-50";
const CANCEL_BUTTON =
  "h-[26px] rounded-md px-2.5 text-[calc(12px*var(--uv-ui-scale))] font-medium text-muted-steel hover:bg-glass-white-10 hover:text-soft-quartz";

export function NumberFormatMenu({ literal, current, x, y, onPick, onClose, persistent }: NumberFormatMenuProps) {
  const formats = useMemo(() => availableFormats(literal), [literal]);
  const items = useMemo(() => {
    if (persistent) {
      const shown = PERSISTENT_FORMATS.filter((format) => format.id !== "char" || formats.includes("char"));
      return [
        ...shown.map((format) => ({ kind: "persist" as const, ...format })),
        { kind: "enum" as const },
        { kind: "default" as const },
        { kind: "equate" as const },
      ];
    }
    return [...formats.map((format) => ({ kind: "format" as const, format })), { kind: "default" as const }];
  }, [formats, persistent]);
  const [active, setActive] = useState(() => 0);
  const [view, setView] = useState<"menu" | "enum" | "equate">("menu");
  const [enumTypes, setEnumTypes] = useState<string[] | null>(null);
  const [enumActive, setEnumActive] = useState(0);
  const [equateName, setEquateName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const equateField = useRef<HTMLInputElement | null>(null);

  /** Appel au service : fermeture si tout va bien, sinon le message reste dans le menu. */
  const persist = async (operation: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await operation();
      onClose();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
      setBusy(false);
    }
  };

  const openEnum = () => {
    if (!persistent) return;
    setView("enum");
    setError(null);
    setEnumActive(0);
    if (enumTypes !== null) return;
    persistent
      .loadEnumTypes()
      .then(setEnumTypes)
      .catch((cause: unknown) => {
        setEnumTypes([]);
        setError(cause instanceof Error ? cause.message : String(cause));
      });
  };

  const openEquate = () => {
    setView("equate");
    setError(null);
    setTimeout(() => equateField.current?.focus(), 0);
  };

  const saveEquate = () => {
    const name = equateName.trim();
    if (!persistent || name.length === 0) return;
    void persist(() => persistent.equate(name));
  };

  const choose = (index: number) => {
    const item = items[index];
    if (!item) return;
    if (item.kind === "enum") return openEnum();
    if (item.kind === "equate") return openEquate();
    if (persistent && (item.kind === "persist" || item.kind === "default")) {
      void persist(() => persistent.convert(item.kind === "default" ? "default" : item.value));
      return;
    }
    if (item.kind === "format") onPick(item.format);
    else if (item.kind === "default") onPick(null);
    onClose();
  };

  // Clic ailleurs : fermeture. `mousedown` couvre aussi le clic droit.
  useEffect(() => {
    const onPointerDown = (event: MouseEvent) => {
      if (menuRef.current && event.target instanceof Node && menuRef.current.contains(event.target)) return;
      onClose();
    };
    document.addEventListener("mousedown", onPointerDown, true);
    return () => document.removeEventListener("mousedown", onPointerDown, true);
  }, [onClose]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        // un sous-écran (énumérations, equate) revient d'abord au menu
        if (view !== "menu") {
          setView("menu");
          setError(null);
        } else onClose();
        return;
      }
      if (view === "equate") return; // le champ garde les flèches, Entrée et Espace
      const count = view === "enum" ? (enumTypes?.length ?? 0) : items.length;
      const move = (next: (value: number) => number) => {
        if (count === 0) return;
        (view === "enum" ? setEnumActive : setActive)(next);
      };
      if (event.key === "ArrowDown") {
        event.preventDefault();
        move((value) => (value + 1) % count);
        return;
      }
      if (event.key === "ArrowUp") {
        event.preventDefault();
        move((value) => (value - 1 + count) % count);
        return;
      }
      if (event.key === "Home") {
        event.preventDefault();
        move(() => 0);
        return;
      }
      if (event.key === "End") {
        event.preventDefault();
        move(() => count - 1);
        return;
      }
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        if (view === "enum") {
          const type = enumTypes?.[enumActive];
          if (type && persistent) void persist(() => persistent.convert(`enum:${type}`));
        } else choose(active);
      }
    };
    document.addEventListener("keydown", onKey, true);
    return () => document.removeEventListener("keydown", onKey, true);
  });

  const title = persistent ? "Convert constant" : "Number format";
  const errorNode = error ? (
    <div role="alert" className="px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-danger">
      {error}
    </div>
  ) : null;

  return (
    <div
      ref={menuRef}
      role="menu"
      aria-label={title}
      data-number-menu="1"
      className="fixed z-50 min-w-[240px] rounded-lg border border-glass-white-10 bg-night-violet/95 py-1 font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz shadow-xl backdrop-blur"
      style={{ left: x, top: y }}
      onContextMenu={(event) => event.preventDefault()}
    >
      <div className="px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-ash-lilac">{title}</div>
      {view === "equate" && persistent ? (
        <form
          className="flex flex-col gap-2 px-3 py-1"
          onSubmit={(event) => {
            event.preventDefault();
            saveEquate();
          }}
        >
          <input
            ref={equateField}
            type="text"
            aria-label="Equate symbol name"
            placeholder="Equate symbol name"
            aria-invalid={error ? true : undefined}
            autoComplete="off"
            spellCheck={false}
            value={equateName}
            onChange={(event) => {
              setEquateName(event.target.value);
              setError(null);
            }}
            className={`h-[26px] rounded-md border bg-well px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:outline-none ${
              error ? "border-danger-line" : "border-border focus:border-horizon-glow"
            }`}
          />
          {errorNode}
          <div className="flex justify-end gap-2">
            <button
              type="button"
              className={CANCEL_BUTTON}
              onClick={() => {
                setView("menu");
                setError(null);
              }}
            >
              Cancel
            </button>
            <button type="submit" className={SAVE_BUTTON} disabled={busy || equateName.trim().length === 0}>
              Save
            </button>
          </div>
        </form>
      ) : view === "enum" && persistent ? (
        <div>
          {enumTypes === null ? (
            <div className="px-3 py-1 text-muted-steel">Loading…</div>
          ) : enumTypes.length === 0 ? (
            !error ? <div className="px-3 py-1 text-muted-steel">No enumeration types in this project.</div> : null
          ) : (
            <div role="listbox" aria-label="Enumeration type" className="max-h-[220px] overflow-y-auto">
              {enumTypes.map((type, index) => (
                <button
                  key={type}
                  type="button"
                  role="option"
                  aria-selected={index === enumActive}
                  className={`${ITEM_CLASS} ${index === enumActive ? ACTIVE_ITEM : IDLE_ITEM}`}
                  onMouseEnter={() => setEnumActive(index)}
                  onClick={() => void persist(() => persistent.convert(`enum:${type}`))}
                >
                  <span>{type}</span>
                </button>
              ))}
            </div>
          )}
          {errorNode}
        </div>
      ) : (
        <>
          {items.map((item, index) => {
            const className = `${ITEM_CLASS} ${index === active ? ACTIVE_ITEM : IDLE_ITEM}`;
            const common = {
              type: "button" as const,
              role: "menuitem" as const,
              className,
              onMouseEnter: () => setActive(index),
              onClick: () => choose(index),
            };
            if (item.kind === "enum" || item.kind === "equate") {
              return (
                <div key={item.kind}>
                  {item.kind === "equate" ? <div role="separator" className="my-1 border-t border-glass-white-10" /> : null}
                  <button {...common}>
                    <span>{item.kind === "enum" ? "Enum…" : "Set equate…"}</span>
                  </button>
                </div>
              );
            }
            if (item.kind === "persist") {
              return (
                <button key={item.id} {...common} data-number-option={item.value}>
                  <span>{item.label}</span>
                  <span className="text-muted-steel">{persistentExample(literal, item.id)}</span>
                </button>
              );
            }
            const label = item.kind === "default" ? "Default" : FORMAT_LABELS[item.format];
            const example = item.kind === "default" ? literal.text : formatExample(literal, item.format);
            // projet Ghidra : le format courant n'est pas connu du client (il est dans le C rechargé)
            const isCurrent = persistent
              ? undefined
              : item.kind === "default"
                ? current === null
                : current === item.format;
            return (
              <button
                key={item.kind === "default" ? "default" : item.format}
                {...common}
                aria-checked={isCurrent}
                data-number-option={item.kind === "default" ? "default" : item.format}
              >
                <span>{label}</span>
                <span className="text-muted-steel">{example}</span>
              </button>
            );
          })}
          {errorNode}
        </>
      )}
      <div
        data-number-info="1"
        className="mt-1 border-t border-glass-white-10 px-3 py-1 text-[calc(11px*var(--uv-ui-scale))] text-muted-steel"
        title={literal.text}
      >
        {otherBases(literal)}
      </div>
    </div>
  );
}
