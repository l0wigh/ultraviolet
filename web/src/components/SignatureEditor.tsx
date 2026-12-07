/**
 * Éditeur de signature (T7/T8). Le type de retour n'est pas éditable en rizin :
 * rz-ghidra le déduit du C, `afs` ne change que nom + arguments. Le champ texte
 * affiche EXACTEMENT ce que l'utilisateur tape (jamais re-découpé) ; le retour
 * est une valeur séparée, recomposée à l'envoi par le parent.
 * Complétion des types : popup UV maison (aucun élément natif de liste), clavier ↑/↓/Tab/Entrée,
 * Échap ferme la popup puis l'éditeur.
 */
import { useEffect, useRef, useState } from "react";
import type { TypeEntry } from "../api/types";
import { filterTypes } from "../lib/type-expr";

export interface SignatureEditorProps {
  /** Nom + paramètres, tel que tapé. */
  value: string;
  /** Type de retour (affiché, verrouillé en rizin). */
  returnType: string;
  error?: string | null;
  saving?: boolean;
  disabled?: boolean;
  types?: TypeEntry[];
  /** Moteur : en rizin le retour est verrouillé. */
  lockReturn?: boolean;
  onChange: (value: string) => void;
  onSubmit: () => void;
  onCancel: () => void;
}

/** Mot en cours de saisie avant le curseur (préfixe de type), ou null. */
function wordBeforeCaret(value: string, caret: number): { start: number; word: string } | null {
  const before = value.slice(0, caret);
  const match = /([A-Za-z_][A-Za-z0-9_]*)$/.exec(before);
  if (!match) return null;
  // pas de complétion sur le nom de la fonction (avant la première parenthèse)
  if (!before.includes("(")) return null;
  return { start: caret - match[1]!.length, word: match[1]! };
}

export function SignatureEditor({
  value,
  returnType,
  error = null,
  saving = false,
  disabled = false,
  types = [],
  lockReturn = false,
  onChange,
  onSubmit,
  onCancel,
}: SignatureEditorProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [caret, setCaret] = useState(value.length);
  const [active, setActive] = useState(-1);
  const [dismissed, setDismissed] = useState(false);
  const pendingCaret = useRef<number | null>(null);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);
  useEffect(() => {
    if (pendingCaret.current !== null && inputRef.current) {
      inputRef.current.setSelectionRange(pendingCaret.current, pendingCaret.current);
      pendingCaret.current = null;
    }
  });

  const token = wordBeforeCaret(value, caret);
  const suggestions =
    !dismissed && token && token.word.length >= 2
      ? filterTypes(types, token.word, 6).filter((type) => type.name !== token.word)
      : [];

  const accept = (name: string) => {
    if (!token) return;
    const next = `${value.slice(0, token.start)}${name}${value.slice(caret)}`;
    pendingCaret.current = token.start + name.length;
    setCaret(token.start + name.length);
    setActive(-1);
    onChange(next);
    inputRef.current?.focus();
  };

  return (
    <form
      data-signature-editor
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit();
      }}
      className="flex w-full flex-col gap-2 rounded-xl border border-horizon-glow/50 bg-night-violet p-3 shadow-lg"
    >
      <label className="text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog" htmlFor="signature-return">
        Return type
      </label>
      <input
        id="signature-return"
        aria-label="Return type (not editable in rizin)"
        value={returnType}
        readOnly
        disabled
        title={
          lockReturn
            ? "rz-ghidra infers the return type from the function body; no rizin command changes it in the C."
            : undefined
        }
        autoComplete="off"
        spellCheck={false}
        className="w-full rounded-lg border border-glass-white-10 bg-glass-white-04 px-2 py-[5px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-dim-fog opacity-70"
      />
      <label className="text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog" htmlFor="signature-rest">
        Name and parameters
      </label>
      <input
        id="signature-rest"
        ref={inputRef}
        aria-label="Function signature"
        aria-autocomplete="list"
        aria-expanded={suggestions.length > 0}
        value={value}
        autoComplete="off"
        spellCheck={false}
        disabled={disabled}
        onChange={(event) => {
          setCaret(event.target.selectionStart ?? event.target.value.length);
          setActive(-1);
          setDismissed(false);
          onChange(event.target.value);
        }}
        onSelect={(event) => setCaret(event.currentTarget.selectionStart ?? event.currentTarget.value.length)}
        onKeyDown={(event) => {
          if (event.key === "Escape") {
            event.preventDefault();
            if (suggestions.length > 0) {
              event.stopPropagation();
              setDismissed(true);
              setActive(-1);
            } else {
              onCancel();
            }
            return;
          }
          if (suggestions.length > 0) {
            if (event.key === "ArrowDown") {
              event.preventDefault();
              setActive((index) => (index + 1) % suggestions.length);
              return;
            }
            if (event.key === "ArrowUp") {
              event.preventDefault();
              setActive((index) => (index <= 0 ? suggestions.length - 1 : index - 1));
              return;
            }
            if (event.key === "Tab" || (event.key === "Enter" && active >= 0)) {
              event.preventDefault();
              accept(suggestions[active >= 0 ? active : 0]!.name);
              return;
            }
          }
          if (event.key === "Enter") {
            event.preventDefault();
            event.currentTarget.form?.requestSubmit();
          }
        }}
        className="w-full rounded-lg border border-glass-white-10 bg-glass-white-04 px-2 py-[5px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none"
      />
      {suggestions.length > 0 ? (
        <ul role="listbox" aria-label="Type suggestions" className="max-h-[132px] overflow-y-auto">
          {suggestions.map((type, index) => (
            <li key={type.name} role="option" aria-selected={index === active}>
              <button
                type="button"
                tabIndex={-1}
                onMouseDown={(event) => event.preventDefault()}
                onClick={() => accept(type.name)}
                className={`flex w-full items-center gap-2 px-1 py-[2px] text-left font-mono text-[calc(12px*var(--uv-ui-scale))] hover:bg-glass-white-04 hover:text-soft-quartz ${
                  index === active ? "bg-glass-white-04 text-soft-quartz" : "text-ash-lilac"
                }`}
              >
                <span className="truncate">{type.name}</span>
                <span className="ml-auto text-[calc(10px*var(--uv-ui-scale))] text-dim-fog">{type.kind}</span>
              </button>
            </li>
          ))}
        </ul>
      ) : null}
      {error ? (
        <p role="alert" className="text-[calc(12px*var(--uv-ui-scale))] text-danger">
          {error}
        </p>
      ) : null}
      <div className="flex items-center gap-2">
        <button
          type="submit"
          disabled={disabled}
          className="rounded-full border border-horizon-glow/60 bg-horizon-glow/15 px-3 py-[3px] text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz disabled:opacity-50"
        >
          {saving ? "Saving…" : "Save signature"}
        </button>
        <button
          type="button"
          onClick={onCancel}
          className="rounded-full border border-glass-white-10 px-3 py-[3px] text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac"
        >
          Cancel
        </button>
      </div>
    </form>
  );
}
