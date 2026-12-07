/**
 * Éditeur de type C (T5) : déclaration `struct/union/enum/typedef` en une zone
 * de texte, Entrée/Ctrl+Entrée pour valider (Échap annule). Pas de prompt natif.
 */
import { useEffect, useRef } from "react";

export interface TypeEditorProps {
  title: string;
  value: string;
  error?: string | null;
  saving?: boolean;
  disabled?: boolean;
  onChange: (value: string) => void;
  onSubmit: () => void;
  onCancel: () => void;
}

export function TypeEditor({
  title,
  value,
  error = null,
  saving = false,
  disabled = false,
  onChange,
  onSubmit,
  onCancel,
}: TypeEditorProps) {
  const ref = useRef<HTMLTextAreaElement | null>(null);
  useEffect(() => {
    ref.current?.focus();
    ref.current?.setSelectionRange(value.length, value.length);
  }, []);
  return (
    <form
      data-type-editor
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit();
      }}
      className="flex w-full flex-col gap-2 rounded-xl border border-horizon-glow/50 bg-night-violet p-3 shadow-lg"
    >
      <label className="text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog" htmlFor="type-declaration">
        {title}
      </label>
      <textarea
        id="type-declaration"
        ref={ref}
        name="declaration"
        aria-label="Type declaration"
        autoComplete="off"
        spellCheck={false}
        rows={5}
        value={value}
        disabled={disabled}
        placeholder="struct S { int a; char *b; };"
        onChange={(event) => onChange(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === "Escape") {
            event.preventDefault();
            onCancel();
          }
          if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
            event.preventDefault();
            event.currentTarget.form?.requestSubmit();
          }
        }}
        className="w-full rounded-lg border border-glass-white-10 bg-glass-white-04 px-2 py-[5px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none"
      />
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
          {saving ? "Saving…" : "Save type"}
        </button>
        <button
          type="button"
          onClick={onCancel}
          className="rounded-full border border-glass-white-10 px-3 py-[3px] text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac"
        >
          Cancel
        </button>
        <span className="ml-auto text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">Ctrl+Enter to save</span>
      </div>
    </form>
  );
}
