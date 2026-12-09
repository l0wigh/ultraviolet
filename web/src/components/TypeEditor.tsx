/**
 * Éditeur de type C (T5) : déclaration `struct/union/enum/typedef` en une zone
 * de texte, Entrée/Ctrl+Entrée pour valider (Échap annule). Pas de prompt natif.
 */
import { useEffect, useRef } from "react";
import {
  CANCEL_CLASS,
  CARD_BODY_CLASS,
  CARD_CLASS,
  CARD_HEAD_CLASS,
  CARD_TITLE_CLASS,
  fieldBorder,
  KeyCap,
  SAVE_CLASS,
  TargetBadge,
} from "./InlineEditor";

export interface TypeEditorProps {
  title: string;
  value: string;
  error?: string | null;
  saving?: boolean;
  disabled?: boolean;
  /** Badge de cible de l'en-tête (absent pour une création). */
  targetKind?: string;
  targetName?: string;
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
  targetKind,
  targetName,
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
      className={`${CARD_CLASS} w-full max-w-[440px]`}
    >
      <div className={CARD_HEAD_CLASS}>
        <label className={CARD_TITLE_CLASS} htmlFor="type-declaration">
          {title}
        </label>
        <TargetBadge kind={targetKind} name={targetName} />
      </div>
      <div className={CARD_BODY_CLASS}>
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
        aria-invalid={error ? true : undefined}
        className={`w-full resize-y rounded-md border bg-well px-2.5 py-1.5 font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[1.45] text-t1 focus:outline-none ${fieldBorder(error)}`}
      />
      {error ? (
        <p
          role="alert"
          className="flex items-start gap-1.5 rounded-md border border-danger-line bg-danger-tint/15 px-2 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] leading-[1.35] text-danger"
        >
          {error}
        </p>
      ) : null}
      <div className="flex items-center gap-1.5 pt-0.5">
        <button type="submit" disabled={disabled} className={SAVE_CLASS}>
          {saving ? "Saving…" : "Save type"}
        </button>
        <button type="button" onClick={onCancel} className={CANCEL_CLASS}>
          Cancel
        </button>
        <span className="ml-auto inline-flex items-center gap-1 text-[calc(11px*var(--uv-ui-scale))] text-t3">
          <KeyCap>Ctrl+Enter</KeyCap>
          <span>save</span>
          <KeyCap>Esc</KeyCap>
        </span>
      </div>
      </div>
    </form>
  );
}
