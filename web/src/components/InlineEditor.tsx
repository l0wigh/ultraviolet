/**
 * Éditeur en ligne (renommage, changement de type, commentaire).
 *
 * Extrait tel quel de `PtmlView` : même balisage, mêmes libellés, mêmes
 * classes, mêmes raccourcis (Entrée valide, Échap annule, Ctrl+Entrée pour un
 * commentaire). Le rendu rev.ng est servi par ce composant, et les moteurs
 * rizin/ghidra s'en servent aussi pour leurs cibles d'édition.
 */
import type { CSSProperties, Ref } from "react";
import type { TypeEntry } from "../api/types";
import { completeType, filterTypes } from "../lib/type-expr";

export type InlineEditorAction = "rename" | "retype" | "comment" | "signature";

export interface InlineEditorProps {
  action: InlineEditorAction;
  value: string;
  /** Libellé affiché (et nom accessible) ; défaut selon l'action. */
  label?: string;
  /** Message d'erreur du service, affiché sous le champ. */
  error?: string | null;
  saving?: boolean;
  disabled?: boolean;
  /** Position absolue (mode popover) ; ignorée en mode `inline`. */
  x?: number;
  y?: number;
  /** `inline` : dans le flux (vues rizin/ghidra) ; `popover` : au point clic. */
  variant?: "popover" | "inline";
  /** Types proposés par `GET /api/uv/types` (autocomplétion du champ type). */
  types?: TypeEntry[];
  onChange: (value: string) => void;
  onSubmit: () => void;
  onCancel: () => void;
  formRef?: Ref<HTMLFormElement>;
}

const FIELD_CLASS =
  "rounded-lg border border-glass-white-10 bg-glass-white-04 px-2 py-[5px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none";

export function InlineEditor({
  action,
  value,
  label: labelProp,
  error = null,
  saving = false,
  disabled = false,
  x = 0,
  y = 0,
  variant = "popover",
  types = [],
  onChange,
  onSubmit,
  onCancel,
  formRef,
}: InlineEditorProps) {
  const label =
    labelProp ??
    (action === "rename"
      ? "New name"
      : action === "retype"
        ? "New type"
        : action === "signature"
          ? "Signature"
          : "Comment");
  const style: CSSProperties = variant === "inline" ? {} : { left: x, top: y };
  const suggestions = action === "retype" ? filterTypes(types, value, 6) : [];

  return (
    <form
      ref={formRef}
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit();
      }}
      style={style}
      className={
        variant === "inline"
          ? "flex w-full flex-col gap-2 rounded-xl border border-horizon-glow/50 bg-night-violet p-3 shadow-lg"
          : "absolute z-20 flex w-[340px] flex-col gap-2 rounded-xl border border-horizon-glow/50 bg-night-violet p-3 shadow-lg"
      }
    >
      <label className="text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog" htmlFor="editable-value">
        {label}
      </label>
      {action === "comment" ? (
        <textarea
          autoComplete="off"
          id="editable-value"
          name="value"
          aria-label={label}
          autoFocus
          rows={4}
          autoComplete="off"
          value={value}
          disabled={disabled}
          placeholder="Leave empty to remove the comment"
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
          className={`w-full ${FIELD_CLASS}`}
        />
      ) : (
        <input
          autoComplete="off"
          spellCheck={false}
          id="editable-value"
          name="value"
          aria-label={label}
          aria-autocomplete={action === "retype" ? "list" : undefined}
          autoFocus
          autoComplete="off"
          value={value}
          disabled={disabled}
          placeholder={
            action === "retype" ? "int32_t *" : action === "signature" ? "int parse_opts(char *arg, size_t len, ...)" : undefined
          }
          onChange={(event) => onChange(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Escape") {
              event.preventDefault();
              onCancel();
            }
            if (event.key === "Enter") {
              event.preventDefault();
              event.currentTarget.form?.requestSubmit();
            }
          }}
          className={FIELD_CLASS}
        />
      )}
      {suggestions.length > 0 ? (
        <ul aria-label="Type suggestions" className="max-h-[132px] overflow-y-auto">
          {suggestions.map((type) => (
            <li key={type.name}>
              <button
                type="button"
                onClick={() => onChange(completeType(value, type.name))}
                className="flex w-full items-center gap-2 px-1 py-[2px] text-left font-mono text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac hover:bg-glass-white-04 hover:text-soft-quartz"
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
          {saving ? "Saving…" : "Save"}
        </button>
        <button
          type="button"
          onClick={onCancel}
          className="rounded-full border border-glass-white-10 px-3 py-[3px] text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac"
        >
          Cancel
        </button>
        <span className="ml-auto text-[calc(11px*var(--uv-ui-scale))] text-dim-fog">
          {action === "comment" ? "Ctrl+Enter to save" : "Enter to save"}
        </span>
      </div>
    </form>
  );
}
