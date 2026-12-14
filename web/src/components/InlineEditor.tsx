/**
 * Éditeur en ligne (renommage, changement de type, commentaire).
 *
 * Extrait du composant de vue PTML retiré : même balisage, mêmes libellés, mêmes
 * classes, mêmes raccourcis (Entrée valide, Échap annule, Ctrl+Entrée pour un
 * commentaire). Le rendu l'ancien moteur est servi par ce composant, et les moteurs
 * rizin/ghidra s'en servent aussi pour leurs cibles d'édition.
 */
import type { CSSProperties, Ref } from "react";
import type { TypeEntry } from "../api/types";
import { editorTitle } from "../lib/editor-target";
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
  /** Genre de la cible (`var`, `fn`, `global`…) : badge de l'en-tête et titre. */
  targetKind?: string;
  /** Nom actuel de la cible, affiché en entier dans le badge (« _ » compris, tronqué par CSS). */
  targetName?: string;
  /** G9 : titre de l'en-tête quand le défaut (`editorTitle`) ne convient pas (« Label Editor »). */
  title?: string;
  /** G9 : texte du bouton de validation (« Save label »). */
  saveLabel?: string;
  /** G9 : bouton « Delete » à côté d'Annuler (suppression d'un label). Absent : pas de bouton. */
  onDelete?: () => void;
  deleteLabel?: string;
}

const FIELD_CLASS =
  "w-full rounded-md border bg-well px-2.5 py-1.5 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:outline-none";

/** Carte d'édition v3 : gabarit commun à `InlineEditor` et `TypeEditor`. */
export const CARD_CLASS =
  "flex flex-col overflow-hidden rounded-lg border border-border bg-island shadow-[inset_0_1px_0_var(--color-border-top),var(--uv-island-shadow)]";
export const CARD_HEAD_CLASS =
  "flex items-center justify-between gap-2 border-b border-border bg-island-head px-3 py-2";
export const CARD_TITLE_CLASS = "text-[calc(12px*var(--uv-ui-scale))] font-semibold text-t1";
export const CARD_BODY_CLASS = "flex flex-col gap-2 px-3 pt-2.5 pb-3";
export const SAVE_CLASS =
  "h-[26px] rounded-md bg-uv-solid px-3 text-[calc(12px*var(--uv-ui-scale))] font-medium text-soft-quartz hover:bg-uv-solid-hover disabled:opacity-50";
export const CANCEL_CLASS =
  "h-[26px] rounded-md px-2.5 text-[calc(12px*var(--uv-ui-scale))] font-medium text-t2 hover:bg-elevated hover:text-t1";

/** Bouton « Delete » d'un éditeur (label) : bouton secondaire, texte `danger`. */
export const DELETE_CLASS =
  "h-[26px] rounded-md border border-border bg-elevated px-2.5 text-[calc(11.5px*var(--uv-ui-scale))] font-medium text-danger hover:border-danger-line disabled:opacity-50";

export function fieldBorder(error: string | null): string {
  return error ? "border-danger-line" : "border-border focus:border-horizon-glow";
}

/** Badge de cible : genre + nom actuel (tronqué par CSS, jamais réécrit). */
export function TargetBadge({ kind, name }: { kind?: string; name?: string }) {
  if (!kind && !name) return null;
  return (
    <span
      data-target-badge
      title={name}
      className="inline-flex max-w-[210px] items-center gap-1.5 rounded-sm border border-border bg-elevated px-1.5 py-0.5 font-mono text-[calc(10.5px*var(--uv-ui-scale))] text-t2"
    >
      {kind ? <span className="shrink-0 font-semibold text-iris-soft">{kind}</span> : null}
      {name ? <span className="truncate">{name}</span> : null}
    </span>
  );
}

export function KeyCap({ children }: { children: string }) {
  return (
    <kbd className="rounded-sm border border-border bg-elevated px-1.5 py-[1px] font-mono text-[calc(10px*var(--uv-ui-scale))] text-t2">{children}</kbd>
  );
}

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
  targetKind,
  targetName,
  title,
  saveLabel,
  onDelete,
  deleteLabel = "Delete",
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
          ? `${CARD_CLASS} w-full max-w-[440px]`
          : `${CARD_CLASS} absolute z-20 w-[360px]`
      }
    >
      <div className={CARD_HEAD_CLASS}>
        <span className={CARD_TITLE_CLASS}>{title ?? editorTitle(action, targetKind)}</span>
        <TargetBadge kind={targetKind} name={targetName} />
      </div>
      <div className={CARD_BODY_CLASS}>
      <label className="sr-only" htmlFor="editable-value">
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
          aria-invalid={error ? true : undefined}
          className={`${FIELD_CLASS} resize-y leading-[1.45] ${fieldBorder(error)}`}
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
          aria-invalid={error ? true : undefined}
          className={`${FIELD_CLASS} ${fieldBorder(error)}`}
        />
      )}
      {suggestions.length > 0 ? (
        <ul aria-label="Type suggestions" className="max-h-[132px] overflow-y-auto rounded-lg border border-border bg-well p-[3px]">
          {suggestions.map((type) => (
            <li key={type.name}>
              <button
                type="button"
                onClick={() => onChange(completeType(value, type.name))}
                className="flex h-6 w-full items-center gap-2 rounded-md px-2 text-left font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t2 hover:bg-elevated hover:text-t1"
              >
                <span className="truncate">{type.name}</span>
                <span className="ml-auto text-[calc(10px*var(--uv-ui-scale))] text-t3">{type.kind}</span>
              </button>
            </li>
          ))}
        </ul>
      ) : null}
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
          {saving ? "Saving…" : (saveLabel ?? "Save")}
        </button>
        <button type="button" onClick={onCancel} className={CANCEL_CLASS}>
          Cancel
        </button>
        {onDelete ? (
          <button type="button" disabled={disabled} onClick={onDelete} className={DELETE_CLASS}>
            {deleteLabel}
          </button>
        ) : null}
        <span className="ml-auto inline-flex items-center gap-1 text-[calc(11px*var(--uv-ui-scale))] text-t3">
          <KeyCap>{action === "comment" ? "Ctrl+Enter" : "Enter"}</KeyCap>
          <span>save</span>
          <KeyCap>Esc</KeyCap>
        </span>
      </div>
      </div>
    </form>
  );
}
