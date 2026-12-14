/**
 * Éditeur de commentaire Ghidra (G9, SPEC § 1.3) : un `Segmented` choisit l'un des cinq types
 * (`EOL | Pre | Post | Plate | Repeatable`), puis le texte. Changer de type garde ce qui a été tapé pour
 * chacun et préremplit avec le commentaire existant de ce type.
 *
 * Clavier : `1`–`5` ou `←` `→` sur le sélecteur choisissent le type (jamais dans le champ, où l'on tape des
 * chiffres) ; `Ctrl+Entrée` enregistre ; `Échap` ferme. Sans `save`, l'écriture passe par
 * `ghidraSymbols.comment` puis `notifySymbolsChanged()` : l'arbre, les signets, les xrefs et le listing
 * se rechargent.
 */
import { useRef, useState, type KeyboardEvent } from "react";
import {
  COMMENT_KINDS,
  COMMENT_KIND_LABELS,
  ghidraSymbols,
  notifySymbolsChanged,
  type CommentKind,
  type LineComments,
} from "../api/ghidra-symbols";
import { EditorModal } from "./EditorModal";
import {
  CANCEL_CLASS,
  CARD_BODY_CLASS,
  CARD_CLASS,
  CARD_HEAD_CLASS,
  CARD_TITLE_CLASS,
  KeyCap,
  SAVE_CLASS,
  TargetBadge,
  fieldBorder,
} from "./InlineEditor";
import { Segmented } from "./Segmented";

export interface CommentEditorProps {
  /** Adresse du service (`0x401234`). */
  address: string;
  /** Commentaires actuels de la ligne, pour préremplir chaque type. */
  comments?: LineComments | null;
  /** Type ouvert au départ (`eol` par défaut). */
  initialKind?: CommentKind;
  /** Remplace l'écriture par défaut (hôtes de test, journal local). */
  save?: (address: string, kind: CommentKind, text: string) => Promise<unknown>;
  /** Enregistré : l'hôte ferme l'éditeur et fait clignoter la ligne. */
  onSaved: (kind: CommentKind, text: string) => void;
  onCancel: () => void;
}

const FIELD_CLASS =
  "w-full resize-y rounded-md border bg-well px-2.5 py-1.5 font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[1.45] text-t1 focus:outline-none";

async function defaultSave(address: string, kind: CommentKind, text: string): Promise<void> {
  await ghidraSymbols.comment(address, kind, text);
  notifySymbolsChanged();
}

export function CommentEditor({ address, comments, initialKind = "eol", save = defaultSave, onSaved, onCancel }: CommentEditorProps) {
  const [kind, setKind] = useState<CommentKind>(initialKind);
  const [drafts, setDrafts] = useState<LineComments>(() => ({ ...(comments ?? {}) }));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const field = useRef<HTMLTextAreaElement | null>(null);
  const value = drafts[kind] ?? "";

  const choose = (next: CommentKind) => {
    setKind(next);
    setError(null);
  };

  /** `1`–`5` et `←` `→` : seulement quand le focus est sur le sélecteur, pas dans le champ. */
  const onSelectorKey = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    const digit = /^[1-5]$/.test(event.key) ? Number(event.key) - 1 : -1;
    const at = COMMENT_KINDS.indexOf(kind);
    if (digit >= 0) {
      event.preventDefault();
      choose(COMMENT_KINDS[digit] as CommentKind);
    } else if (event.key === "ArrowRight" && !event.shiftKey) {
      choose(COMMENT_KINDS[Math.min(COMMENT_KINDS.length - 1, at + 1)] as CommentKind);
    } else if (event.key === "ArrowLeft" && !event.shiftKey) {
      choose(COMMENT_KINDS[Math.max(0, at - 1)] as CommentKind);
    }
  };

  const submit = async () => {
    if (saving) return;
    setSaving(true);
    setError(null);
    try {
      await save(address, kind, value);
      onSaved(kind, value);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
      setSaving(false);
    }
  };

  return (
    <EditorModal label="Edit Comment" data-comment-editor={address} onCancel={onCancel}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
        className={`${CARD_CLASS} w-full max-w-[440px] ${saving ? "pointer-events-none opacity-50" : ""}`}
      >
        <div className={CARD_HEAD_CLASS}>
          <span className={CARD_TITLE_CLASS}>Edit Comment</span>
          <TargetBadge kind="addr" name={address} />
        </div>
        <div className={CARD_BODY_CLASS}>
          <div onKeyDown={onSelectorKey} data-comment-kinds>
            <Segmented
              label="Comment type"
              size="sm"
              segments={COMMENT_KINDS.map((entry) => ({
                id: entry,
                label: COMMENT_KIND_LABELS[entry],
                title: `${COMMENT_KIND_LABELS[entry]} (${COMMENT_KINDS.indexOf(entry) + 1})`,
                pressed: entry === kind,
                onClick: () => choose(entry),
              }))}
            />
          </div>
          <label className="sr-only" htmlFor="comment-editor-text">
            Comment
          </label>
          <textarea
            ref={field}
            id="comment-editor-text"
            name="value"
            aria-label="Comment"
            autoComplete="off"
            autoFocus
            rows={4}
            value={value}
            disabled={saving}
            placeholder="Leave empty to remove the comment"
            aria-invalid={error ? true : undefined}
            onChange={(event) => setDrafts((current) => ({ ...current, [kind]: event.target.value }))}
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
            className={`${FIELD_CLASS} ${fieldBorder(error)}`}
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
            <button type="submit" disabled={saving} className={SAVE_CLASS}>
              {saving ? "Saving…" : "Save"}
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
    </EditorModal>
  );
}
