/**
 * Popover `Ctrl+D` (G9, SPEC § 1.4) : pose, modifie ou retire le signet de la ligne courante.
 * Purement présentationnel : l'hôte (`BookmarkQuickAdd`) fait les appels et porte l'erreur.
 */
import { useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type KeyboardEvent } from "react";
import { USER_BOOKMARK_TYPES, type Bookmark, type UserBookmarkType } from "../api/ghidra-symbols";
import { CANCEL_CLASS, CARD_BODY_CLASS, CARD_CLASS, CARD_HEAD_CLASS, CARD_TITLE_CLASS, SAVE_CLASS } from "./InlineEditor";
import { SECONDARY_CLASS } from "./InlineRefPopover";
import { Segmented } from "./Segmented";

export interface BookmarkDraft {
  type: UserBookmarkType;
  category: string;
  comment: string;
}

interface Props {
  address: string;
  /** Signet modifiable déjà posé à cette adresse : préremplit le formulaire et active `Remove`. */
  existing?: Bookmark | null;
  /** Ligne ciblée : le popover se place sous elle (au-dessus s'il n'y a pas la place). */
  anchor?: DOMRect | null;
  saving?: boolean;
  /** Message précis du service, en bannière. */
  error?: string | null;
  onSave: (draft: BookmarkDraft) => void;
  onRemove?: () => void;
  onCancel: () => void;
}

const WIDTH = 320;
const MARGIN = 8;
const GAP = 6;

const FIELD_CLASS =
  "h-[calc(26px*var(--uv-ui-scale))] w-full rounded-md border bg-well px-2.5 py-0 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 placeholder:text-dim-fog focus:outline-none";

const asUserType = (type: string | undefined): UserBookmarkType =>
  (USER_BOOKMARK_TYPES as readonly string[]).includes(type ?? "") ? (type as UserBookmarkType) : "Note";

export function BookmarkPopover({ address, existing = null, anchor = null, saving = false, error = null, onSave, onRemove, onCancel }: Props) {
  const [type, setType] = useState<UserBookmarkType>(asUserType(existing?.type));
  const [category, setCategory] = useState(existing?.category ?? "");
  const [comment, setComment] = useState(existing?.comment ?? "");
  const root = useRef<HTMLFormElement | null>(null);
  const noteField = useRef<HTMLInputElement | null>(null);
  const [position, setPosition] = useState<CSSProperties>({ top: 0, left: 0, visibility: "hidden" });

  useEffect(() => noteField.current?.focus(), []);

  // ancrage sous la ligne ; au-dessus s'il n'y a pas la place ; borné à la fenêtre
  useLayoutEffect(() => {
    const height = root.current?.offsetHeight ?? 0;
    const left = Math.max(MARGIN, Math.min((anchor?.left ?? MARGIN) + 24, window.innerWidth - WIDTH - MARGIN));
    const below = (anchor?.bottom ?? 0) + GAP;
    const fits = below + height + MARGIN <= window.innerHeight;
    const top = fits || !anchor ? below : Math.max(MARGIN, anchor.top - height - GAP);
    setPosition({ top, left });
  }, [anchor, error]);

  const submit = () => {
    if (saving) return;
    onSave({ type, category: category.trim(), comment: comment.trim() });
  };

  const onKeyDown = (event: KeyboardEvent<HTMLFormElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      onCancel();
    }
  };

  const border = error ? "border-danger-line" : "border-border focus:border-horizon-glow";

  return (
    <form
      ref={root}
      role="dialog"
      aria-label="Bookmark"
      data-bookmark-popover
      onKeyDown={onKeyDown}
      onSubmit={(event) => {
        event.preventDefault();
        submit();
      }}
      style={{ ...position, width: WIDTH }}
      className={`${CARD_CLASS} fixed z-50 ${saving ? "pointer-events-none opacity-50" : ""} ${error ? "border-danger-line" : ""}`}
    >
      <div className={CARD_HEAD_CLASS}>
        <span className={CARD_TITLE_CLASS}>Bookmark</span>
        <span className="min-w-0 truncate font-mono text-[calc(10.5px*var(--uv-ui-scale))] text-t3">{address}</span>
      </div>
      <div className={CARD_BODY_CLASS}>
        <Segmented
          label="Bookmark type"
          size="sm"
          segments={USER_BOOKMARK_TYPES.map((entry) => ({ id: entry, label: entry, pressed: type === entry, onClick: () => setType(entry) }))}
        />
        <input
          autoComplete="off"
          value={category}
          onChange={(event) => setCategory(event.target.value)}
          placeholder="Category…"
          aria-label="Category…"
          className={`${FIELD_CLASS} ${border}`}
        />
        <input
          ref={noteField}
          autoComplete="off"
          value={comment}
          onChange={(event) => setComment(event.target.value)}
          placeholder="Note…"
          aria-label="Note…"
          className={`${FIELD_CLASS} ${border}`}
        />
        {error ? (
          <p
            role="alert"
            className="rounded-md bg-[color-mix(in_oklab,var(--color-danger)_10%,transparent)] px-2 py-1 text-[calc(11px*var(--uv-ui-scale))] text-danger"
          >
            {error}
          </p>
        ) : null}
        <div className="flex items-center justify-end gap-2">
          <div className="flex items-center gap-1.5">
            {existing && onRemove ? (
              <button type="button" onClick={onRemove} disabled={saving} className={SECONDARY_CLASS}>
                Remove
              </button>
            ) : null}
            <button type="button" onClick={onCancel} className={CANCEL_CLASS}>
              Cancel
            </button>
            <button type="submit" disabled={saving} className={SAVE_CLASS}>
              {saving ? "Saving…" : "Save bookmark"}
            </button>
          </div>
        </div>
      </div>
    </form>
  );
}
