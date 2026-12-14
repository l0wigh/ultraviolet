/**
 * Hôte de `Ctrl+D` (G9, SPEC § 1.4) : écoute le raccourci, ouvre `BookmarkPopover` sous la ligne ciblée, pose ou
 * retire le signet, relit les vues (`notifySymbolsChanged`) et fait clignoter la ligne.
 *
 * Monté une fois par `Workspace` (aucune prop de ligne : la cible se lit dans le DOM, voir `selectedRow`).
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { ghidraSymbols, notifySymbolsChanged } from "../api/ghidra-symbols";
import type { Engine } from "../api/types";
import { PERMISSIVE_GATE, type CapabilityGate } from "../lib/capabilities";
import { flashRow, useBookmarkShortcut, type BookmarkTarget } from "../lib/use-bookmark-shortcut";
import { normalizeAddress, useBookmarks } from "../lib/use-bookmarks";
import { BookmarkPopover, type BookmarkDraft } from "./BookmarkPopover";

interface Props {
  engine?: Engine;
  capabilities?: CapabilityGate;
  /** Change à chaque projet/epoch. */
  epochToken?: string | number;
}

interface Open {
  target: BookmarkTarget;
  rect: DOMRect;
  /** Élément qui avait le focus : il le retrouve à la fermeture (les touches de la vue restent actives). */
  returnFocus: HTMLElement | null;
}

const errorText = (cause: unknown): string => (cause instanceof Error ? cause.message : String(cause));

export function BookmarkQuickAdd({ engine = "rizin", capabilities = PERMISSIVE_GATE, epochToken = 0 }: Props) {
  const enabled = engine === "ghidra" && capabilities.can("symbols", "bookmark-add");
  const { byAddress } = useBookmarks(enabled, epochToken);
  const [open, setOpen] = useState<Open | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const openRef = useRef(open);
  openRef.current = open;

  useBookmarkShortcut(enabled, (target) => {
    if (openRef.current) return;
    setError(null);
    setSaving(false);
    setOpen({
      target,
      rect: target.element.getBoundingClientRect(),
      returnFocus: document.activeElement instanceof HTMLElement ? document.activeElement : null,
    });
  });

  const close = useCallback(() => {
    const current = openRef.current;
    setOpen(null);
    setError(null);
    setSaving(false);
    if (current?.returnFocus?.isConnected) current.returnFocus.focus({ preventScroll: true });
  }, []);

  // le projet change (ou la capacité disparaît) : le popover n'a plus de sens
  useEffect(() => {
    if (!enabled) setOpen(null);
  }, [enabled, epochToken]);

  if (!enabled || !open) return null;

  const { address, element } = open.target;
  const existing = byAddress.get(normalizeAddress(address))?.find((bookmark) => !bookmark.readOnly) ?? null;

  const save = async (draft: BookmarkDraft) => {
    setSaving(true);
    setError(null);
    try {
      await ghidraSymbols.addBookmark({
        address,
        type: draft.type,
        ...(draft.category ? { category: draft.category } : {}),
        comment: draft.comment,
      });
      notifySymbolsChanged();
      close();
      flashRow(address, element);
    } catch (cause) {
      setSaving(false);
      setError(errorText(cause));
    }
  };

  const remove = async () => {
    if (!existing) return;
    setSaving(true);
    setError(null);
    try {
      await ghidraSymbols.removeBookmark(existing.id);
      notifySymbolsChanged();
      close();
    } catch (cause) {
      setSaving(false);
      setError(errorText(cause));
    }
  };

  return (
    <BookmarkPopover
      key={`${address}:${existing?.id ?? ""}`}
      address={address}
      existing={existing}
      anchor={open.rect}
      saving={saving}
      error={error}
      onSave={(draft) => void save(draft)}
      onRemove={() => void remove()}
      onCancel={close}
    />
  );
}
