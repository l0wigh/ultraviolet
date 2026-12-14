/**
 * Éditeur de label (G9, SPEC § 1.5) : « Label Editor », `Save label`, `Delete`.
 *
 * - adresse sans label : création (`create-name`) ;
 * - adresse déjà nommée : renommage (`rename-flag`), plus `Delete` (`delete-name`).
 *
 * `apply` est le `onEdit` de la vue (journal, annuler/refaire, rechargement). Sans lui, l'écriture passe par
 * `ghidraSymbols.label` puis `notifySymbolsChanged()`.
 */
import { useState } from "react";
import { ghidraSymbols, notifySymbolsChanged, type LabelAction } from "../api/ghidra-symbols";
import { EditorModal } from "./EditorModal";
import { InlineEditor } from "./InlineEditor";

export interface LabelEditorProps {
  /** Adresse du service (`0x401234`). */
  address: string;
  /** Nom actuel du label ; absent ou vide : l'adresse n'en a pas encore. */
  name?: string | null;
  apply?: (action: LabelAction, address: string, value: string) => Promise<unknown>;
  onSaved: (action: LabelAction, name: string) => void;
  onCancel: () => void;
}

async function defaultApply(action: LabelAction, address: string, value: string): Promise<void> {
  await ghidraSymbols.label(action, address, value);
  notifySymbolsChanged();
}

export function LabelEditor({ address, name, apply = defaultApply, onSaved, onCancel }: LabelEditorProps) {
  const existing = Boolean(name && name.length > 0);
  const [value, setValue] = useState(name ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (action: LabelAction, text: string) => {
    setSaving(true);
    setError(null);
    try {
      await apply(action, address, text);
      onSaved(action, text);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
      setSaving(false);
    }
  };

  return (
    <EditorModal label="Label Editor" data-label-editor={address} onCancel={onCancel}>
      <InlineEditor
        variant="inline"
        action="rename"
        title="Label Editor"
        label="Label name"
        saveLabel="Save label"
        targetKind="addr"
        targetName={address}
        value={value}
        error={error}
        saving={saving}
        disabled={saving}
        onChange={setValue}
        onSubmit={() => {
          const text = value.trim();
          if (text.length === 0) {
            setError("Enter a label name.");
            return;
          }
          if (existing && text === name) {
            onCancel();
            return;
          }
          void run(existing ? "rename-flag" : "create-name", text);
        }}
        onCancel={onCancel}
        onDelete={existing ? () => void run("delete-name", "") : undefined}
      />
    </EditorModal>
  );
}
