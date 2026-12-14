/**
 * Éditeurs G9 d'une adresse de l'ASM (Ghidra) : commentaire à cinq types, label, références manuelles.
 *
 * Un seul état côté hôte (`AddressEditor`) ; ce composant monte l'éditeur voulu, charge ce qu'il faut et
 * rend la main avec `onDone`, qui dit ce qui a changé pour que la ligne se mette à jour (et clignote, `lib/flash`).
 */
import { useEffect, useState, type ReactElement } from "react";
import type { CommentKind, LabelAction, LineComments, Reference } from "../api/ghidra-symbols";
import { serviceDisasmSource } from "../api/disasm";
import { CommentEditor } from "./CommentEditor";
import { LabelEditor } from "./LabelEditor";
import { ReferencePopover } from "./ReferencePopover";

export type AddressEditor =
  | { type: "comment"; address: string; kind?: CommentKind }
  | { type: "label"; address: string; name?: string | null }
  | { type: "reference"; address: string; target?: string | null; operandIndex?: number; anchor?: { x: number; y: number } | null };

export type AddressEditorChange =
  | { type: "comment"; address: string; kind: CommentKind; text: string }
  | { type: "label"; address: string; action: LabelAction; name: string }
  | { type: "reference"; address: string };

interface Props {
  editor: AddressEditor | null;
  /** Commentaires actuels d'une adresse (préremplissage de l'éditeur). */
  commentsOf: (address: string) => LineComments | undefined;
  onClose: () => void;
  onDone: (change: AddressEditorChange) => void;
  /** Écritures du journal pour les labels (`onEdit` de la vue) ; défaut : appel direct du client. */
  applyLabel?: (action: LabelAction, address: string, value: string) => Promise<unknown>;
}

/** Références **déjà posées** de l'instruction vers sa cible, lues dans les xrefs de la cible (`source` auto / manual). */
function useOutgoing(address: string, target: string | null | undefined): Reference[] | null {
  const [list, setList] = useState<Reference[] | null>(target ? null : []);
  useEffect(() => {
    if (!target) {
      setList([]);
      return;
    }
    let live = true;
    serviceDisasmSource
      .xrefs(target)
      .then((payload) => {
        if (!live) return;
        setList(
          (payload.refs ?? [])
            .filter((ref) => ref.address.toLowerCase() === address.toLowerCase())
            .map((ref) => ({
              from: address,
              to: target,
              type: ref.kind,
              operandIndex: ref.operandIndex ?? -1,
              source: ref.source ?? "auto",
            })),
        );
      })
      .catch(() => live && setList([]));
    return () => {
      live = false;
    };
  }, [address, target]);
  return list;
}

function ReferenceHost({ editor, onClose, onDone }: { editor: Extract<AddressEditor, { type: "reference" }>; onClose: () => void; onDone: Props["onDone"] }) {
  const references = useOutgoing(editor.address, editor.target);
  if (references === null) return <></>;
  return (
    <ReferencePopover
      address={editor.address}
      references={references}
      operandIndex={editor.operandIndex}
      anchor={editor.anchor}
      onClose={onClose}
      onChanged={() => onDone({ type: "reference", address: editor.address })}
    />
  );
}

export function AddressEditors({ editor, commentsOf, onClose, onDone, applyLabel }: Props): ReactElement | null {
  if (!editor) return null;
  if (editor.type === "comment") {
    return (
      <CommentEditor
        address={editor.address}
        comments={commentsOf(editor.address)}
        initialKind={editor.kind}
        onCancel={onClose}
        onSaved={(kind, text) => onDone({ type: "comment", address: editor.address, kind, text })}
      />
    );
  }
  if (editor.type === "label") {
    return (
      <LabelEditor
        address={editor.address}
        name={editor.name}
        apply={applyLabel}
        onCancel={onClose}
        onSaved={(action, name) => onDone({ type: "label", address: editor.address, action, name })}
      />
    );
  }
  return <ReferenceHost editor={editor} onClose={onClose} onDone={onDone} />;
}
