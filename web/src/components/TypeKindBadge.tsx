import type { GhidraTypeKind } from "../api/ghidra-types";

/** Teintes par genre (SPEC § 1.1) : uniquement des tokens existants. */
const KIND_TONE: Record<GhidraTypeKind, string> = {
  struct: "text-token-type",
  enum: "text-amber",
  union: "text-token-constant",
  typedef: "text-iris-soft",
  function: "text-indigo-curve",
  pointer: "text-t2",
  array: "text-t2",
  primitive: "text-t3",
};

const KIND_LABEL: Record<GhidraTypeKind, string> = {
  struct: "struct",
  enum: "enum",
  union: "union",
  typedef: "typedef",
  function: "fn",
  pointer: "ptr",
  array: "array",
  primitive: "prim",
};

/** Pastille du genre d'un type (arbre, aperçu d'import, popover d'application). */
export function TypeKindBadge({ kind }: { kind: GhidraTypeKind }) {
  return (
    <span
      data-type-kind={kind}
      className={`min-w-[44px] shrink-0 rounded border border-border bg-well px-[5px] py-[1px] text-center font-mono text-[9.5px] font-semibold ${KIND_TONE[kind] ?? "text-t3"}`}
    >
      {KIND_LABEL[kind] ?? kind}
    </span>
  );
}

/** `40 B` ; vide si la taille est inconnue (fonction). */
export function formatTypeSize(size: number | undefined): string {
  return size === undefined ? "" : `${size} B`;
}
