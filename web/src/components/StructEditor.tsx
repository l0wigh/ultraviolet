/**
 * Éditeur de struct (G6, SPEC § 1.2) : tableau des champs (offset, type, nom, commentaire) ou déclaration C.
 *
 * - Seuls les structs ont le tableau ; enum / union / typedef : éditeur C uniquement.
 * - Le mode Table régénère une déclaration C depuis les lignes (`generateStructDeclaration`) et l'envoie à
 *   `ghidraTypes.define` (remplacement). Hypothèse (à confirmer avec le service Ghidra) : le parseur C accepte
 *   `undefined1 pad_0x4[4];` pour un remplissage et les commentaires de bloc après un champ.
 * - Les offsets affichés sont recalculés ici (somme des tailles) ; le service reste la source de vérité après
 *   l'enregistrement (le type est relu à la réouverture).
 */
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactElement,
} from "react";
import { ghidraTypes, GhidraTypesError, notifyTypesChanged, type GhidraMember, type GhidraTypeDetail } from "../api/ghidra-types";
import { Segmented } from "./Segmented";
import {
  CANCEL_CLASS,
  CARD_BODY_CLASS,
  CARD_CLASS,
  CARD_HEAD_CLASS,
  CARD_TITLE_CLASS,
  fieldBorder,
  KeyCap,
  SAVE_CLASS,
} from "./InlineEditor";

export interface StructEditorDialogProps {
  /** Chemin du type à éditer (`/auto/ctx_t`) ; `null` : nouvelle struct. */
  path: string | null;
  onClose(): void;
  /** Appelé après chaque écriture réussie (en plus de `notifyTypesChanged`). */
  onChanged?(): void;
}

/** Ligne du tableau : un champ nommé ou un remplissage (`undefined…` sans nom). */
export interface StructRow {
  name: string;
  type: string;
  comment: string;
  padding: boolean;
  /** Taille en octets (remplissage : nombre d'octets ; champ : taille du type). */
  size: number;
  /** Offset courant (recalculé à chaque modification). */
  offset: number;
}

interface EditableRow extends StructRow {
  id: number;
}

const NEW_NAME = "New_struct";
const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PRIMITIVE_SIZES: Record<string, number> = {
  char: 1,
  bool: 1,
  short: 2,
  int: 4,
  long: 8,
  float: 4,
  double: 8,
  "long long": 8,
  void: 1,
};

/** Taille connue d'un type écrit à la main ; `null` si elle dépend du service (struct, typedef…). */
export function knownTypeSize(type: string): number | null {
  const text = type.trim();
  let count = 1;
  let base = text;
  for (const match of text.matchAll(/\[(\d+)\]/g)) count *= Number(match[1]);
  base = text.replace(/\[\d+\]/g, "").trim();
  if (/\*\s*$/.test(base)) return 8 * count;
  base = base.replace(/^(unsigned|signed|const)\s+/, "").trim();
  const sized = /^u?int(8|16|32|64)_t$/.exec(base) ?? /^undefined(\d+)$/.exec(base);
  if (sized) return (base.startsWith("undefined") ? Number(sized[1]) : Number(sized[1]) / 8) * count;
  if (base === "undefined") return count;
  const primitive = PRIMITIVE_SIZES[base];
  return primitive === undefined ? null : primitive * count;
}

/** Avancement des noms : champs nommés (hors remplissage, hors `field_*` et types `undefined*`) / champs. */
export function structProgress(rows: Array<Pick<StructRow, "name" | "type" | "padding">>): {
  named: number;
  total: number;
  left: number;
  percent: number;
} {
  const fields = rows.filter((row) => !row.padding);
  const named = fields.filter((row) => row.name.trim() !== "" && !/^field_/.test(row.name) && !/^undefined/.test(row.type)).length;
  const total = fields.length;
  return { named, total, left: total - named, percent: total === 0 ? 0 : Math.round((named / total) * 100) };
}

function hex(value: number): string {
  return `0x${value.toString(16)}`;
}

/** `uint8_t[16]` + `buf` → `uint8_t buf[16]` ; `char *` + `name` → `char * name`. */
function declarator(type: string, name: string): string {
  const match = /^(.*?)((?:\s*\[\d+\])+)\s*$/.exec(type.trim());
  return match ? `${match[1]!.trim()} ${name}${match[2]!.replace(/\s+/g, "")}` : `${type.trim()} ${name}`;
}

/** Déclaration C d'un struct depuis les lignes du tableau (un remplissage devient `undefined1 <nom>[N];`). */
export function generateStructDeclaration(name: string, rows: StructRow[]): string {
  const lines = rows.map((row) => {
    const comment = row.comment.trim().replace(/\s+/g, " ").replace(/\*\//g, "* /");
    const tail = comment ? ` /* ${comment} */` : "";
    if (row.padding) {
      const label = row.name.trim() || `pad_${hex(row.offset)}`;
      return `  undefined1 ${label}[${row.size}];${tail}`;
    }
    return `  ${declarator(row.type, row.name.trim() || `field_${hex(row.offset)}`)};${tail}`;
  });
  return [`struct ${name} {`, ...lines, "};"].join("\n");
}

function withOffsets(rows: EditableRow[]): EditableRow[] {
  let offset = 0;
  return rows.map((row) => {
    const next = { ...row, offset };
    offset += row.size;
    return next;
  });
}

let rowCounter = 0;
function rowFromMember(member: GhidraMember): EditableRow {
  return {
    id: ++rowCounter,
    name: member.padding ? "" : member.name,
    type: member.type,
    comment: member.comment ?? "",
    padding: member.padding,
    size: member.size,
    offset: member.offset,
  };
}

function describeError(cause: unknown): string {
  if (cause instanceof GhidraTypesError) {
    if (cause.line !== undefined && cause.column !== undefined) return `Line ${cause.line}, col ${cause.column}: ${cause.message}`;
    return cause.message;
  }
  return cause instanceof Error ? cause.message : "Request failed";
}

function sizeLabel(size: number): string {
  return `${hex(size)} (${size} ${size === 1 ? "byte" : "bytes"})`;
}

type Mode = "table" | "c";
type Column = "type" | "name" | "comment";

const CELL_CLASS =
  "h-[24px] w-full rounded-sm border border-transparent bg-transparent px-1.5 font-mono text-[calc(11.5px*var(--uv-ui-scale))] focus:border-horizon-glow focus:bg-well focus:outline-none";
const ROW_BUTTON_CLASS =
  "h-[20px] w-[20px] rounded-sm text-[calc(11px*var(--uv-ui-scale))] text-t2 hover:bg-elevated hover:text-t1 disabled:cursor-default disabled:hover:bg-transparent";
const SECONDARY_BUTTON_CLASS =
  "h-[26px] rounded-md border border-border bg-elevated px-2.5 text-[calc(12px*var(--uv-ui-scale))] font-medium text-t1 hover:border-horizon-glow disabled:opacity-50";

export function StructEditorDialog({ path, onClose, onChanged }: StructEditorDialogProps): ReactElement {
  const creating = path === null;
  const [detail, setDetail] = useState<GhidraTypeDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [rows, setRows] = useState<EditableRow[]>([]);
  const [name, setName] = useState(NEW_NAME);
  const [mode, setMode] = useState<Mode>("table");
  const [cText, setCText] = useState("");
  const [cDirty, setCDirty] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const pendingFocus = useRef<{ id: number; column: Column } | null>(null);
  const tableRef = useRef<HTMLTableElement | null>(null);

  const kind = creating ? "struct" : (detail?.kind ?? "struct");
  const isStruct = kind === "struct";
  const typeName = creating ? name : (detail?.name ?? path.split("/").pop() ?? "");

  // Chargement du type (rien à charger pour une création).
  useEffect(() => {
    if (path === null) {
      setDetail(null);
      setRows([]);
      setName(NEW_NAME);
      setMode("table");
      setCText("");
      setCDirty(false);
      return;
    }
    const controller = new AbortController();
    setLoadError(null);
    ghidraTypes
      .get(path, controller.signal)
      .then((loaded) => {
        setDetail(loaded);
        setRows(withOffsets(loaded.members.map(rowFromMember)));
        setCText(loaded.cDeclaration);
        setCDirty(false);
        setMode(loaded.kind === "struct" ? "table" : "c");
      })
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return;
        setLoadError(describeError(cause));
      });
    return () => controller.abort();
  }, [path]);

  // Après un déplacement, le focus suit la ligne (le déplacement DOM peut le faire perdre).
  useLayoutEffect(() => {
    const target = pendingFocus.current;
    if (!target) return;
    pendingFocus.current = null;
    tableRef.current?.querySelector<HTMLElement>(`[data-row-id="${target.id}"] [data-cell="${target.column}"]`)?.focus();
  }, [rows]);

  const progress = useMemo(() => structProgress(rows), [rows]);
  const totalSize = rows.reduce((sum, row) => sum + row.size, 0);

  const update = useCallback((updater: (current: EditableRow[]) => EditableRow[]) => {
    setRows((current) => withOffsets(updater(current)));
    setCDirty(false);
  }, []);

  function patchRow(id: number, patch: Partial<EditableRow>) {
    update((current) =>
      current.map((row) => {
        if (row.id !== id) return row;
        const next = { ...row, ...patch };
        if (patch.type !== undefined && !row.padding) {
          const size = knownTypeSize(patch.type);
          if (size !== null) next.size = size;
        }
        return next;
      }),
    );
  }

  function addField() {
    update((current) => {
      const offset = current.reduce((sum, row) => sum + row.size, 0);
      return [
        ...current,
        { id: ++rowCounter, name: `field_${hex(offset)}`, type: "undefined4", comment: "", padding: false, size: 4, offset },
      ];
    });
  }

  function addPadding() {
    update((current) => [...current, { id: ++rowCounter, name: "", type: "undefined1", comment: "", padding: true, size: 4, offset: 0 }]);
  }

  function removeRow(id: number) {
    update((current) => current.filter((row) => row.id !== id));
  }

  function moveRow(id: number, delta: -1 | 1, column: Column | null = null) {
    update((current) => {
      const index = current.findIndex((row) => row.id === id);
      const target = index + delta;
      if (index < 0 || target < 0 || target >= current.length) return current;
      const next = current.slice();
      [next[index], next[target]] = [next[target]!, next[index]!];
      return next;
    });
    if (column) pendingFocus.current = { id, column };
  }

  function focusNeighbour(from: HTMLElement, backwards: boolean): boolean {
    const cells = Array.from(tableRef.current?.querySelectorAll<HTMLElement>("[data-cell]") ?? []);
    const next = cells[cells.indexOf(from) + (backwards ? -1 : 1)];
    if (!next) return false;
    next.focus();
    return true;
  }

  function onCellKeyDown(event: ReactKeyboardEvent<HTMLElement>, row: EditableRow, column: Column) {
    if (event.key === "Tab" && !event.altKey && !event.ctrlKey && !event.metaKey) {
      if (focusNeighbour(event.currentTarget, event.shiftKey)) {
        event.preventDefault();
        event.stopPropagation();
      }
      return;
    }
    if (event.altKey && (event.key === "ArrowUp" || event.key === "ArrowDown")) {
      event.preventDefault();
      moveRow(row.id, event.key === "ArrowUp" ? -1 : 1, column);
    }
  }

  /** Les touches du dialogue ne remontent jamais au clavier du C/ASM (n, y, x… ne doivent rien déclencher). */
  function onDialogKeyDown(event: ReactKeyboardEvent<HTMLElement>) {
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
      return;
    }
    const target = event.target as HTMLElement;
    const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName);
    if (typing || event.ctrlKey || event.metaKey || event.altKey || mode !== "table" || !isStruct) return;
    if (event.key.toLowerCase() === "p") {
      event.preventDefault();
      addPadding();
    } else if (event.key === "+") {
      event.preventDefault();
      addField();
    }
  }

  function currentName(): string {
    return creating ? name.trim() : typeName;
  }

  /** Bascule de C vers Table : relit les champs de la déclaration éditée (aperçu `dryRun`, rien n'est écrit). */
  async function switchMode(next: Mode) {
    if (next === mode) return;
    setError(null);
    if (next === "c") {
      if (isStruct) setCText(generateStructDeclaration(currentName() || NEW_NAME, rows));
      setMode("c");
      return;
    }
    if (!cDirty) {
      setMode("table");
      return;
    }
    try {
      const preview = await ghidraTypes.parseHeader({ source: cText }, true);
      const parsed = preview.types[0];
      if (!parsed || parsed.kind !== "struct") throw new Error("The declaration is not a struct");
      setRows(withOffsets(parsed.members.map(rowFromMember)));
      if (creating) setName(parsed.name);
      setCDirty(false);
      setMode("table");
    } catch (cause) {
      setError(describeError(cause));
    }
  }

  async function save() {
    setError(null);
    let declaration = cText;
    if (mode === "table" && isStruct) {
      if (!IDENTIFIER.test(currentName())) {
        setError("The struct name must be a C identifier");
        return;
      }
      declaration = generateStructDeclaration(currentName(), rows);
    }
    setSaving(true);
    try {
      const options = creating ? { replace: true } : { replace: true, category: detail?.category ?? "/" };
      const result = await ghidraTypes.define(declaration, options);
      const written = result.types.map((entry) => entry.path);
      notifyTypesChanged({ paths: written.length > 0 ? written : path ? [path] : [] });
      onChanged?.();
      onClose();
    } catch (cause) {
      setError(describeError(cause));
    } finally {
      setSaving(false);
    }
  }

  const title = creating ? "New struct" : `Edit ${kind} ${typeName}`;
  const showTable = isStruct && mode === "table";
  const disabled = saving || (!creating && detail === null);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      data-editor-modal
      data-struct-editor
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onKeyDown={onDialogKeyDown}
        className={`${CARD_CLASS} max-h-full w-full max-w-[720px]`}
      >
        <div className={CARD_HEAD_CLASS}>
          <div className="flex min-w-0 items-center gap-2">
            <span className="rounded-sm border border-border bg-elevated px-[5px] py-[1px] font-mono text-[calc(9.5px*var(--uv-ui-scale))] text-token-type">
              {kind}
            </span>
            {creating ? (
              <input
                aria-label="Struct name"
                value={name}
                spellCheck={false}
                autoComplete="off"
                autoFocus
                onChange={(event) => setName(event.target.value)}
                className={`h-[24px] w-[200px] rounded-md border bg-well px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:outline-none ${fieldBorder(null)}`}
              />
            ) : (
              <span className={`${CARD_TITLE_CLASS} truncate font-mono`}>{typeName}</span>
            )}
            {isStruct ? (
              <span className="shrink-0 font-mono text-[calc(10.5px*var(--uv-ui-scale))] text-t3">{sizeLabel(totalSize)}</span>
            ) : detail?.size !== undefined ? (
              <span className="shrink-0 font-mono text-[calc(10.5px*var(--uv-ui-scale))] text-t3">{sizeLabel(detail.size)}</span>
            ) : null}
          </div>
          {isStruct ? (
            <Segmented
              label="Struct view"
              size="sm"
              segments={[
                { id: "c", label: "C View", pressed: mode === "c", onClick: () => void switchMode("c") },
                { id: "table", label: "Table View", pressed: mode === "table", onClick: () => void switchMode("table") },
              ]}
            />
          ) : null}
        </div>

        <div className={`${CARD_BODY_CLASS} min-h-0 overflow-y-auto`}>
          {loadError ? (
            <p
              role="alert"
              className="rounded-md border border-danger-line bg-danger-tint/15 px-2 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] text-danger"
            >
              {loadError}
            </p>
          ) : !creating && detail === null ? (
            <p className="px-1 py-3 text-[calc(11.5px*var(--uv-ui-scale))] text-t3">Loading…</p>
          ) : null}

          {showTable && (creating || detail !== null) ? (
            <>
              <div className="flex items-center gap-2">
                <div
                  role="progressbar"
                  aria-label="Named fields"
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-valuenow={progress.percent}
                  className="h-[5px] flex-1 overflow-hidden rounded-full bg-well"
                >
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${progress.percent}%`,
                      background: "linear-gradient(90deg, var(--color-uv-solid), var(--color-mint))",
                    }}
                  />
                </div>
                <span className="font-mono text-[calc(10.5px*var(--uv-ui-scale))] text-t3">
                  {`${progress.named} / ${progress.total} named · ${progress.left} undefined left`}
                </span>
              </div>
              <table ref={tableRef} className="w-full border-collapse text-left">
                <thead>
                  <tr className="text-[calc(10px*var(--uv-ui-scale))] uppercase tracking-wide text-t3">
                    <th scope="col" className="w-[64px] px-1.5 py-1 font-medium">
                      Offset
                    </th>
                    <th scope="col" className="w-[30%] px-1.5 py-1 font-medium">
                      Type
                    </th>
                    <th scope="col" className="w-[26%] px-1.5 py-1 font-medium">
                      Name
                    </th>
                    <th scope="col" className="px-1.5 py-1 font-medium">
                      Comment
                    </th>
                    <th scope="col" className="w-[76px] px-1.5 py-1">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row, index) => {
                    const unnamed = !row.padding && (row.name === "" || /^field_/.test(row.name));
                    return (
                      <tr
                        key={row.id}
                        data-row-id={row.id}
                        className={`group border-t border-border/60 hover:bg-elevated/60 ${row.padding ? "italic opacity-55" : ""}`}
                      >
                        <td className="px-1.5 py-[3px] font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t3">{hex(row.offset)}</td>
                        <td className="px-0.5 py-[3px]">
                          {row.padding ? (
                            <span className="flex items-center gap-1 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t2">
                              <span>undefined1 ×</span>
                              <input autoComplete="off"
                                type="number"
                                min={1}
                                aria-label="Padding size"
                                data-cell="type"
                                value={row.size}
                                onChange={(event) => patchRow(row.id, { size: Math.max(1, Math.floor(Number(event.target.value) || 1)) })}
                                onKeyDown={(event) => onCellKeyDown(event, row, "type")}
                                className={`${CELL_CLASS} w-[64px] text-t1`}
                              />
                            </span>
                          ) : (
                            <input
                              aria-label="Type"
                              data-cell="type"
                              value={row.type}
                              spellCheck={false}
                              autoComplete="off"
                              onChange={(event) => patchRow(row.id, { type: event.target.value })}
                              onKeyDown={(event) => onCellKeyDown(event, row, "type")}
                              className={`${CELL_CLASS} ${/^undefined/.test(row.type) ? "text-amber" : "text-token-type"}`}
                            />
                          )}
                        </td>
                        <td className="px-0.5 py-[3px]">
                          <input
                            aria-label="Name"
                            data-cell="name"
                            value={row.name}
                            placeholder={row.padding ? "" : `field_${hex(row.offset)}`}
                            spellCheck={false}
                            autoComplete="off"
                            onChange={(event) => patchRow(row.id, { name: event.target.value })}
                            onKeyDown={(event) => onCellKeyDown(event, row, "name")}
                            className={`${CELL_CLASS} ${unnamed ? "text-amber" : "text-t1"}`}
                          />
                        </td>
                        <td className="px-0.5 py-[3px]">
                          <input
                            aria-label="Comment"
                            data-cell="comment"
                            value={row.comment}
                            spellCheck={false}
                            autoComplete="off"
                            onChange={(event) => patchRow(row.id, { comment: event.target.value })}
                            onKeyDown={(event) => onCellKeyDown(event, row, "comment")}
                            className={`${CELL_CLASS} text-t2`}
                          />
                        </td>
                        <td className="px-1 py-[3px]">
                          <span className="flex justify-end gap-0.5 opacity-35 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100">
                            <button
                              type="button"
                              aria-label="Move up"
                              title="Move up (Alt+↑)"
                              disabled={index === 0}
                              onClick={() => moveRow(row.id, -1)}
                              className={ROW_BUTTON_CLASS}
                            >
                              ↑
                            </button>
                            <button
                              type="button"
                              aria-label="Move down"
                              title="Move down (Alt+↓)"
                              disabled={index === rows.length - 1}
                              onClick={() => moveRow(row.id, 1)}
                              className={ROW_BUTTON_CLASS}
                            >
                              ↓
                            </button>
                            <button
                              type="button"
                              aria-label="Delete"
                              title="Delete"
                              onClick={() => removeRow(row.id)}
                              className={`${ROW_BUTTON_CLASS} hover:text-danger`}
                            >
                              ×
                            </button>
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {rows.length === 0 ? (
                <p className="px-1 py-4 text-center text-[calc(11.5px*var(--uv-ui-scale))] text-t3">
                  Empty struct — No fields yet. Press + or P for padding.
                </p>
              ) : null}
            </>
          ) : null}

          {!showTable && (creating || detail !== null) ? (
            <textarea
              aria-label="Type declaration"
              autoComplete="off"
              spellCheck={false}
              rows={12}
              value={cText}
              disabled={saving}
              placeholder="struct S { int a; char *b; };"
              onChange={(event) => {
                setCText(event.target.value);
                setCDirty(true);
              }}
              onKeyDown={(event) => {
                if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
                  event.preventDefault();
                  void save();
                }
              }}
              aria-invalid={error ? true : undefined}
              className={`w-full resize-y rounded-md border bg-well px-2.5 py-1.5 font-mono text-[calc(12px*var(--uv-ui-scale))] leading-[1.45] text-t1 focus:outline-none ${fieldBorder(error)}`}
            />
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
            {showTable ? (
              <>
                <button type="button" onClick={addField} className={`${SAVE_CLASS} h-[26px]`}>
                  + Add field
                </button>
                <button type="button" onClick={addPadding} className={SECONDARY_BUTTON_CLASS}>
                  + Padding
                </button>
              </>
            ) : null}
            <span className="ml-auto flex items-center gap-1.5">
              <span className="mr-1 inline-flex items-center gap-1 text-[calc(11px*var(--uv-ui-scale))] text-t3">
                {showTable ? <KeyCap>Alt+↑↓</KeyCap> : <KeyCap>Ctrl+Enter</KeyCap>}
                <span>{showTable ? "move" : "save"}</span>
                <KeyCap>Esc</KeyCap>
              </span>
              <button type="button" onClick={onClose} className={CANCEL_CLASS}>
                Cancel
              </button>
              <button type="button" disabled={disabled} onClick={() => void save()} className={SAVE_CLASS}>
                {saving ? "Saving…" : "Save"}
              </button>
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
