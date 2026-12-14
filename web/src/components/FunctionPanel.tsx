/**
 * Panneau « Function » (G7, `docs/CONTRACT-function-attrs.md`) : signature, convention d'appel, drapeaux
 * (noreturn, inline, varargs) et frame de pile éditable de la fonction courante. Ghidra uniquement.
 *
 * Même mécanique d'hébergement que `StructEditorDialog` (dialogue modal, Échap ferme). Chaque écriture
 * réussie appelle `notifyFunctionChanged()` (le C est rechargé par `Workspace`) puis relit attributs et
 * frame ; undo / redo = le journal global, ce panneau n'a pas de bouton propre.
 */
import { useCallback, useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactElement } from "react";
import {
  functionEntryOf,
  ghidraFunction,
  notifyFunctionChanged,
  type FrameBody,
  type FrameVariable,
  type FunctionAttributeAction,
  type GhidraFunctionInfo,
} from "../api/ghidra-function";
import type { CapabilityGate } from "../lib/capabilities";
import { CANCEL_CLASS, CARD_BODY_CLASS, CARD_CLASS, CARD_HEAD_CLASS, CARD_TITLE_CLASS, KeyCap, SAVE_CLASS } from "./InlineEditor";
import { Segmented } from "./Segmented";

export interface FunctionPanelProps {
  /** Cible ou identifiant de la fonction : `/function/0x406920:ram` ou `0x406920`. */
  functionId: string;
  /** Nom affiché avant la lecture des attributs. */
  functionName?: string;
  capabilities: CapabilityGate;
  /** Change quand le C est rechargé (undo / redo, menu contextuel) : le panneau relit alors ses données. */
  refreshKey?: string | number;
  onClose(): void;
  /** « Edit signature… » : ouvre l'éditeur de signature existant (le panneau se ferme). */
  onEditSignature?(): void;
  /** Appelé après chaque écriture réussie (en plus de `notifyFunctionChanged`). */
  onChanged?(): void;
}

/** Cible `/function/0x…` d'un identifiant (`/function/…` tel quel, sinon l'adresse en préfixe). */
export function functionTargetOf(functionId: string): string {
  if (functionId.startsWith("/function/")) return functionId;
  const entry = functionEntryOf(functionId) ?? /0x[0-9a-fA-F]+/.exec(functionId)?.[0] ?? functionId;
  return `/function/${entry}`;
}

function describeError(cause: unknown): string {
  return cause instanceof Error ? cause.message : "Request failed";
}

/** `-16` → `-0x10`, `8` → `0x8`. */
export function formatOffset(offset: number): string {
  return offset < 0 ? `-0x${(-offset).toString(16)}` : `0x${offset.toString(16)}`;
}

/** Offset tapé (`-0x10`, `0x8`, `12`) → entier, ou `null`. */
export function parseOffset(text: string): number | null {
  const match = /^([+-]?)(0x[0-9a-f]+|[0-9]+)$/i.exec(text.trim());
  if (!match) return null;
  const value = Number(match[2]);
  if (!Number.isSafeInteger(value)) return null;
  return match[1] === "-" ? -value : value;
}

const FIELD_CLASS =
  "h-[26px] rounded-md border border-border bg-well px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:border-horizon-glow focus:outline-none disabled:opacity-50";
const CELL_CLASS =
  "h-[24px] w-full rounded-sm border border-transparent bg-transparent px-1.5 font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t1 focus:border-horizon-glow focus:bg-well focus:outline-none disabled:opacity-60";
const ROW_BUTTON_CLASS =
  "h-[20px] w-[20px] rounded-sm text-[calc(11px*var(--uv-ui-scale))] text-t2 hover:bg-elevated hover:text-t1 disabled:cursor-default disabled:opacity-50 disabled:hover:bg-transparent";
const LABEL_CLASS = "text-[calc(10px*var(--uv-ui-scale))] font-medium uppercase tracking-wide text-t3";

type Draft = { offset: number; column: "name" | "type"; value: string };

export function FunctionPanel({
  functionId,
  functionName,
  capabilities,
  refreshKey,
  onClose,
  onEditSignature,
  onChanged,
}: FunctionPanelProps): ReactElement {
  const target = functionTargetOf(functionId);
  const entry = functionEntryOf(target) ?? target;
  const [info, setInfo] = useState<GhidraFunctionInfo | null>(null);
  const [frame, setFrame] = useState<FrameBody | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [adding, setAdding] = useState({ offset: "", name: "", type: "" });
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const alive = useRef(true);

  const canFrame = capabilities.can("function", "frame");
  const canEditFrame = capabilities.can("function", "edit-frame");
  const canCc = capabilities.can("function", "set-cc");

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const [nextInfo, nextFrame] = await Promise.all([
          ghidraFunction.attributes(entry, signal),
          canFrame ? ghidraFunction.frame(entry, signal) : Promise.resolve(null),
        ]);
        if (signal?.aborted || !alive.current) return;
        setInfo(nextInfo);
        setFrame(nextFrame);
        setLoadError(null);
      } catch (cause) {
        if (signal?.aborted || !alive.current) return;
        setLoadError(describeError(cause));
      }
    },
    [entry, canFrame],
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load, refreshKey]);

  useEffect(() => {
    dialogRef.current?.focus();
  }, []);

  /** Une écriture : erreurs du service dans la zone d'erreur, sans fermer ; succès → évènement + relecture. */
  const write = useCallback(
    async (action: () => Promise<unknown>): Promise<boolean> => {
      setError(null);
      setBusy(true);
      try {
        await action();
        notifyFunctionChanged();
        onChanged?.();
        await load();
        return true;
      } catch (cause) {
        if (alive.current) setError(describeError(cause));
        return false;
      } finally {
        if (alive.current) setBusy(false);
      }
    },
    [load, onChanged],
  );

  const setAttribute = (action: FunctionAttributeAction, value: string) =>
    write(() => ghidraFunction.set(action, target, value));

  const flag = (label: string, current: boolean, canOn: boolean, canOff: boolean, set: (on: boolean) => void) => (
    <div className="flex items-center justify-between gap-3">
      <span className="text-[calc(12px*var(--uv-ui-scale))] text-t1">{label}</span>
      <Segmented
        label={label}
        size="sm"
        segments={[
          { id: "off", label: "Off", pressed: !current, onClick: () => { if (current && canOff && !busy) set(false); } },
          { id: "on", label: "On", pressed: current, onClick: () => { if (!current && canOn && !busy) set(true); } },
        ]}
      />
    </div>
  );

  const commitDraft = (variable: FrameVariable, column: "name" | "type") => {
    if (!draft || draft.offset !== variable.offset || draft.column !== column) return;
    const value = draft.value.trim();
    setDraft(null);
    if (value === variable[column]) return;
    if (value.length === 0) {
      setError(column === "name" ? "The variable name cannot be empty" : "The variable type cannot be empty");
      return;
    }
    void write(() =>
      ghidraFunction.frameEdit(entry, {
        action: column === "name" ? "rename" : "retype",
        offset: variable.offset,
        [column]: value,
      }),
    );
  };

  const cell = (variable: FrameVariable, column: "name" | "type") => {
    const editing = draft?.offset === variable.offset && draft.column === column;
    return (
      <input
        aria-label={`${column === "name" ? "Name" : "Type"} at ${formatOffset(variable.offset)}`}
        value={editing ? draft!.value : variable[column]}
        disabled={!canEditFrame || busy}
        autoComplete="off"
        spellCheck={false}
        onChange={(event) => setDraft({ offset: variable.offset, column, value: event.target.value })}
        onKeyDown={(event) => {
          if (event.key === "Enter") {
            event.preventDefault();
            event.stopPropagation();
            commitDraft(variable, column);
          } else if (event.key === "Escape") {
            event.preventDefault();
            event.stopPropagation();
            setDraft(null);
            dialogRef.current?.focus();
          }
        }}
        onBlur={() => {
          if (editing) setDraft(null);
        }}
        className={CELL_CLASS}
      />
    );
  };

  const addVariable = () => {
    const offset = parseOffset(adding.offset);
    if (offset === null) {
      setError("The offset must be a number, e.g. -0x10 or 8");
      return;
    }
    const name = adding.name.trim();
    const type = adding.type.trim();
    if (!name || !type) {
      setError("A new variable needs a name and a type");
      return;
    }
    void write(() => ghidraFunction.frameEdit(entry, { action: "create", offset, name, type })).then((ok) => {
      if (ok && alive.current) setAdding({ offset: "", name: "", type: "" });
    });
  };

  const onDialogKeyDown = (event: ReactKeyboardEvent<HTMLElement>) => {
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    }
  };

  const title = `Function ${info?.name ?? functionName ?? entry}`;
  const signature = info?.signature ?? "";
  const conventions = info ? (info.callingConventions.includes(info.callingConvention) ? info.callingConventions : [info.callingConvention, ...info.callingConventions]) : [];
  const variables = frame?.variables ?? [];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
      data-editor-modal
      data-function-panel
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onKeyDown={onDialogKeyDown}
        className={`${CARD_CLASS} max-h-full w-full max-w-[720px] focus:outline-none`}
      >
        <div className={CARD_HEAD_CLASS}>
          <span className={`${CARD_TITLE_CLASS} truncate font-mono`}>{title}</span>
          {info?.isThunk ? (
            <span className="rounded-sm border border-border bg-elevated px-[5px] py-[1px] font-mono text-[calc(9.5px*var(--uv-ui-scale))] text-t2">
              thunk
            </span>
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
          ) : info === null ? (
            <p className="px-1 py-3 text-[calc(11.5px*var(--uv-ui-scale))] text-t3">Loading…</p>
          ) : null}

          {info ? (
            <>
              <section aria-label="Signature" className="flex flex-col gap-1">
                <span className={LABEL_CLASS}>Signature</span>
                <div className="flex items-center gap-2">
                  <code
                    data-function-signature
                    className="min-w-0 flex-1 truncate rounded-md border border-border bg-well px-2 py-[3px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1"
                    title={signature}
                  >
                    {signature}
                  </code>
                  {onEditSignature && capabilities.can("function", "signature") ? (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={onEditSignature}
                      className="h-[26px] shrink-0 rounded-md border border-border bg-elevated px-2.5 text-[calc(12px*var(--uv-ui-scale))] font-medium text-t1 hover:border-horizon-glow disabled:opacity-50"
                    >
                      Edit signature…
                    </button>
                  ) : null}
                </div>
              </section>

              <section aria-label="Attributes" className="flex flex-col gap-2">
                {canCc ? (
                  <label className="flex items-center justify-between gap-3">
                    <span className="text-[calc(12px*var(--uv-ui-scale))] text-t1">Calling convention</span>
                    <select
                      aria-label="Calling convention"
                      value={info.callingConvention}
                      disabled={busy}
                      onChange={(event) => {
                        const next = event.target.value;
                        if (next !== info.callingConvention) void setAttribute("set-cc", next);
                      }}
                      className={`${FIELD_CLASS} min-w-[160px]`}
                    >
                      {conventions.map((name) => (
                        <option key={name} value={name}>
                          {name}
                        </option>
                      ))}
                    </select>
                  </label>
                ) : null}
                {capabilities.can("function", "noreturn") || capabilities.can("function", "clear-noreturn")
                  ? flag(
                      "No return",
                      info.noReturn,
                      capabilities.can("function", "noreturn"),
                      capabilities.can("function", "clear-noreturn"),
                      (on) => void setAttribute(on ? "noreturn" : "clear-noreturn", ""),
                    )
                  : null}
                {capabilities.can("function", "inline")
                  ? flag("Inline", info.inline, true, true, (on) => void setAttribute("inline", String(on)))
                  : null}
                {capabilities.can("function", "varargs")
                  ? flag("Varargs", info.varArgs, true, true, (on) => void setAttribute("varargs", String(on)))
                  : null}
              </section>
            </>
          ) : null}

          {canFrame && frame ? (
            <section aria-label="Stack frame" className="flex flex-col gap-1">
              <div className="flex items-baseline justify-between gap-2">
                <span className={LABEL_CLASS}>Stack frame</span>
                <span className="font-mono text-[calc(10.5px*var(--uv-ui-scale))] text-t3">
                  {`locals ${frame.frame.localSize} · params ${frame.frame.parameterSize} bytes`}
                </span>
              </div>
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="text-[calc(10px*var(--uv-ui-scale))] uppercase tracking-wide text-t3">
                    <th scope="col" className="w-[72px] px-1.5 py-1 font-medium">Offset</th>
                    <th scope="col" className="w-[32%] px-1.5 py-1 font-medium">Name</th>
                    <th scope="col" className="px-1.5 py-1 font-medium">Type</th>
                    <th scope="col" className="w-[48px] px-1.5 py-1 font-medium">Size</th>
                    <th scope="col" className="w-[52px] px-1.5 py-1 font-medium">Kind</th>
                    <th scope="col" className="w-[28px] px-1.5 py-1 font-medium"><span className="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {variables.map((variable) => (
                    <tr key={variable.offset} className="border-t border-border" data-frame-offset={variable.offset}>
                      <td className="px-1.5 py-[2px] font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t3">{formatOffset(variable.offset)}</td>
                      <td className="px-0.5 py-[2px]">{cell(variable, "name")}</td>
                      <td className="px-0.5 py-[2px]">{cell(variable, "type")}</td>
                      <td className="px-1.5 py-[2px] font-mono text-[calc(11.5px*var(--uv-ui-scale))] text-t2">{variable.size}</td>
                      <td className="px-1.5 py-[2px] text-[calc(11.5px*var(--uv-ui-scale))] text-t2">{variable.kind}</td>
                      <td className="px-1 py-[2px]">
                        {canEditFrame ? (
                          <button
                            type="button"
                            aria-label={`Delete ${variable.name}`}
                            title="Delete"
                            disabled={busy}
                            onClick={() => void write(() => ghidraFunction.frameEdit(entry, { action: "delete", offset: variable.offset }))}
                            className={`${ROW_BUTTON_CLASS} hover:text-danger`}
                          >
                            ×
                          </button>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {variables.length === 0 ? (
                <p className="px-1 py-3 text-center text-[calc(11.5px*var(--uv-ui-scale))] text-t3">No stack variables.</p>
              ) : null}
              {canEditFrame ? (
                <form
                  aria-label="Add variable"
                  autoComplete="off"
                  onSubmit={(event) => {
                    event.preventDefault();
                    addVariable();
                  }}
                  className="flex items-center gap-1.5 pt-1"
                >
                  <input
                    aria-label="New variable offset"
                    placeholder="Offset"
                    value={adding.offset}
                    disabled={busy}
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) => setAdding((current) => ({ ...current, offset: event.target.value }))}
                    className={`${FIELD_CLASS} w-[84px]`}
                  />
                  <input
                    aria-label="New variable name"
                    placeholder="Name"
                    value={adding.name}
                    disabled={busy}
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) => setAdding((current) => ({ ...current, name: event.target.value }))}
                    className={`${FIELD_CLASS} min-w-0 flex-1`}
                  />
                  <input
                    aria-label="New variable type"
                    placeholder="Type"
                    value={adding.type}
                    disabled={busy}
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) => setAdding((current) => ({ ...current, type: event.target.value }))}
                    className={`${FIELD_CLASS} min-w-0 flex-1`}
                  />
                  <button type="submit" disabled={busy} className={SAVE_CLASS}>
                    Add variable
                  </button>
                </form>
              ) : null}
            </section>
          ) : null}

          {error ? (
            <p
              role="alert"
              data-function-error
              className="flex items-start gap-1.5 rounded-md border border-danger-line bg-danger-tint/15 px-2 py-1.5 text-[calc(11.5px*var(--uv-ui-scale))] leading-[1.35] text-danger"
            >
              {error}
            </p>
          ) : null}

          <div className="flex items-center justify-end gap-1.5 pt-0.5">
            <span className="mr-1 inline-flex items-center gap-1 text-[calc(11px*var(--uv-ui-scale))] text-t3">
              <KeyCap>Enter</KeyCap>
              <span>save</span>
              <KeyCap>Esc</KeyCap>
            </span>
            <button type="button" onClick={onClose} className={CANCEL_CLASS}>
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
