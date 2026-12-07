/**
 * Éditeur de signature (T7). Le type de retour n'est pas éditable en rizin :
 * rz-ghidra le déduit du C (étude T7), `afs` ne change que nom + arguments.
 * Le champ retour reste donc désactivé avec une info-bulle explicite.
 */
import type { TypeEntry } from "../api/types";

export interface SignatureEditorProps {
  value: string;
  error?: string | null;
  saving?: boolean;
  disabled?: boolean;
  types?: TypeEntry[];
  /** Moteur : en rizin le retour est verrouillé, en ghidra il est éditable. */
  lockReturn?: boolean;
  onChange: (value: string) => void;
  onSubmit: () => void;
  onCancel: () => void;
}

function splitSignature(value: string): { returnType: string; rest: string } {
  const match = /^(.*?)\s+([A-Za-z_][A-Za-z0-9_]*\s*\(.*\))$/.exec(value.trim());
  if (!match) return { returnType: "int", rest: value.trim() };
  return { returnType: match[1]!, rest: match[2]! };
}

export function SignatureEditor({
  value,
  error = null,
  saving = false,
  disabled = false,
  types = [],
  lockReturn = false,
  onChange,
  onSubmit,
  onCancel,
}: SignatureEditorProps) {
  const { returnType, rest } = splitSignature(value);
  return (
    <form
      data-signature-editor
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit();
      }}
      className="flex w-full flex-col gap-2 rounded-xl border border-horizon-glow/50 bg-night-violet p-3 shadow-lg"
    >
      <label className="text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog" htmlFor="signature-return">
        Return type
      </label>
      <input
        id="signature-return"
        aria-label="Return type (not editable in rizin)"
        value={returnType}
        disabled
        title={
          lockReturn
            ? "rz-ghidra infers the return type from the function body; no rizin command changes it in the C."
            : undefined
        }
        autoComplete="off"
        className="w-full rounded-lg border border-glass-white-10 bg-glass-white-04 px-2 py-[5px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-dim-fog opacity-70"
      />
      <label className="text-[calc(11px*var(--uv-ui-scale))] uppercase tracking-[1px] text-dim-fog" htmlFor="signature-rest">
        Name and parameters
      </label>
      <input
        id="signature-rest"
        aria-label="Function signature"
        value={rest}
        autoFocus
        autoComplete="off"
        spellCheck={false}
        list="uv-signature-types"
        disabled={disabled}
        onChange={(event) => onChange(`${returnType} ${event.target.value}`)}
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
        className="w-full rounded-lg border border-glass-white-10 bg-glass-white-04 px-2 py-[5px] font-mono text-[calc(12px*var(--uv-ui-scale))] text-soft-quartz focus:border-horizon-glow focus:outline-none"
      />
      <datalist id="uv-signature-types">
        {types.map((type) => (
          <option key={type.name} value={type.name} />
        ))}
      </datalist>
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
          {saving ? "Saving…" : "Save signature"}
        </button>
        <button
          type="button"
          onClick={onCancel}
          className="rounded-full border border-glass-white-10 px-3 py-[3px] text-[calc(12px*var(--uv-ui-scale))] text-ash-lilac"
        >
          Cancel
        </button>
      </div>
    </form>
  );
}
