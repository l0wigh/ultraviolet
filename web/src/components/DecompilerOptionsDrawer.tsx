/**
 * Tiroir « Decompiler options » de l'îlot `Decompiled C` (G8, projet Ghidra).
 *
 * Replié par défaut (le bouton `DecompilerOptionsToggle` de l'en-tête le bascule). Les réglages
 * sont lus à l'ouverture (`GET /api/uv/decompiler/options`) ; une modification reste un brouillon
 * jusqu'à `Apply` (`PUT`, qui invalide le C du projet) : la mention ambre prévient que la fonction
 * sera décompilée de nouveau. Après `Apply`, `notifyDecompilerChanged` fait recharger le C.
 */
import { useEffect, useMemo, useState } from "react";
import {
  GhidraDecompilerError,
  SIMPLIFICATIONS,
  ghidraDecompiler,
  notifyDecompilerChanged,
  type CommentStyle,
  type DecompilerOptions,
  type DecompilerOptionsBody,
  type Simplification,
} from "../api/ghidra-decompiler";
import { CANCEL_CLASS, SAVE_CLASS } from "./InlineEditor";
import { Segmented } from "./Segmented";

/** Même gabarit que le `SECONDARY_CLASS` de `InlineRefPopover`, sans fond propre (l'état actif en pose un). */
const BUTTON_BASE =
  "h-[26px] rounded-md border px-2.5 text-[calc(11.5px*var(--uv-ui-scale))] font-medium transition disabled:opacity-50";
const BUTTON_IDLE = "border-border bg-elevated text-t2 hover:border-border-top hover:text-t1";
/** Actif : contour `horizon-glow` ; teinte violette pâle (la même 12 % que les autres boutons actifs en thème clair). */
const BUTTON_ACTIVE = "border-horizon-glow bg-ultraviolet-core/12 text-t1";
const SECONDARY_CLASS = `${BUTTON_BASE} ${BUTTON_IDLE}`;
const FIELD_CLASS =
  "h-[26px] rounded-md border bg-well px-2 font-mono text-[calc(12px*var(--uv-ui-scale))] text-t1 focus:outline-none";
const LABEL_CLASS = "text-[calc(12px*var(--uv-ui-scale))] text-t2";
const CHECKBOX_CLASS = "h-3 w-3 accent-[var(--color-uv-solid)]";

const BOOLEANS: ReadonlyArray<{ key: "showCasts" | "eliminateUnreachable" | "respectReadonly"; label: string }> = [
  { key: "showCasts", label: "Show casts" },
  { key: "eliminateUnreachable", label: "Eliminate unreachable" },
  { key: "respectReadonly", label: "Respect readonly" },
];

/** Bouton de l'en-tête de l'îlot : bascule le tiroir. */
export function DecompilerOptionsToggle({ open, onToggle }: { open: boolean; onToggle: () => void }) {
  return (
    <button
      type="button"
      aria-pressed={open}
      aria-expanded={open}
      onClick={onToggle}
      className={`${BUTTON_BASE} ${open ? BUTTON_ACTIVE : BUTTON_IDLE}`}
    >
      Decompiler options
    </button>
  );
}

function sameOptions(a: DecompilerOptions, b: DecompilerOptions): boolean {
  return (
    a.simplification === b.simplification &&
    a.showCasts === b.showCasts &&
    a.eliminateUnreachable === b.eliminateUnreachable &&
    a.respectReadonly === b.respectReadonly &&
    a.maxInstructions === b.maxInstructions &&
    a.commentStyle === b.commentStyle
  );
}

/** Réglages qui diffèrent de `base` (corps du `PUT`, `Partial<Options>`). */
function changedFields(draft: DecompilerOptions, base: DecompilerOptions): Partial<DecompilerOptions> {
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(draft) as Array<keyof DecompilerOptions>) {
    if (draft[key] !== base[key]) out[key] = draft[key];
  }
  return out as Partial<DecompilerOptions>;
}

/** Texte du champ `Max instructions` : entier dans les limites du service, sinon `null`. */
function parseMax(text: string, limits: DecompilerOptionsBody["limits"]["maxInstructions"]): number | null {
  if (!/^\d+$/.test(text.trim())) return null;
  const value = Number(text.trim());
  return Number.isSafeInteger(value) && value >= limits.min && value <= limits.max ? value : null;
}

export interface DecompilerOptionsDrawerProps {
  /** Appelé une fois les options appliquées (le C est rechargé par `notifyDecompilerChanged`). */
  onApplied?: () => void;
}

export function DecompilerOptionsDrawer({ onApplied }: DecompilerOptionsDrawerProps) {
  const [body, setBody] = useState<DecompilerOptionsBody | null>(null);
  const [draft, setDraft] = useState<DecompilerOptions | null>(null);
  const [maxText, setMaxText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [applied, setApplied] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    ghidraDecompiler
      .options(controller.signal)
      .then((payload) => {
        if (controller.signal.aborted) return;
        setBody(payload);
        setDraft(payload.options);
        setMaxText(String(payload.options.maxInstructions));
      })
      .catch((cause: unknown) => {
        if (controller.signal.aborted) return;
        setError(cause instanceof Error ? cause.message : String(cause));
      });
    return () => controller.abort();
  }, []);

  const limits = body?.limits.maxInstructions ?? { min: 1, max: 10_000_000 };
  const maxValue = parseMax(maxText, limits);
  // un champ en cours de saisie (même invalide) compte comme une modification
  const modified = useMemo(
    () => (body && draft ? !sameOptions(body.options, draft) || maxText.trim() !== String(body.options.maxInstructions) : false),
    [body, draft, maxText],
  );
  const differsFromDefaults = useMemo(() => (body ? !sameOptions(body.options, body.defaults) : false), [body]);

  if (!body || !draft) {
    return (
      <div role="region" aria-label="Decompiler options" className="shrink-0 border-b border-border bg-well px-3.5 py-2.5">
        {error ? (
          <p role="alert" className="text-[calc(11.5px*var(--uv-ui-scale))] text-danger">
            {error}
          </p>
        ) : (
          <p className="text-[calc(11.5px*var(--uv-ui-scale))] text-t3">Loading…</p>
        )}
      </div>
    );
  }

  const edit = (patch: Partial<DecompilerOptions>) => {
    setDraft({ ...draft, ...patch });
    setApplied(false);
    setError(null);
  };

  const cancel = () => {
    setDraft(body.options);
    setMaxText(String(body.options.maxInstructions));
    setError(null);
  };

  const reset = () => {
    setDraft(body.defaults);
    setMaxText(String(body.defaults.maxInstructions));
    setApplied(false);
    setError(null);
  };

  const apply = async () => {
    if (maxValue === null || busy) return;
    setBusy(true);
    setError(null);
    try {
      const next = await ghidraDecompiler.setOptions(changedFields({ ...draft, maxInstructions: maxValue }, body.options));
      setBody(next);
      setDraft(next.options);
      setMaxText(String(next.options.maxInstructions));
      setApplied(true);
      notifyDecompilerChanged();
      onApplied?.();
    } catch (cause) {
      setError(cause instanceof GhidraDecompilerError || cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };

  const maxInvalid = maxValue === null;
  const commentStyles: Array<{ id: CommentStyle; label: string }> = [
    { id: "cpp", label: "C++ //" },
    { id: "c", label: "C /* */" },
  ];

  return (
    <div role="region" aria-label="Decompiler options" className="shrink-0 border-b border-border bg-well px-3.5 py-2.5">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        <label className="flex items-center gap-2">
          <span className={LABEL_CLASS}>Simplification</span>
          <select
            aria-label="Simplification"
            value={draft.simplification}
            onChange={(event) => edit({ simplification: event.target.value as Simplification })}
            className={`${FIELD_CLASS} cursor-pointer border-border focus:border-horizon-glow`}
          >
            {SIMPLIFICATIONS.map((value) => (
              <option key={value} value={value}>
                {value === body.defaults.simplification ? `${value} (default)` : value}
              </option>
            ))}
          </select>
        </label>
        <label className="flex items-center gap-2">
          <span className={LABEL_CLASS}>Max instructions</span>
          <input
            type="number"
            inputMode="numeric"
            aria-label="Max instructions"
            aria-invalid={maxInvalid ? true : undefined}
            min={limits.min}
            max={limits.max}
            value={maxText}
            onChange={(event) => {
              setMaxText(event.target.value);
              const value = parseMax(event.target.value, limits);
              if (value !== null) edit({ maxInstructions: value });
              else setApplied(false);
            }}
            className={`${FIELD_CLASS} w-[96px] ${maxInvalid ? "border-danger-line" : "border-border focus:border-horizon-glow"}`}
          />
        </label>
        <div className="flex items-center gap-2">
          <span className={LABEL_CLASS}>Comment style</span>
          <Segmented
            label="Comment style"
            size="sm"
            segments={commentStyles.map((style) => ({
              id: style.id,
              label: style.label,
              pressed: draft.commentStyle === style.id,
              onClick: () => edit({ commentStyle: style.id }),
            }))}
          />
        </div>
        {BOOLEANS.map((option) => (
          <label key={option.key} className={`flex cursor-pointer items-center gap-2 ${LABEL_CLASS}`}>
            <input
              type="checkbox"
              aria-label={option.label}
              checked={draft[option.key]}
              onChange={(event) => edit({ [option.key]: event.target.checked })}
              className={CHECKBOX_CLASS}
            />
            {option.label}
          </label>
        ))}
      </div>

      {modified || differsFromDefaults || applied || error ? (
        <div className="mt-2.5 flex items-center justify-between gap-3 border-t border-border pt-2.5">
          <div className="min-w-0 text-[calc(11.5px*var(--uv-ui-scale))]">
            {error ? (
              <p role="alert" className="text-danger">
                {error}
              </p>
            ) : null}
            {modified ? (
              <p role="status" className="text-amber">
                Modified — applying options will re-decompile this function.
              </p>
            ) : null}
            {applied && !modified ? (
              <p role="status" className="text-t3">
                Applied — function re-decompiled.
              </p>
            ) : null}
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {modified || differsFromDefaults ? (
              <button type="button" onClick={reset} className={SECONDARY_CLASS}>
                Reset
              </button>
            ) : null}
            {modified ? (
              <>
                <button type="button" onClick={cancel} className={CANCEL_CLASS}>
                  Cancel
                </button>
                <button type="button" onClick={() => void apply()} disabled={busy || maxInvalid} className={SAVE_CLASS}>
                  Apply
                </button>
              </>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}
