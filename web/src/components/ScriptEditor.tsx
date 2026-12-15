/**
 * Éditeur de script Java (G12, `design/ultraviolet/scripts/SPEC.md` § 1).
 *
 * Pas de moteur d'édition : une gouttière de numéros de ligne, un calque `<pre class="ptml-tokens">`
 * coloré par `tokenizeJava` (mêmes règles `[data-token="c.*"]` que le C décompilé, aucun nouveau token de
 * couleur) et un champ de saisie (textarea) transparent par-dessus, qui garde la saisie, la sélection et le caret.
 * Calque et textarea partagent police, taille et hauteur de ligne (20 px constants) pour rester alignés.
 * Le conteneur défile ; la gouttière et le code défilent ensemble.
 */
import { useMemo } from "react";
import { tokenizeJava } from "../lib/java-tokens";

interface Props {
  value: string;
  readOnly?: boolean;
  onChange?: (value: string) => void;
  /** Ctrl+S / Cmd+S dans l'éditeur. */
  onSave?: () => void;
  ariaLabel?: string;
}

/** Hauteur de ligne de l'éditeur (SPEC : 20 px, constante). */
export const EDITOR_ROW_PX = 20;

const TEXT_STYLE = {
  fontFamily: 'var(--uv-code-font), ui-monospace, SFMono-Regular, monospace',
  fontSize: "var(--uv-code-size)",
  lineHeight: `${EDITOR_ROW_PX}px`,
  tabSize: 2,
} as const;

export function ScriptEditor({ value, readOnly = false, onChange, onSave, ariaLabel = "Script source" }: Props) {
  const spans = useMemo(() => tokenizeJava(value), [value]);
  const lineCount = useMemo(() => value.split("\n").length, [value]);
  const numbers = useMemo(() => Array.from({ length: lineCount }, (_, index) => index + 1).join("\n"), [lineCount]);

  return (
    <div data-script-editor="" className="relative flex min-h-0 flex-1 overflow-auto bg-well">
      <div
        aria-hidden="true"
        data-editor-gutter=""
        className="shrink-0 select-none whitespace-pre border-r border-glass-white-04 py-2 pl-3 pr-2.5 text-right text-t3"
        style={TEXT_STYLE}
      >
        {numbers}
      </div>
      <div className="relative min-w-max flex-1">
        <pre
          aria-hidden="true"
          data-editor-highlight=""
          className="ptml-tokens pointer-events-none m-0 whitespace-pre px-3 py-2"
          style={TEXT_STYLE}
        >
          {spans.map((span, index) =>
            span.token ? (
              <span key={index} data-token={span.token}>
                {span.text}
              </span>
            ) : (
              span.text
            ),
          )}
          {/* une dernière ligne vide doit occuper sa hauteur dans le calque, comme dans le textarea */}
          {value.endsWith("\n") ? " " : null}
        </pre>
        <textarea
          aria-label={ariaLabel}
          data-editor-input=""
          value={value}
          readOnly={readOnly}
          spellCheck={false}
          autoComplete="off"
          autoCapitalize="off"
          autoCorrect="off"
          wrap="off"
          onChange={(event) => onChange?.(event.target.value)}
          onKeyDown={(event) => {
            if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === "s") {
              event.preventDefault();
              event.stopPropagation();
              if (!readOnly) onSave?.();
            }
          }}
          className={[
            "absolute inset-0 m-0 h-full w-full resize-none overflow-hidden whitespace-pre border-0 bg-transparent px-3 py-2 text-transparent outline-none",
            readOnly ? "cursor-default caret-transparent" : "caret-t1",
          ].join(" ")}
          style={TEXT_STYLE}
        />
      </div>
    </div>
  );
}
