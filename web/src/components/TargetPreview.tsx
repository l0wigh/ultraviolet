/**
 * Bulle d'aperçu d'une cible (hint d'IDA) — présentation seule.
 *
 * Aucune couleur en dur : fond `void-plum`, bordure `glass-white-10`, textes
 * des tokens. Le positionnement vient des coordonnées de la souris.
 */
import type { PreviewLine } from "../lib/preview";

interface Props {
  /** Titre : nom de la cible et son adresse. */
  title: string;
  address: string;
  lines: PreviewLine[];
  /** `true` pendant le chargement d'une cible externe. */
  loading?: boolean;
  x: number;
  y: number;
}

export function TargetPreview({ title, address, lines, loading = false, x, y }: Props) {
  return (
    <div
      data-target-preview
      role="tooltip"
      aria-label="Target preview"
      style={{ left: x, top: y, maxWidth: 520 }}
      className="uv-code pointer-events-none fixed z-40 flex max-h-64 flex-col gap-1 overflow-hidden rounded-lg border border-glass-white-10 bg-void-plum px-3 py-2 font-mono text-[calc(11px*var(--uv-ui-scale))] leading-[16px] text-muted-steel shadow-lg"
    >
      <p className="flex items-baseline gap-2">
        <span className="truncate text-soft-quartz">{title}</span>
        <span className="shrink-0 text-dim-fog">{address}</span>
      </p>
      {loading && lines.length === 0 ? (
        <p className="text-dim-fog">Loading…</p>
      ) : (
        <ul className="flex flex-col">
          {lines.map((line) => (
            <li key={line.address} className="flex gap-2 whitespace-pre">
              <span className="shrink-0 text-dim-fog">{line.address}</span>
              <span className="truncate text-token-literal">{line.text.trim()}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
