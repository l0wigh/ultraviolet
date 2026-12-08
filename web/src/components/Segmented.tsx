/**
 * Sélecteurs segmentés de la barre du haut (vue) et des en-têtes ASM
 * (Linear | CFG) : un groupe de boutons à état `aria-pressed`, un seul actif.
 */
export interface Segment {
  id: string;
  label: string;
  /** Nom accessible quand il diffère du texte visible. */
  ariaLabel?: string;
  title?: string;
  /** `undefined` : pas d'`aria-pressed` (segment qui n'est jamais la vue courante, ex. Debug). */
  pressed?: boolean;
  /** Session en cours : point vert et contour, sans allumer le segment. */
  live?: boolean;
  onClick: () => void;
}

interface Props {
  label: string;
  segments: Segment[];
  /** `sm` pour les en-têtes de vue (11 px), `md` pour la barre du haut. */
  size?: "sm" | "md";
}

import { useRovingTabindex } from "../lib/use-roving-tabindex";

export function Segmented({ label, segments, size = "md" }: Props) {
  const text = size === "sm" ? "text-[calc(11px*var(--uv-ui-scale))]" : "text-[calc(12px*var(--uv-ui-scale))]";
  const roving = useRovingTabindex(
    segments.findIndex((segment) => segment.pressed),
    segments.length,
  );
  return (
    <div
      ref={roving.ref}
      onKeyDown={roving.onKeyDown}
      role="group"
      aria-label={label}
      className="flex shrink-0 items-center gap-[2px] rounded-full border border-glass-white-10 bg-glass-white-04 p-[2px]"
    >
      {segments.map((segment, index) => (
        <button
          key={segment.id}
          type="button"
          {...roving.itemProps(index)}
          onClick={segment.onClick}
          aria-pressed={segment.pressed}
          aria-label={segment.ariaLabel}
          title={segment.title}
          data-live={segment.live ? "" : undefined}
          className={[
            "rounded-full px-3 py-[3px] transition",
            text,
            segment.pressed
              ? "bg-ultraviolet-core/30 text-soft-quartz halo-active"
              : "text-ash-lilac hover:text-soft-quartz",
            segment.live ? "border border-emu-pc/60 text-emu-pc" : "",
          ].join(" ")}
        >
          {segment.live ? <span aria-hidden="true" className="mr-1 inline-block h-[6px] w-[6px] rounded-full bg-emu-pc align-middle" /> : null}
          {segment.label}
        </button>
      ))}
    </div>
  );
}
