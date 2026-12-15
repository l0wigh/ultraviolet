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
  /** Occupe toute la largeur, segments égaux (sélecteur de moteur de l'accueil). */
  fill?: boolean;
  /**
   * Sans cadre ni fond propres : le groupe se pose dans un conteneur qui porte
   * déjà le cadre (bloc `views` de la barre du haut). Évite le double bord.
   */
  bare?: boolean;
  /** Tous les segments inactifs (chargement en cours). */
  disabled?: boolean;
}

import { useRovingTabindex } from "../lib/use-roving-tabindex";

export function Segmented({ label, segments, size = "md", fill = false, bare = false, disabled = false }: Props) {
  const text = size === "sm" ? "text-[calc(11px*var(--uv-ui-scale))]" : "text-[calc(12px*var(--uv-ui-scale))]";
  // Dans un cadre déjà posé (barre du haut), des segments plus compacts laissent
  // tenir les cinq vues et les actions sur une seule ligne dès 1000 px.
  const pad = bare ? "px-2" : "px-3";
  const roving = useRovingTabindex(
    segments.findIndex((segment) => segment.pressed),
    segments.length,
  );
  return (
    <div
      ref={roving.ref}
      onKeyDown={roving.onKeyDown}
      role="group"
      data-segmented=""
      aria-label={label}
      className={[
        "items-center gap-[2px]",
        bare ? "flex shrink-0" : "rounded-lg border border-border bg-well p-[2px]",
        fill ? "grid auto-cols-fr grid-flow-col" : "flex shrink-0",
      ].join(" ")}
    >
      {segments.map((segment, index) => (
        <button
          key={segment.id}
          type="button"
          {...roving.itemProps(index)}
          onClick={segment.onClick}
          disabled={disabled || undefined}
          aria-pressed={segment.pressed}
          aria-label={segment.ariaLabel}
          title={segment.title}
          data-live={segment.live ? "" : undefined}
          className={[
            bare ? "rounded-sm" : "rounded-sm",
            "py-[1px] font-medium transition",
            pad,
            text,
            segment.pressed
              ? "bg-elevated text-t1"
              : "text-t2 hover:bg-island-head hover:text-t1",
            disabled ? "opacity-50" : "",
            segment.live ? "text-emu-pc" : "",
          ].join(" ")}
        >
          {segment.live ? <span aria-hidden="true" className="mr-1 inline-block h-[6px] w-[6px] rounded-full bg-emu-pc align-middle" /> : null}
          {segment.label}
        </button>
      ))}
    </div>
  );
}
