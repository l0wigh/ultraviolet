import type { ReactNode } from "react";

/**
 * Îlot de travail (design v3 § 4.A) : surface opaque, en-tête de 36 px
 * (titre à gauche, méta discrète, actions à droite), corps qui défile.
 * Les vues C, ASM, Hex, Listing… s'y posent ; le fond génératif n'est
 * visible que dans les interstices entre îlots.
 */
interface Props {
  /** Nom de la zone : sert d'`aria-label` de l'îlot et de titre d'en-tête. */
  title: string;
  /** Repère discret après le titre (moteur, ligne courante…). */
  meta?: ReactNode;
  /** Contenu aligné à droite de l'en-tête (bandeau de patch, interrupteurs…). */
  aside?: ReactNode;
  /** `c` ou `asm` : marque les îlots du Split (`data-split-pane`). */
  pane?: "c" | "asm";
  /** Remplace l'`aria-label` par défaut (`<titre> island`). */
  label?: string;
  basis?: string;
  className?: string;
  children: ReactNode;
}

export function WorkIsland({ title, meta, aside, pane, label, basis, className = "", children }: Props) {
  return (
    <section
      data-island={pane ?? "single"}
      data-split-pane={pane}
      aria-label={label ?? `${title} island`}
      style={basis ? { flex: basis } : undefined}
      className={`uv-island flex flex-col min-h-0 min-w-0 ${basis ? "" : "flex-1"} ${className}`}
    >
      <div className="uv-island-head gap-3" data-island-head="">
        <span className="flex min-w-0 shrink-0 items-baseline gap-2 text-t1">
          <span>{title}</span>
          {meta ? <span className="truncate font-mono text-[calc(11px*var(--uv-ui-scale))] text-t3">{meta}</span> : null}
        </span>
        {aside ? <div className="flex min-w-0 flex-1 items-center justify-end gap-2">{aside}</div> : null}
      </div>
      <div className="flex min-h-0 flex-1 flex-col overflow-hidden">{children}</div>
    </section>
  );
}
