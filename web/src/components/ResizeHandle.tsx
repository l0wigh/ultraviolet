/**
 * Poignée de redimensionnement unique (L1 barre latérale, L2 split C/ASM).
 *
 * Glisser = pointer events + `setPointerCapture` (pas de perte de contrôle si
 * le curseur sort de la poignée), pas de sélection de texte pendant le geste,
 * flèches ←/→ au clavier (pas de 2 %), double-clic = retour à 50/50.
 *
 * Aucune couleur en dur : le survol passe par `--color-horizon-glow`.
 */
import { useCallback, useEffect, useRef, useState } from "react";

interface Props {
  /** Valeur courante, entre `min` et `max` (ratio 0-1, ou largeur en px). */
  value: number;
  min: number;
  max: number;
  /** Appelée pendant le geste et au clavier. */
  onChange: (value: number) => void;
  /** Double-clic : valeur de repli (50/50 par défaut). */
  onReset?: () => void;
  /** Libellé accessible (`aria-label`). */
  label: string;
  /** Pas clavier, en fraction de la plage (2 % par défaut). */
  step?: number;
  /** Position de la poignée (bord droit de la barre latérale). */
  side?: "left" | "right";
  /**
   * Unité de la valeur : `px` (barre latérale) ou `ratio` (split). Le geste est
   * toujours mesuré en pixels écran, puis converti : 1 px de souris = 1 px de
   * largeur, ou 1 px de souris / largeur du conteneur = variation de ratio.
   */
  unit?: "px" | "ratio";
}

export function ResizeHandle({
  value,
  min,
  max,
  onChange,
  onReset,
  label,
  step = 0.02,
  side = "right",
  unit = "ratio",
}: Props) {
  const [dragging, setDragging] = useState(false);
  const start = useRef<{ pointer: number; value: number; span: number } | null>(null);

  const clamp = useCallback((next: number) => Math.min(max, Math.max(min, next)), [min, max]);

  /** Le geste se mesure à la souris : delta en pixels ramené dans la plage. */
  const onPointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    event.preventDefault();
    // jsdom n'implémente pas la capture : on ne casse pas le geste pour autant
    if (typeof event.currentTarget.setPointerCapture === "function") {
      event.currentTarget.setPointerCapture(event.pointerId);
    }
    // largeur de référence mesurée **au pointerdown** : celle du conteneur
    // redimensionné, pas celle de la fenêtre
    // (la poignée ne se partage pas : elle est la gouttière, on la retire de la largeur partagée)
    const own = unit === "ratio" ? event.currentTarget.offsetWidth : 0;
    const span = (event.currentTarget.parentElement?.clientWidth || window.innerWidth || 1) - own || 1;
    start.current = { pointer: event.clientX, value, span };
    setDragging(true);
    // pas de sélection de texte pendant le glisser
    document.body.style.userSelect = "none";
    document.body.style.cursor = "col-resize";
  };

  const onPointerMove = (event: React.PointerEvent<HTMLDivElement>) => {
    if (!start.current) return;
    const sign = side === "left" ? -1 : 1;
    const pixels = (event.clientX - start.current.pointer) * sign;
    const delta = unit === "px" ? pixels : (pixels / start.current.span) * 1;
    onChange(clamp(start.current.value + delta));
  };

  const endDrag = (event: React.PointerEvent<HTMLDivElement>) => {
    if (!start.current) return;
    start.current = null;
    setDragging(false);
    document.body.style.userSelect = "";
    document.body.style.cursor = "";
    if (typeof event.currentTarget.hasPointerCapture === "function" && event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
  };

  useEffect(
    () => () => {
      document.body.style.userSelect = "";
      document.body.style.cursor = "";
    },
    [],
  );

  const onKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    event.preventDefault();
    const direction = event.key === "ArrowRight" ? 1 : -1;
    onChange(clamp(value + direction * (max - min) * step));
  };

  return (
    <div
      role="separator"
      aria-orientation="vertical"
      aria-label={label}
      aria-valuenow={Math.round(value * 1000) / 1000}
      aria-valuemin={min}
      aria-valuemax={max}
      tabIndex={0}
      data-resize-handle={label}
      data-dragging={dragging ? "true" : undefined}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={endDrag}
      onPointerCancel={endDrag}
      onKeyDown={onKeyDown}
      onDoubleClick={() => (onReset ? onReset() : onChange((min + max) / 2))}
      className="group relative w-(--uv-gutter) shrink-0 cursor-col-resize bg-transparent outline-none focus-visible:bg-horizon-glow/40"
    >
      <span
        aria-hidden="true"
        className="absolute inset-y-2 left-1/2 w-px bg-transparent group-hover:bg-iris-bright group-data-[dragging]:bg-iris-bright"
      />
      <span
        aria-hidden="true"
        className="absolute inset-y-0 left-0 w-full rounded-sm group-hover:bg-horizon-glow/10"
      />
    </div>
  );
}
