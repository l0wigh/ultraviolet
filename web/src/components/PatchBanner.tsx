/**
 * Bandeau moteur dans l'en-tête de l'îlot C (design v3 § 4.A), affiché seulement quand le projet a au
 * moins un patch que le C ne reflète pas :
 * - Ghidra : rappel neutre (le C suit les patchs de données seulement) ;
 * - Rizin : aucun bandeau.
 */
import type { Engine } from "../api/types";

export const PATCH_BANNER_GHIDRA = "C follows data patches; instruction patches stay visible in ASM and Hex.";

export function patchBannerKey(projectId: string, engine: Engine): string {
  return `uv.patchBanner.dismissed.${projectId}.${engine}`;
}

export function readBannerDismissed(projectId: string, engine: Engine): boolean {
  try {
    return window.sessionStorage.getItem(patchBannerKey(projectId, engine)) === "1";
  } catch {
    return false;
  }
}

export function writeBannerDismissed(projectId: string, engine: Engine): void {
  try {
    window.sessionStorage.setItem(patchBannerKey(projectId, engine), "1");
  } catch {
    // stockage indisponible : le bandeau se fermera pour ce rendu seulement
  }
}

interface Props {
  engine: Engine;
  /** Nombre de patchs du projet. */
  patchCount: number;
  dismissed: boolean;
  onDismiss: () => void;
}

export function PatchBanner({ engine, patchCount, dismissed, onDismiss }: Props) {
  if (dismissed || patchCount === 0) return null;
  // La bannière ne parle plus que du chemin Rizin/Ghidra : plus de fork ni
  // d'état « stale » (ils n'avaient de sens qu'avec le moteur retiré).
  if (engine !== "ghidra") return null;
  return (
    <div
      role="status"
      data-patch-banner={engine}
      className="relative flex min-w-0 items-center gap-2 text-[calc(11px*var(--ui-scale,1)*13px)] text-t2"
    >
      <span className="min-w-0 truncate" title={PATCH_BANNER_GHIDRA}>
        {PATCH_BANNER_GHIDRA}
      </span>
      <button
        type="button"
        aria-label="Dismiss patch notice"
        title="Dismiss for this session"
        onClick={onDismiss}
        className="shrink-0 rounded-sm px-1 text-t2 hover:text-t1"
      >
        ×
      </button>
    </div>
  );
}
