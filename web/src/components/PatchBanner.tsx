/**
 * Bandeau dans l'en-tête de l'îlot C (design v3 § 4.A), affiché seulement quand le projet a au
 * moins un patch que le C ne reflète pas :
 * rappel neutre : le C suit les patchs de données seulement.
 */
export const PATCH_BANNER_GHIDRA = "C follows data patches; instruction patches stay visible in ASM and Hex.";

export function patchBannerKey(projectId: string): string {
  return `uv.patchBanner.dismissed.${projectId}`;
}

export function readBannerDismissed(projectId: string): boolean {
  try {
    return window.sessionStorage.getItem(patchBannerKey(projectId)) === "1";
  } catch {
    return false;
  }
}

export function writeBannerDismissed(projectId: string): void {
  try {
    window.sessionStorage.setItem(patchBannerKey(projectId), "1");
  } catch {
    // stockage indisponible : le bandeau se fermera pour ce rendu seulement
  }
}

interface Props {
  /** Nombre de patchs du projet. */
  patchCount: number;
  dismissed: boolean;
  onDismiss: () => void;
}

export function PatchBanner({ patchCount, dismissed, onDismiss }: Props) {
  if (dismissed || patchCount === 0) return null;
  return (
    <div
      role="status"
      data-patch-banner="ghidra"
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
