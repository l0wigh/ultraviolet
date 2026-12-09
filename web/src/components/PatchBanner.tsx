/**
 * Bandeau moteur dans l'en-tête de l'îlot C (design v3 § 4.A), affiché seulement quand le projet a au
 * moins un patch que le C ne reflète pas :
 * - rev.ng : le C n'est pas régénéré à chaud, ambre + « Fork & regen » ;
 * - Ghidra : rappel neutre (le C suit les patchs de données seulement) ;
 * - Rizin : aucun bandeau.
 */
import type { ForkPhase } from "../lib/fork-patched";
import type { Engine } from "../api/types";

export const PATCH_BANNER_REVNG = "This patch is not in the C yet (rev.ng rebuilds separately).";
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
  /** rev.ng : le service dit que sa sortie ne reflète pas les patchs. */
  stale: boolean;
  dismissed: boolean;
  onDismiss: () => void;
  onFork: () => void;
  /** Fork & regen en cours (`forking` : création, `analyzing` : attente du projet prêt). */
  forkPhase?: ForkPhase;
  /** Échec du fork ou de son analyse. */
  forkError?: string | null;
}

export function PatchBanner({ engine, patchCount, stale, dismissed, onDismiss, onFork, forkPhase = "idle", forkError = null }: Props) {
  if (dismissed || patchCount === 0) return null;
  const revng = engine === "revng";
  const busy = forkPhase !== "idle";
  if (revng && !stale) return null;
  if (!revng && engine !== "ghidra") return null;
  return (
    <div
      role="status"
      data-patch-banner={engine}
      className={[
        "relative flex min-w-0 items-center gap-2 text-[calc(11px*var(--uv-ui-scale))]",
        revng ? "text-patch-amber" : "text-t2",
      ].join(" ")}
    >
      <span className="min-w-0 truncate" title={revng ? PATCH_BANNER_REVNG : PATCH_BANNER_GHIDRA}>{revng ? PATCH_BANNER_REVNG : PATCH_BANNER_GHIDRA}</span>
      {revng && forkError ? (
        <span role="alert" data-fork-error className="text-danger">
          {forkError}
        </span>
      ) : null}
      {revng ? (
        <button
          type="button"
          onClick={onFork}
          disabled={busy}
          aria-busy={busy}
          className="shrink-0 rounded-md border border-patch-amber/60 bg-patch-amber/10 px-[10px] py-[2px] font-medium text-patch-amber transition hover:bg-patch-amber/20 disabled:opacity-60"
        >
          {forkPhase === "forking" ? "Forking…" : forkPhase === "analyzing" ? "Analysing…" : "Fork & regen"}
        </button>
      ) : null}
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
