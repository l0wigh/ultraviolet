/**
 * Bandeau moteur en haut du panneau C, affiché seulement quand le projet a au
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
        "relative flex shrink-0 items-center gap-3 border-b border-glass-white-10 py-1 pl-4 pr-3 text-[calc(11px*var(--uv-ui-scale))]",
        revng ? "bg-patch-amber/10 text-soft-quartz" : "bg-glass-white-04 text-ash-lilac",
      ].join(" ")}
    >
      <span aria-hidden="true" className={["absolute inset-y-0 left-0 w-[3px]", revng ? "bg-patch-amber" : "bg-glass-white-10"].join(" ")} />
      <span>{revng ? PATCH_BANNER_REVNG : PATCH_BANNER_GHIDRA}</span>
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
          className="ml-auto rounded-full border border-patch-amber/60 px-3 py-[2px] text-patch-amber transition hover:bg-patch-amber/10 disabled:opacity-60"
        >
          {forkPhase === "forking" ? "Forking…" : forkPhase === "analyzing" ? "Analysing…" : "Fork & regen"}
        </button>
      ) : null}
      <button
        type="button"
        aria-label="Dismiss patch notice"
        title="Dismiss for this session"
        onClick={onDismiss}
        className={[revng ? "" : "ml-auto", "rounded px-2 text-ash-lilac hover:text-soft-quartz"].join(" ")}
      >
        ×
      </button>
    </div>
  );
}
