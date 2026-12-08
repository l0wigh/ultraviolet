/**
 * Actions de patch du dock (à **droite** de la barre de commande) : l'instruction
 * ciblée dans une vue ASM ou le Listing et ses actions. Mêmes actions et mêmes
 * règles que le menu clic droit (`patchEntries`), qui reste en place.
 */
import type { PatchTarget } from "../lib/patch-target";
import { patchEntries } from "./PatchMenu";

export function PatchBar({ target }: { target: PatchTarget | null }) {
  if (!target) return null;
  const entries = patchEntries({
    address: target.address,
    conditional: target.conditional,
    patched: target.patched,
    onAssemble: target.canAssemble ? () => target.run("assemble") : undefined,
    onNop: () => target.run("nop"),
    onInvert: () => target.run("invert"),
    onRevert: () => target.run("revert"),
  });
  return (
    <div
      role="toolbar"
      aria-label="Patch instruction"
      data-patch-bar=""
      className="flex min-w-0 shrink-0 items-center gap-2 overflow-hidden whitespace-nowrap border-l border-border pl-3 text-[calc(11px*var(--uv-ui-scale))] max-[1099px]:w-full max-[1099px]:border-l-0 max-[1099px]:pl-0"
    >
      <span className="min-w-0 truncate font-mono text-soft-quartz" data-patch-target="">
        {target.address} {target.mnemonic}
      </span>
      {target.patched ? <span className="text-patch-amber">(patched)</span> : null}
      {entries.map((entry) => (
        <button
          key={entry.id}
          type="button"
          onClick={entry.run}
          title={`${entry.label} (${entry.shortcut})`}
          className="rounded-full border border-glass-white-10 px-3 py-[2px] text-ash-lilac transition hover:text-soft-quartz"
        >
          {entry.short} <kbd className="font-mono text-[calc(10px*var(--uv-ui-scale))] text-dim-fog max-[1299px]:hidden">{entry.shortcut}</kbd>
        </button>
      ))}
    </div>
  );
}
