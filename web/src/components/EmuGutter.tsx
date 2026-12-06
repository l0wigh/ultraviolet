/**
 * Gouttière d'émulation à **largeur fixe**, toujours rendue : liseré de
 * couverture, pastille de point d'arrêt et marqueur `pc` vivent dedans. Une
 * ligne qui gagne un marqueur ne bouge donc plus (défaut « pc décalé »).
 */
export interface EmuGutterProps {
  address: string;
  pc?: boolean;
  bp?: boolean;
  covered?: boolean;
  onBreakpointMenu?: (address: string) => void;
}

export function EmuGutter({ address, pc = false, bp = false, covered = false, onBreakpointMenu }: EmuGutterProps) {
  return (
    <span data-emu-gutter="" className="relative inline-flex w-[3.5ch] shrink-0 self-stretch items-baseline">
      {covered ? (
        <span
          aria-hidden="true"
          data-emu-cov=""
          title="Covered (basic block executed)"
          className="absolute inset-y-0 left-0 w-[3px] bg-emu-cov"
        />
      ) : null}
      <span className="inline-block w-[1.75ch] text-center">
        {bp ? (
          <button
            type="button"
            aria-label={`Breakpoint at ${address}`}
            data-emu-bp-pip=""
            title="Breakpoint — right click for condition / action"
            className="text-emu-bp"
            onContextMenu={(event) => {
              event.preventDefault();
              onBreakpointMenu?.(address);
            }}
          >
            ●
          </button>
        ) : null}
      </span>
      <span className="inline-block w-[1.75ch] text-center">
        {pc ? (
          <span aria-label="Current instruction" data-emu-pc-marker="" title="Current instruction" className="text-emu-pc">
            ▶
          </span>
        ) : null}
      </span>
    </span>
  );
}
