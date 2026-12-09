import type { Patch } from "../api/types";

/**
 * Bandeau d'octets de l'instruction sélectionnée, collé au bas de l'îlot ASM
 * (design v3 § 4.A). Utilise ce que l'application sait déjà : les octets de la
 * ligne (`lines[].bytes`) et la liste des patchs. Octet modifié : `75 -> 74` en
 * ambre. Sans octets, rien n'est rendu.
 */
interface Props {
  instruction: { address: string; bytes: string } | null;
  patch: Patch | null;
}

function pairs(hex: string): string[] {
  const clean = hex.replace(/[^0-9a-f]/gi, "").toLowerCase();
  const out: string[] = [];
  for (let index = 0; index + 1 < clean.length; index += 2) out.push(clean.slice(index, index + 2));
  return out;
}

function ascii(bytes: string[]): string {
  return bytes
    .map((byte) => {
      const code = Number.parseInt(byte, 16);
      return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : ".";
    })
    .join("");
}

export function HexDiffStrip({ instruction, patch }: Props) {
  if (!instruction) return null;
  const shown = pairs(instruction.bytes);
  if (shown.length === 0) return null;
  const start = patch ? Number.parseInt(patch.address, 16) : Number.NaN;
  const here = Number.parseInt(instruction.address, 16);
  const original = patch ? pairs(patch.original) : [];
  const written = patch ? pairs(patch.patched) : [];
  const cells = shown.map((byte, index) => {
    const at = here - start + index;
    const before = patch && at >= 0 && at < original.length ? original[at] : undefined;
    const after = patch && at >= 0 && at < written.length ? written[at] : undefined;
    // un octet est « modifié » quand l'original du fichier diffère de ce qui est écrit
    const changed = before !== undefined && after !== undefined && before !== after;
    return { byte: after ?? byte, before, changed };
  });
  const anyChange = cells.some((cell) => cell.changed);
  return (
    <div
      data-hex-diff=""
      data-hex-diff-changed={anyChange ? "true" : undefined}
      aria-label="Instruction bytes"
      className="uv-code flex h-11 shrink-0 items-center gap-3 border-t border-border bg-well px-[14px] font-mono tabular-nums"
    >
      <span className={anyChange ? "text-amber" : "text-t3"}>{instruction.address}</span>
      <span className="flex min-w-0 items-center gap-[6px] truncate text-t2">
        {cells.map((cell, index) =>
          cell.changed ? (
            <span key={index} data-hex-changed="" className="rounded-sm bg-amber/15 px-[5px] text-amber">
              {`${cell.before} -> ${cell.byte}`}
            </span>
          ) : (
            <span key={index}>{cell.byte}</span>
          ),
        )}
      </span>
      <span className="ml-auto shrink-0 text-t3">{ascii(cells.map((cell) => cell.byte))}</span>
    </div>
  );
}
