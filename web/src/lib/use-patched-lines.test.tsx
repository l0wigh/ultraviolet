/**
 * Un patch plus long que l'instruction remplacée (ex. NOP ×3 sur un `mov` de
 * 3 octets) donne plusieurs lignes d'un octet : toutes doivent être retenues,
 * sinon l'ancienne instruction reste affichée alors que le patch est marqué.
 */
import { renderHook, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import type { Patch } from "../api/types";

vi.mock("../api/service", () => ({
  service: {
    linearDisasm: async () => ({
      lines: [
        { address: "0x40113a", bytes: "90", disasm: "nop", section: ".text" },
        { address: "0x40113b", bytes: "90", disasm: "nop", section: ".text" },
        { address: "0x40113c", bytes: "90", disasm: "nop", section: ".text" },
      ],
    }),
  },
}));

import { usePatchedLines } from "./use-patched-lines";

it("garde chaque instruction d'un patch multi-instructions", async () => {
  const patches = [{ address: "0x40113a", original: "8978f4", patched: "909090" }] as unknown as Patch[];
  const { result } = renderHook(() => usePatchedLines(patches));
  await waitFor(() => expect(result.current.lines.map((line) => line.address)).toEqual(["0x40113a", "0x40113b", "0x40113c"]));
});
