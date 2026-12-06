/**
 * Code patché dans la vue de fonction : le Listing linéaire sert les octets
 * patchés, l'overlay les substitue aux lignes d'origine (`invert` → `je`).
 */
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it } from "vitest";
import App from "../App";
import { FakeService } from "../test/fake-service";
import type { Patch } from "../api/types";

let fake: FakeService | null = null;
afterEach(() => {
  fake?.uninstall();
  fake = null;
  window.localStorage.clear();
  window.location.hash = "#/";
});

const patch: Patch = {
  id: "p_000000000001",
  address: "0x1001846",
  offset: 0x846,
  original: "0f85",
  patched: "0f84",
  kind: "invert",
  source: "invert",
  at: "2026-01-01T10:00:00.000Z",
};

it("la vue de fonction affiche le code patché (je au lieu de jne)", async () => {
  const service = new FakeService({
    projects: [
      {
        id: "p1",
        name: "revchall",
        size: 4096,
        sha256: "f".repeat(64),
        status: "ready",
        engine: "ghidra",
        createdAt: "2026-01-01T10:00:00.000Z",
        timeoutMs: 1800000,
        elapsedMs: 10,
      },
    ],
    functionCount: 2,
    patches: [patch],
    disasmExtra: [{ address: "0x1001846", mnemonic: "jne" }],
  }).install();
  fake = service;
  // le Listing linéaire sert les octets **patchés** de la plage
  service.linearLines = [
    { address: "0x1001846", section: ".text", bytes: "0f84", disasm: "je 0x100196f", function: null, kind: "code" },
  ];
  window.location.hash = "#/project/p1";
  const view = render(<App />);
  const user = userEvent.setup();
  await waitFor(() => expect(view.container.querySelector(".ptml")).toBeTruthy());
  await user.click(screen.getByRole("button", { name: "Disassembly" }));
  await waitFor(() => {
    const body = view.container.querySelector('[data-row="0x1001846"] [data-asm-body]');
    expect(body?.textContent ?? "").toContain("je");
  });
  expect(view.container.querySelector('[data-row="0x1001846"]')?.textContent ?? "").toContain("je");
});
