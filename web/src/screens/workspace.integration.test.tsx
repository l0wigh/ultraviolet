/**
 * Écran réel contre un moteur rev.ng : la couche `src/api` n'est pas simulée,
 * la source est passée en propriété (en production, c'est le relais
 * `/api/uv/engine` du service local). Ignoré sans UV_ENGINE_URL.
 *
 *   UV_ENGINE_URL=http://127.0.0.1:8000 npx vitest run src/screens/workspace.integration.test.tsx
 */
import { describe, expect, it } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const BASE = process.env.UV_ENGINE_URL ?? "";

import { inertIndex } from "../test/inert-index";
import { Workspace } from "./Workspace";
import type { FunctionSummary, SourceStatus } from "../api/types";

describe.skipIf(!BASE)("workspace against the real engine daemon", () => {
  it("renders real C and assembly with coloured tokens", async () => {
    const { createDaemonSource } = await import("../api/daemon");
    const source = createDaemonSource({ baseUrl: BASE });
    const functions: FunctionSummary[] = await source.listFunctions();
    const status: SourceStatus = source.status;
    const strlen = functions.find((fn) => fn.id === "/function/0x404870:Code_x86_64");
    expect(strlen).toBeTruthy();

    const { container } = render(
      <Workspace
        index={inertIndex}
        functions={functions}
        projectId="p1"
        source={source}
        status={status}
        loading={false}
        error={null}
        selectedId={strlen!.id}
        onSelect={() => {}}
        onHome={() => {}}
      />,
    );

    // C réel : le PTML arrive du daemon, avec ses jetons colorés
    await waitFor(() => expect(container.querySelector('.ptml [data-token="c.type"]')).toBeTruthy(), { timeout: 30_000 });
    const code = container.querySelector(".ptml")!.textContent ?? "";
    expect(code).toContain("spike_renamed_strlen");
    expect(container.querySelector('.ptml [data-token="c.keyword"]')).toBeTruthy();
    expect(container.querySelector(".ptml script")).toBeNull();

    // asm réel
    await userEvent.click(screen.getByRole("button", { name: "Disassembly" }));
    await waitFor(() => expect(container.querySelector('[data-token="asm.mnemonic"]')).toBeTruthy(), { timeout: 30_000 });

    console.log(`[ui] real C+asm rendered: ${container.querySelectorAll("[data-token]").length} tokens`);
  }, 90_000);
});
