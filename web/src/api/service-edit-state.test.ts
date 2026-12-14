/**
 * UV-003 : la réponse d'une édition porte l'état d'historique (poussé) ; si elle n'en porte pas
 * (service plus ancien), le client relit `/edits` au lieu de conclure « rien à annuler ».
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { carriesEditHistory } from "../lib/edit-state";
import { service } from "./service";

const reply = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });

afterEach(() => vi.unstubAllGlobals());

describe("carriesEditHistory", () => {
  it("reconnaît un EditState et rejette une réponse d'édition nue", () => {
    expect(carriesEditHistory({ canUndo: true, undo: [] })).toBe(true);
    expect(carriesEditHistory({ undo: [] })).toBe(true);
    expect(carriesEditHistory({ action: "rename", target: "t", engine: "ghidra", code: "x" })).toBe(false);
    expect(carriesEditHistory(null)).toBe(false);
  });
});

describe("service.applyEdit — undo activé dès la réponse", () => {
  it("réponse poussée : canUndo vrai sans second appel", async () => {
    const fetchMock = vi.fn(async () => reply({ action: "rename", target: "t", engine: "ghidra", code: "x", epoch: 4, canUndo: true, canRedo: false, undo: [{ id: "1" }], redo: [] }));
    vi.stubGlobal("fetch", fetchMock);
    const state = await service.applyEdit("rename", "t", "n");
    expect(state.canUndo).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("réponse sans historique : relit GET /edits", async () => {
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push(`${init?.method ?? "GET"} ${url}`);
        return init?.method === "POST"
          ? reply({ action: "rename", target: "t", engine: "ghidra", code: "x" })
          : reply({ epoch: 2, canUndo: true, canRedo: false, undo: [{ id: "1" }], redo: [] });
      }),
    );
    const state = await service.applyEdit("rename", "t", "n");
    expect(state.canUndo).toBe(true);
    expect(calls).toEqual(["POST /api/uv/edits", "GET /api/uv/edits"]);
  });
});
