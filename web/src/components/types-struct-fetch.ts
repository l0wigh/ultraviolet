/**
 * Faux `fetch` des tests de l'éditeur de struct et des actions de type (G6, sous-agent D).
 * Propre à ces tests : `web/src/test/fake-service.ts` (partagé) n'est pas touché.
 */
import { vi } from "vitest";
import type { GhidraMember, GhidraTypeDetail } from "../api/ghidra-types";

export interface RecordedCall {
  method: string;
  url: string;
  body: unknown;
}

export type Reply = { status?: number; body: unknown };
export type Handler = (call: RecordedCall) => Reply | undefined;

/** Installe un `fetch` simulé ; `handler` répond, sinon 404. Renvoie le journal des appels. */
export function installFetch(handler: Handler): { calls: RecordedCall[]; restore: () => void } {
  const calls: RecordedCall[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    let body: unknown = undefined;
    if (typeof init?.body === "string") {
      try {
        body = JSON.parse(init.body);
      } catch {
        body = init.body;
      }
    }
    const call = { method: init?.method ?? "GET", url, body };
    calls.push(call);
    const reply = handler(call) ?? { status: 404, body: { error: { code: "not-found", message: "not found" } } };
    const status = reply.status ?? 200;
    return new Response(JSON.stringify(reply.body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  }) as unknown as typeof fetch;
  return {
    calls,
    restore: () => {
      globalThis.fetch = original;
    },
  };
}

export function member(partial: Partial<GhidraMember> & Pick<GhidraMember, "offset" | "name" | "type" | "size">): GhidraMember {
  return { index: 0, comment: "", padding: false, ...partial };
}

export function structDetail(
  path: string,
  members: GhidraMember[],
  extra: Partial<GhidraTypeDetail> = {},
): GhidraTypeDetail {
  const name = path.split("/").pop() ?? path;
  const category = path.slice(0, path.lastIndexOf("/")) || "/";
  const size = members.reduce((end, entry) => Math.max(end, entry.offset + entry.size), 0);
  return {
    name,
    kind: "struct",
    size,
    path,
    category,
    archive: "program",
    cDeclaration: `struct ${name} {\n${members.map((entry) => `  ${entry.type} ${entry.name};`).join("\n")}\n};`,
    members: members.map((entry, index) => ({ ...entry, index })),
    usageCount: 0,
    ...extra,
  };
}

export const EDIT_STATE = { epoch: 8, undo: "Edit type", redo: null, canUndo: true, canRedo: false };
