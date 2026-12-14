/** Données et simulateur de service pour les tests de l'onglet Types (aucun vrai service). */
import { vi } from "vitest";
import type { GhidraArchive, GhidraTypeDetail, GhidraTypeEntry } from "../api/ghidra-types";

export function entry(partial: Partial<GhidraTypeEntry> & { name: string }): GhidraTypeEntry {
  const category = partial.category ?? "/";
  return {
    kind: "struct",
    size: 8,
    category,
    archive: "program",
    path: `${category === "/" ? "" : category}/${partial.name}`,
    ...partial,
  };
}

export const TYPES: GhidraTypeEntry[] = [
  entry({ name: "ctx_t", kind: "struct", size: 40, category: "/auto" }),
  entry({ name: "astruct", kind: "struct", size: 16, category: "/auto" }),
  entry({ name: "mode_t", kind: "enum", size: 4 }),
  entry({ name: "u_val", kind: "union", size: 8 }),
  entry({ name: "handle_t", kind: "typedef", size: 8 }),
  entry({ name: "int", kind: "primitive", size: 4, archive: "BuiltInTypes" }),
  entry({ name: "size_t", kind: "typedef", size: 8, category: "/generic_clib", archive: "generic_clib" }),
];

export const CATEGORIES = ["/", "/auto", "/generic_clib"];

export function detail(e: GhidraTypeEntry): GhidraTypeDetail {
  return { ...e, cDeclaration: `struct ${e.name} {};`, members: [], usageCount: 0 };
}

export interface MockCall {
  method: string;
  url: string;
  body?: unknown;
}

export interface MockOptions {
  types?: GhidraTypeEntry[];
  archives?: GhidraArchive[];
  /** Réponse personnalisée : `undefined` = laisser le simulateur répondre. */
  handler?: (call: MockCall) => Response | undefined | Promise<Response | undefined>;
}

export const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** Installe un `fetch` simulé ; renvoie la liste des appels reçus. */
export function mockService(options: MockOptions = {}) {
  const calls: MockCall[] = [];
  const state = { types: options.types ?? TYPES, archives: options.archives ?? [] };
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    let body: unknown;
    if (typeof init?.body === "string") body = JSON.parse(init.body);
    else if (init?.body instanceof FormData) body = { file: (init.body.get("file") as File | null)?.name };
    const call: MockCall = { method, url, body };
    calls.push(call);
    const custom = await options.handler?.(call);
    if (custom) return custom;
    if (method === "GET" && url.startsWith("/api/uv/types/archives")) return json({ archives: state.archives });
    if (method === "GET" && /^\/api\/uv\/types(\?|$)/.test(url)) {
      return json({ epoch: 1, engine: "ghidra", types: state.types, categories: CATEGORIES });
    }
    return json({ error: { code: "not-mocked", message: `${method} ${url}` } }, 500);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { calls, state, fetchMock };
}
