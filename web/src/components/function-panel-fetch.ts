/**
 * Faux service des attributs de fonction et du frame (G7, `docs/CONTRACT-function-attrs.md` § 2),
 * propre aux tests du panneau Function : `web/src/test/fake-service.ts` (partagé) n'est pas touché.
 */
import { vi } from "vitest";
import type { FrameBody, FrameVariable, GhidraFunctionInfo } from "../api/ghidra-function";
import type { Handler, RecordedCall } from "./types-struct-fetch";

export const ENTRY = "0x406920";
export const TARGET = "/function/0x406920:ram";
export const EDIT_STATE = { epoch: 9, undo: "Edit function", redo: null, canUndo: true, canRedo: false };

export function functionInfo(partial: Partial<GhidraFunctionInfo> = {}): GhidraFunctionInfo {
  return {
    address: ENTRY,
    name: "main",
    callingConvention: "__cdecl",
    callingConventions: ["unknown", "default", "__cdecl", "__stdcall", "__fastcall"],
    noReturn: false,
    inline: false,
    varArgs: false,
    isThunk: false,
    signature: "int main(int argc, char **argv)",
    ...partial,
  };
}

export function variable(partial: Partial<FrameVariable> & Pick<FrameVariable, "offset" | "name" | "type" | "size">): FrameVariable {
  return { kind: partial.offset < 0 ? "local" : "param", ...partial };
}

export const FRAME_VARIABLES: FrameVariable[] = [
  variable({ offset: -16, name: "local_10", type: "long", size: 8 }),
  variable({ offset: -8, name: "local_8", type: "int", size: 4 }),
  variable({ offset: 8, name: "argc", type: "int", size: 4 }),
];

export function frameBody(variables: FrameVariable[]): FrameBody {
  return {
    address: ENTRY,
    name: "main",
    frame: { localSize: 16, parameterSize: 16, parameterOffset: 8, returnAddressOffset: 0, growsNegative: true },
    variables,
  };
}

export interface FunctionServiceState {
  info: GhidraFunctionInfo;
  variables: FrameVariable[];
  /** Erreur à renvoyer à la prochaine écriture (`{status, code, message}`), une seule fois. */
  failNext: { status: number; code: string; message: string } | null;
}

/** Les routes du contrat pour UNE fonction ; `undefined` pour tout le reste (le test décide). */
export function functionService(initial: Partial<FunctionServiceState> = {}): { handler: Handler; state: FunctionServiceState } {
  const state: FunctionServiceState = {
    info: functionInfo(),
    variables: FRAME_VARIABLES.map((entry) => ({ ...entry })),
    failNext: null,
    ...initial,
  };
  const fail = () => {
    const failure = state.failNext!;
    state.failNext = null;
    return { status: failure.status, body: { error: { code: failure.code, message: failure.message } } };
  };
  const handler: Handler = (call: RecordedCall) => {
    const body = call.body as Record<string, unknown> | undefined;
    if (call.method === "GET" && /^\/api\/uv\/functions\/0x[0-9a-f]+\/attributes$/i.test(call.url)) return { body: state.info };
    if (call.method === "GET" && /^\/api\/uv\/functions\/0x[0-9a-f]+\/frame$/i.test(call.url)) return { body: frameBody(state.variables) };
    if (call.method === "POST" && call.url === "/api/uv/edits") {
      const action = String(body?.action);
      if (!["set-cc", "noreturn", "clear-noreturn", "inline", "varargs"].includes(action)) return undefined;
      if (state.failNext) return fail();
      const value = String(body?.value ?? "");
      const before = { "set-cc": state.info.callingConvention, noreturn: "false", "clear-noreturn": "true", inline: String(state.info.inline), varargs: String(state.info.varArgs) }[action]!;
      if (action === "set-cc") state.info = { ...state.info, callingConvention: value };
      if (action === "noreturn") state.info = { ...state.info, noReturn: true };
      if (action === "clear-noreturn") state.info = { ...state.info, noReturn: false };
      if (action === "inline") state.info = { ...state.info, inline: value === "true" };
      if (action === "varargs") state.info = { ...state.info, varArgs: value === "true" };
      return { body: { action, target: body?.target, before, after: value, engine: "ghidra", code: null, ...EDIT_STATE } };
    }
    if (call.method === "POST" && /^\/api\/uv\/functions\/0x[0-9a-f]+\/frame$/i.test(call.url)) {
      if (state.failNext) return fail();
      const offset = Number(body?.offset);
      const index = state.variables.findIndex((entry) => entry.offset === offset);
      const before = index >= 0 ? state.variables[index]! : null;
      let after: FrameVariable | null = before;
      if (body?.action === "rename" && before) after = { ...before, name: String(body.name) };
      if (body?.action === "retype" && before) after = { ...before, type: String(body.type) };
      if (body?.action === "create") after = variable({ offset, name: String(body.name), type: String(body.type), size: 4 });
      if (body?.action === "delete") after = null;
      if (index >= 0) state.variables.splice(index, 1);
      if (after) state.variables.push(after);
      state.variables.sort((a, b) => a.offset - b.offset);
      return { body: { action: body?.action, offset, before, after, frame: frameBody(state.variables), ...EDIT_STATE } };
    }
    return undefined;
  };
  return { handler, state };
}

/**
 * Surcharge `fetch` : `handler` répond d'abord, sinon l'appel passe au `fetch` en place (le `FakeService`
 * des tests d'écran). Renvoie le journal des appels interceptés et la remise en état.
 */
export function overlayFetch(handler: Handler): { calls: RecordedCall[]; restore: () => void } {
  const calls: RecordedCall[] = [];
  const previous = globalThis.fetch;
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
    const reply = handler(call);
    if (!reply) return previous(input, init);
    calls.push(call);
    return new Response(JSON.stringify(reply.body), { status: reply.status ?? 200, headers: { "Content-Type": "application/json" } });
  }) as unknown as typeof fetch;
  return { calls, restore: () => { globalThis.fetch = previous; } };
}
