import { afterEach, describe, expect, it, vi } from "vitest";
import fixture from "../test/capabilities.fixture.json";
import { capabilityForKey } from "./command-keys";
import {
  CapabilityStore,
  PERMISSIVE_GATE,
  actionFamily,
  canDo,
  createCapabilityGate,
  loadCapabilities,
  type Capabilities,
} from "./capabilities";

const ghidra = fixture.ghidra as Capabilities;
const rizin = fixture.rizin as Capabilities;

afterEach(() => vi.unstubAllGlobals());

describe("canDo", () => {
  it("lit la table : accordé ou non", () => {
    expect(canDo(ghidra, "function", "rename")).toBe(true);
    expect(canDo(ghidra, "function", "noreturn")).toBe(true); // G7 : attributs de fonction
    expect(canDo(ghidra, "function", "info")).toBe(false); // `rizin/function` reste propre à Rizin
    expect(canDo(rizin, "function", "inline")).toBe(false);
    expect(canDo(ghidra, "type", "create-type")).toBe(true); // G6 : Data Type Manager
    expect(canDo(ghidra, "type", "info")).toBe(false); // `rizin/type` reste propre à Rizin
    expect(canDo(rizin, "type", "create-type")).toBe(true);
    expect(canDo(rizin, "address", "disassemble")).toBe(false);
    expect(canDo(ghidra, "address", "disassemble")).toBe(true);
  });

  it("G13 : l'interop (import .gzf, exports, import d'annotations) n'est accordée qu'à Ghidra", () => {
    for (const action of ["import-gzf", "export-gzf", "export-sarif", "import-sarif", "export-c"]) {
      expect(canDo(ghidra, "interop", action), action).toBe(true);
      expect(canDo(rizin, "interop", action), action).toBe(false);
    }
    expect(ghidra.actions.interop).toEqual(["import-gzf", "export-gzf", "export-sarif", "import-sarif", "export-c"]);
    expect(rizin.actions.interop).toEqual([]);
  });

  it("G8 : le décompileur avancé n'est accordé qu'à Ghidra", () => {
    for (const action of ["options", "slice"]) expect(canDo(ghidra, "decompiler", action), action).toBe(true);
    for (const action of ["convert", "equate", "call-override"]) expect(canDo(ghidra, "address", action), action).toBe(true);
    for (const action of ["split-var", "merge-vars"]) expect(canDo(ghidra, "local-variable", action), action).toBe(true);
    // Rizin : ses options (`rizin/options`) restent, rien d'autre
    expect(canDo(rizin, "decompiler", "options")).toBe(true);
    expect(canDo(rizin, "decompiler", "slice")).toBe(false);
    for (const action of ["convert", "equate", "call-override"]) expect(canDo(rizin, "address", action), action).toBe(false);
    for (const action of ["split-var", "merge-vars"]) expect(canDo(rizin, "local-variable", action), action).toBe(false);
  });

  it("famille ou action inconnue : refusé, sans exception", () => {
    expect(canDo(ghidra, "nope", "rename")).toBe(false);
    expect(canDo(ghidra, "function", "nope")).toBe(false);
  });

  it("table absente (non chargée ou service ancien) : rien n'est masqué", () => {
    expect(canDo(null, "function", "noreturn")).toBe(true);
    expect(canDo(undefined, "type", "create-type")).toBe(true);
  });
});

describe("actionFamily", () => {
  const cases: Array<[string, string, string]> = [
    ["set-cc", "/function/0x1", "function"],
    ["noreturn", "/address/0x1", "function"],
    ["clear-noreturn", "/address/0x1", "function"],
    ["create-function", "/address/0x1", "function"],
    ["delete-function", "/address/0x1", "function"],
    ["signature", "/function/0x1", "function"],
    ["rename", "/function/0x1", "function"],
    ["comment", "/function/0x1", "function"],
    ["comment", "/address/0x1", "address"],
    ["rename", "/function/0x1/local/var_4", "local-variable"],
    ["retype", "/function/0x1/param/2", "local-variable"],
    ["retype", "/function/0x1/return", "local-variable"],
    ["rename", "/rz-var/0x1/x", "local-variable"],
    ["rename", "/global/0x1", "global"],
    ["retype", "/global/0x1", "global"],
    ["rename-global", "/address/0x1", "global"],
    ["create-global", "/address/0x1", "global"],
    ["rename-flag", "/address/0x1", "global"],
    ["rename", "/segment/0x1", "segment"],
    ["disassemble", "/address/0x1", "address"],
    ["undefine", "/address/0x1", "address"],
    ["define-data", "/address/0x1", "address"],
    ["define-string", "/address/0x1", "address"],
    ["convert", "/address/0x401234/operand/-1", "address"],
    ["equate", "/address/0x401234/operand/1", "address"],
    ["call-override", "/address/0x401234", "address"],
    ["split-var", "/function/0x401000/local/local_8", "local-variable"],
    ["merge-vars", "/function/0x401000/local/local_8", "local-variable"],
    ["create-type", "/type/Foo", "type"],
    ["edit-type", "/type/Foo", "type"],
    ["delete-type", "/type/Foo", "type"],
  ];
  for (const [action, target, family] of cases) {
    it(`${action} sur ${target} → ${family}`, () => {
      expect(actionFamily(action, target)).toBe(family);
    });
  }
});

describe("loadCapabilities", () => {
  it("appelle GET /api/uv/capabilities et rend la table", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(fixture.ghidra), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const loaded = await loadCapabilities();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect((fetchMock.mock.calls[0] as unknown as [string])[0]).toBe("/api/uv/capabilities");
    expect(loaded).toEqual(fixture.ghidra);
  });

  it("route absente ou en erreur : null (rien n'est masqué)", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 404 })));
    expect(await loadCapabilities()).toBeNull();
    vi.stubGlobal("fetch", vi.fn(async () => new Response("{}", { status: 409 })));
    expect(await loadCapabilities()).toBeNull();
  });

  it("réseau coupé ou corps inattendu : null", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("network"); }));
    expect(await loadCapabilities()).toBeNull();
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ engine: "x" }), { status: 200 })));
    expect(await loadCapabilities()).toBeNull();
    vi.stubGlobal("fetch", vi.fn(async () => new Response("pas du json", { status: 200 })));
    expect(await loadCapabilities()).toBeNull();
  });

  it("annulation : null, pas d'exception", async () => {
    const controller = new AbortController();
    vi.stubGlobal("fetch", vi.fn(async () => { throw new DOMException("aborted", "AbortError"); }));
    controller.abort();
    expect(await loadCapabilities(controller.signal)).toBeNull();
  });
});

describe("CapabilityStore (filet de sécurité)", () => {
  it("sans action : le premier refus fait foi pour toute la famille, comme avant", () => {
    const store = new CapabilityStore();
    store.markUnsupported("/local-variable/x", "no", undefined);
    expect(store.rejection("/local-variable/y")?.message).toBe("no");
    expect(store.rejection("/function/0x1")).toBeNull();
  });

  it("avec action : seule cette action de cette famille est retenue", () => {
    const store = new CapabilityStore();
    store.markUnsupported("/function/0x1", "nope", "noreturn");
    expect(store.rejection("/function/0x2", "noreturn")?.message).toBe("nope");
    expect(store.rejection("/function/0x2", "rename")).toBeNull();
  });
});

describe("createCapabilityGate", () => {
  it("la table décide, le filet ajoute les refus vus", () => {
    const store = new CapabilityStore();
    const gate = createCapabilityGate(ghidra, store);
    expect(gate.can("function", "rename")).toBe(true);
    expect(gate.can("function", "noreturn")).toBe(true);
    expect(gate.can("function", "info")).toBe(false);
    store.markUnsupported("/function/0x1", "refusé par le service", "rename");
    expect(gate.can("function", "rename")).toBe(false);
    expect(gate.can("function", "comment")).toBe(true);
  });

  it("sans table : permissif, mais le filet s'applique encore", () => {
    const store = new CapabilityStore();
    const gate = createCapabilityGate(null, store);
    expect(gate.can("type", "create-type")).toBe(true);
    store.markUnsupported("/type/Foo", "refusé", "create-type");
    expect(gate.can("type", "create-type")).toBe(false);
  });

  it("PERMISSIVE_GATE : tout est permis (composants rendus seuls)", () => {
    expect(PERMISSIVE_GATE.can("function", "noreturn")).toBe(true);
  });
});

describe("capabilityForKey (touches P U C D A)", () => {
  const ctx = { address: "0x10", functionStart: false };
  it("chaque touche demande une action de la table", () => {
    expect(capabilityForKey("p", ctx)).toEqual({ family: "function", action: "create-function" });
    expect(capabilityForKey("u", ctx)).toEqual({ family: "address", action: "undefine" });
    expect(capabilityForKey("U", { ...ctx, functionStart: true })).toEqual({ family: "function", action: "delete-function" });
    expect(capabilityForKey("c", ctx)).toEqual({ family: "address", action: "disassemble" });
    expect(capabilityForKey("a", ctx)).toEqual({ family: "address", action: "define-string" });
    expect(capabilityForKey("d", ctx)).toEqual({ family: "address", action: "define-data" });
    expect(capabilityForKey("x", ctx)).toBeNull();
  });

  it("chaque action demandée existe dans une des deux tables (pas de touche orpheline)", () => {
    for (const key of ["p", "u", "c", "a", "d"]) {
      for (const functionStart of [false, true]) {
        const needed = capabilityForKey(key, { address: "0x1", functionStart })!;
        const known = canDo(ghidra, needed.family, needed.action) || canDo(rizin, needed.family, needed.action);
        expect(known, `${key}/${functionStart}`).toBe(true);
      }
    }
  });

  it("rizin n'a pas C, ghidra l'a", () => {
    const needed = capabilityForKey("c", ctx)!;
    expect(canDo(rizin, needed.family, needed.action)).toBe(false);
    expect(canDo(ghidra, needed.family, needed.action)).toBe(true);
  });
});
