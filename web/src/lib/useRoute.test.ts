import { describe, expect, it } from "vitest";
import { parseRoute, routeToHash, type Route } from "./useRoute";

describe("route avec instruction", () => {
  it("aller-retour /at/", () => {
    const route: Route = {
      name: "workspace",
      projectId: "872a6ecff4",
      functionId: "/function/0x10017c0:Code_x86_64",
      at: "0x1001846",
    };
    const hash = routeToHash(route);
    expect(hash).toBe("#/project/872a6ecff4/fn/%2Ffunction%2F0x10017c0%3ACode_x86_64/at/0x1001846");
    expect(parseRoute(hash)).toEqual(route);
  });

  it("sans /at/ : at = null (compatible)", () => {
    expect(parseRoute("#/project/p/fn/f")).toEqual({
      name: "workspace",
      projectId: "p",
      functionId: "f",
      at: null,
    });
  });

  it("la démo porte aussi une instruction", () => {
    expect(parseRoute("#/demo/fn/demo_main/at/0x5008")).toEqual({
      name: "workspace",
      projectId: "demo",
      functionId: "demo_main",
      at: "0x5008",
    });
    expect(routeToHash({ name: "workspace", projectId: "demo", functionId: "demo_main", at: "0x5008" })).toBe(
      "#/demo/fn/demo_main/at/0x5008",
    );
  });

  it("une adresse est normalisée en minuscules", () => {
    expect(parseRoute("#/project/p/fn/f/at/0x1001846")).toEqual({
      name: "workspace",
      projectId: "p",
      functionId: "f",
      at: "0x1001846",
    });
  });

  it("un /at/ sans fonction n'est pas accepté (le reste tient)", () => {
    expect(parseRoute("#/project/p")).toEqual({ name: "workspace", projectId: "p", functionId: null, at: null });
  });
});

describe("contrat /at/ (adresses hexadécimales seulement)", () => {
  const fn = "/function/0x401020:Code_x86_64";

  it("routeToHash n'écrit pas un /at/ qui n'est pas une adresse", () => {
    const hash = routeToHash({ name: "workspace", projectId: "abc", functionId: fn, at: "sub__slen" });
    expect(hash).toBe("#/project/abc/fn/%2Ffunction%2F0x401020%3ACode_x86_64");
    expect(hash).not.toContain("/at/");
  });

  it("un hash invalide ne produit pas de projet fantôme", () => {
    const route = parseRoute("#/project/abc/fn/%2Ffunction%2F0x401020%3ACode_x86_64/at/sub__slen");
    expect(route.name).toBe("home");
  });

  it("le projectId ne contient jamais de /", () => {
    const route = parseRoute("#/project/abc/fn/f/at/0x10");
    expect(route).toEqual({ name: "workspace", projectId: "abc", functionId: "f", at: "0x10" });
  });
});
