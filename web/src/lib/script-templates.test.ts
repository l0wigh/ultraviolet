import { beforeEach, describe, expect, it } from "vitest";
import type { ScriptInfo } from "../api/types";
import { tokenizeJava } from "./java-tokens";
import { duplicateName, newScriptSource, renameScriptClass, SCRIPT_NAME_PATTERN, scriptClassName, scriptDrafts } from "./script-templates";

const info = (path: string): ScriptInfo => ({
  id: path,
  name: path.slice(path.lastIndexOf("/") + 1),
  path,
  category: "User",
  origin: "user",
  description: "",
  readOnly: false,
});

describe("script-templates", () => {
  beforeEach(() => scriptDrafts.clear());

  it("le gabarit est un script Java avec l'en-tête User et la classe du nom demandé", () => {
    const source = newScriptSource("Hello");
    expect(source.startsWith("//@category User\n")).toBe(true);
    expect(source).toContain("public class Hello extends GhidraScript");
    expect(source).toContain("protected void run() throws Exception");
    expect(tokenizeJava(source).map((span) => span.text).join("")).toBe(source);
  });

  it("noms acceptés : lettre puis lettres, chiffres, _ (64 caractères au plus)", () => {
    expect(SCRIPT_NAME_PATTERN.test("RenameMain")).toBe(true);
    expect(SCRIPT_NAME_PATTERN.test("a_1")).toBe(true);
    expect(SCRIPT_NAME_PATTERN.test("1abc")).toBe(false);
    expect(SCRIPT_NAME_PATTERN.test("a b")).toBe(false);
    expect(SCRIPT_NAME_PATTERN.test("a/b")).toBe(false);
    expect(SCRIPT_NAME_PATTERN.test("a".repeat(65))).toBe(false);
  });

  it("la copie renomme la classe sans toucher aux mots qui la contiennent", () => {
    const source = "public class Foo extends GhidraScript { FooBar x; // Foo\n}";
    expect(renameScriptClass(source, "Foo", "FooCopy")).toBe("public class FooCopy extends GhidraScript { FooBar x; // FooCopy\n}");
    expect(scriptClassName("Foo.java")).toBe("Foo");
  });

  it("le nom de copie évite les scripts user existants", () => {
    expect(duplicateName("Foo", [])).toBe("FooCopy");
    expect(duplicateName("Foo", [info("scripts/FooCopy.java")])).toBe("FooCopy2");
    expect(duplicateName("Foo", [info("scripts/FooCopy.java"), info("scripts/FooCopy2.java")])).toBe("FooCopy3");
  });

  it("les brouillons se gardent et s'oublient", () => {
    scriptDrafts.set("scripts/A.java", "x");
    expect(scriptDrafts.get("scripts/A.java")).toBe("x");
    scriptDrafts.delete("scripts/A.java");
    expect(scriptDrafts.get("scripts/A.java")).toBeUndefined();
  });
});
