/** Gabarits et noms de scripts Java (G12) : nouveau script, copie d'un script Built-in. */
import type { ScriptInfo } from "../api/types";

/** `Nom ∈ [A-Za-z][A-Za-z0-9_]{0,63}` (contrat § 1) : un nom de classe Java valide et un nom de fichier sûr. */
export const SCRIPT_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;

export const scriptPathFor = (name: string): string => `scripts/${name}.java`;

/** Nom de classe d'un script : le nom de fichier sans `.java`. */
export const scriptClassName = (fileName: string): string => fileName.replace(/\.java$/i, "");

/** Script Java valide (GhidraScript) avec l'en-tête de catégorie des scripts user. */
export function newScriptSource(name: string): string {
  return [
    "//@category User",
    "//@description ",
    "import ghidra.app.script.GhidraScript;",
    "",
    `public class ${name} extends GhidraScript {`,
    "",
    "  @Override",
    "  protected void run() throws Exception {",
    `    println("Hello from ${name}");`,
    "  }",
    "}",
    "",
  ].join("\n");
}

/** Copie d'un script : la classe prend le nom du fichier, sinon Ghidra refuserait de la charger. */
export function renameScriptClass(source: string, from: string, to: string): string {
  return source.replace(new RegExp(`\\b${from.replace(/[$]/g, "\\$&")}\\b`, "g"), to);
}

/** `<Nom>Copy`, puis `<Nom>Copy2`… tant que le nom existe déjà parmi les scripts user. */
export function duplicateName(base: string, existing: ScriptInfo[]): string {
  const taken = new Set(existing.map((script) => script.path));
  const stem = `${base}Copy`.slice(0, 60);
  for (let attempt = 1; ; attempt += 1) {
    const name = attempt === 1 ? stem : `${stem}${attempt}`;
    if (!taken.has(scriptPathFor(name))) return name;
  }
}

/** Brouillons non enregistrés : ils survivent à la fermeture du tiroir (Échap ne perd rien). */
const drafts = new Map<string, string>();
export const scriptDrafts = {
  get: (path: string): string | undefined => drafts.get(path),
  set: (path: string, source: string): void => void drafts.set(path, source),
  delete: (path: string): void => void drafts.delete(path),
  clear: (): void => drafts.clear(),
};
