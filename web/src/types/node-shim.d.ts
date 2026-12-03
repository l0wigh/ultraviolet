/**
 * Déclarations minimales pour les tests qui lisent un fichier du dépôt.
 *
 * `@types/node` n'est pas installé dans ce paquet (l'application ne tourne que
 * dans le navigateur) ; ce shim couvre les seules fonctions utilisées par
 * `src/lib/contrast.test.ts`, qui vérifie le contraste **du CSS réellement
 * livré** plutôt qu'une copie des teintes.
 */
declare module "node:fs" {
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function readdirSync(
    path: string,
    options: { withFileTypes: true },
  ): { name: string; isDirectory(): boolean }[];
}

declare module "node:path" {
  export function resolve(...parts: string[]): string;
}

declare const process: { cwd(): string };
