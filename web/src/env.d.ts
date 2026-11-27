/// <reference types="vite/client" />

/** Variables d'environnement du frontend (préfixe `VITE_` obligatoire). */
interface ImportMetaEnv {
  /** `1` force le mode démo (échantillons embarqués) en développement. */
  readonly VITE_UV_DEMO?: "1";
}

/**
 * `process.env` n'existe qu'à l'exécution des tests (vitest tourne sous Node).
 * Déclaration minimale : pas de `@types/node` complet, qui apporterait les
 * globales Node (Buffer, setTimeout:Timeout) dans le code navigateur.
 */
declare const process: { env: Record<string, string | undefined> };

/**
 * Déclarations minimales des modules Node utilisés UNIQUEMENT par les tests
 * (lecture de la feuille de style). On évite `@types/node` complet : il
 * injecterait les globales Node (Buffer, setTimeout→Timeout) dans le code
 * navigateur, où elles n'existent pas.
 */
declare module "node:fs" {
  export function readFileSync(path: string, encoding: "utf8"): string;
}

declare module "node:path" {
  export function resolve(...segments: string[]): string;
}

declare const __dirname: string;
