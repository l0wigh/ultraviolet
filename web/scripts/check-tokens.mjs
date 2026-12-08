// Vérifie le CSS **généré** (dist/), pas la source : Tailwind v4 élague les
// variables `@theme` qu'aucune classe n'utilise, et un test sur index.css ne
// le voit pas. Appelé en fin de `bun run build`.
//
// - chaque token du bloc `@theme static` doit être émis au moins une fois ;
// - les tokens de flèche et `--color-flare` doivent être émis deux fois :
//   une fois pour le thème sombre (:root), une fois pour le clair.
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const source = readFileSync(resolve(root, "src/index.css"), "utf8");
const themeStart = source.indexOf("@theme static {");
if (themeStart === -1) throw new Error("bloc @theme static introuvable dans src/index.css");
const themeBody = source.slice(themeStart, source.indexOf("}", themeStart));
const tokens = [...themeBody.matchAll(/--color-([a-z0-9-]+)\s*:/g)].map((match) => match[1]);

const assets = resolve(root, "dist/assets");
const cssFile = readdirSync(assets).find((name) => name.endsWith(".css"));
if (!cssFile) throw new Error("aucun CSS dans dist/assets : lancer le build d'abord");
const built = readFileSync(resolve(assets, cssFile), "utf8");

const TWICE = new Set(["arrow-cjump", "arrow-jump", "arrow-loop", "arrow-active", "flare", "shell", "island", "island-head", "well", "elevated", "dock-bg", "border", "border-top", "t1", "t2", "t3", "iris-bright", "iris-soft", "mint", "amber", "indigo-curve", "uv-solid", "uv-solid-hover"]);
const failures = [];
for (const token of tokens) {
  const count = [...built.matchAll(new RegExp(`--color-${token}\\s*:`, "g"))].length;
  const expected = TWICE.has(token) ? 2 : 1;
  if (count < expected) failures.push(`--color-${token} : ${count} émission(s), attendu ${expected}`);
}

if (failures.length > 0) {
  console.error(`check:tokens KO (${cssFile})`);
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
console.log(`check:tokens OK : ${tokens.length} tokens émis dans ${cssFile}, tokens de flèche, flare et tokens v3 émis deux fois (sombre + clair)`);
