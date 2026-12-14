# Contrat : import Ghidra multi-architecture (G5)

Source de vérité : `_artifacts/g5/CONTRACT-G5.md`. Ghidra seul ; rizin ignore ces champs.

## 1. `POST /api/uv/projects` (multipart)

Champs facultatifs, en plus de `file`, `engine`, `analysis` :

| champ | valeur | sens |
|---|---|---|
| `language` | id Ghidra (`x86:LE:64:default`, `ARM:LE:32:v8`, `AARCH64:LE:64:v8A`…) | `-processor` |
| `compiler` | id de cspec (`gcc`, `windows`, `default`) | `-cspec` ; exige `language` |
| `loader` | `auto` (défaut) ou `raw` | `raw` = `-loader BinaryLoader` |
| `baseAddress` | hexadécimal, `0x` facultatif | `-loader-baseAddr` ; `raw` seulement ; stocké `0x` + minuscules |

Arguments `analyzeHeadless`, juste après `-import <fichier>` : raw = `-processor L [-cspec C] -loader BinaryLoader [-loader-baseAddr B]` ; auto + `language` = `-processor L [-cspec C]` ; sinon rien.

Erreurs, toutes `400` `{ "error": { "code", "message" } }` (messages en anglais) :
`invalid-loader` · `language-required` (raw sans language, ou compiler sans language) · `invalid-base-address` · `raw-base-address-only` · `unknown-language` · `unknown-compiler` (cspec absent des compilers du langage). Validés toujours ; ignorés (non stockés) sur rizin.

## 2. Vue projet

`GET /api/uv/projects[/:id]` et la réponse `201` exposent pour ghidra : `loader` (toujours, `auto` pour les projets d'avant), `language`, `compiler`, `baseAddress` (si demandés). Pas ces champs sur rizin.

## 3. `unknown-format`

Loader `auto` et fichier non reconnu : `analyzeHeadless` **sort avec le code 0** et n'écrit aucun `model.json`. Seul critère : le log contient `No load spec found` (mesuré : `INFO  No load spec found for import file: raw-arm.bin (ProgramLoader)`, puis `ERROR The ProgramLoader could not successfully load file:///… with the provided import parameters…`, puis `ERROR REPORT: Import failed for file: file:///tmp/g5x/raw-arm.bin (HeadlessAnalyzer)`). « Import failed » seul reste une erreur générique. Le projet passe `failed` avec `code: "unknown-format"` et `error: "Auto-detection failed: unknown binary format. Import it as a raw binary and choose a language."` ; `code` est propagé dans `GET /projects` et `/projects/:id` (absent pour les autres échecs). Fonction pure : `detectUnknownFormat` (`engines/ghidra-import.ts`).

## 4. `model.json` v11 et identifiants

`modelVersion` = **11** (le service n'accepte que 11 ; un modèle plus ancien est ré-exporté). Champs : `language`, `compiler`, `addressSpace`, `registers: [{name,bits}]`, `flow` par instruction (`call|jump|cjump|ret|other`, `isCall` conservé), `segments`, `format`.

- Id de fonction ghidra : `/function/0x<hex>:<addressSpace>` (`serviceFunctionId(model, address)`), l'espace peut contenir des espaces. Tous les analyseurs d'id acceptent n'importe quel suffixe. Rizin garde `:Code_x86_64` (`rizin-location.ts`).
- Registres : tokenisation, minuscules/majuscules d'opérandes et assembleur G4 lisent `registers` ; repli x86-64 si absent. L'assembleur produit d'abord la casse du langage (x86 majuscules, ARM/AArch64 minuscules), puis l'original.
- Kinds du désassemblage : champ `flow` ; ancien comportement (mnémonique x86) seulement si `flow` absent.
- Sections/segments d'un projet ghidra : `segments` du modèle (plus de `binary.ts`) ; `format` du modèle.
- Import `raw` (`format: "Raw Binary"`) : mapping **identité**, `map.base = imageBase`, offset fichier = adresse − base (service 0x0800007a ↔ Ghidra 0x0800007a), sans lecture d'en-tête ELF/PE.

## 5. `GET /api/uv/languages`

`[{ id, processor, endian: "LE"|"BE", size, variant, description, compilers: [{id,name}], tested }]`. Source : `.ldefs` de `<UV_GHIDRA_HOME>/Ghidra/Processors/*/data/languages/` (défaut : dérivé d'`UV_GHIDRA_ANALYZE`, option de service `ghidraHome`), lus à la première requête puis gardés en mémoire. `tested` vrai pour `x86:LE:32|64:*`, `ARM:LE:32:*`, `AARCH64:LE:64:*`. Tri : tested, processor, size, variant. Installation illisible : `503 languages-unavailable`. Autre méthode : `405`.

Lecture à l'exécution plutôt que liste figée au build (périmerait à chaque mise à jour de Ghidra et mentirait sur ce que `-processor` accepte) ou session JVM sans projet (démarrage de Ghidra pour une page qui n'a pas de projet).
