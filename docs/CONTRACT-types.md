# Ultraviolet — bloc Types : contrat entre le service et l'interface

Rédigé par le superviseur le 2026-11-26. Décision de Thomas : on lance ce bloc avec
une **preuve d'abord**, puis le renommage et le typage des variables, plus le typage des arguments et du type
de retour. Ce document fait foi pour les deux agents, et tout changement passe par le superviseur.
`CONTRACT-edit.md` reste valable : ce bloc l'étend (mêmes routes `/api/uv/edits`, même historique
undo/redo).

## Hors périmètre
Créer ou modifier une structure, une union ou un enum (ajouter un champ, etc.), et créer un nouveau type nommé.
On ne fait qu'**appliquer des types existants** ou des expressions construites à partir d'eux
(pointeur, tableau, qualificatif `const`).

## Constat de départ (superviseur, lecture seule, binaires de Thomas)
- `sample-vm` (44 fonctions) : le PTML `emit-c` déclare `rename,editType` sur 581 cibles
  `/local-variable/…`, sur des cibles `/stack-frame-variable/…`, `/segment/…` (globales),
  `/cabi-argument/…`, `/function/…`, `/dynamic-function/…` et `/type-definition/…`.
  Les cibles `/struct-field/…` ne portent que `rename`.
- `sample-shared` (1 fonction) : 104 cibles `/local-variable/<fn>/<n>` (`var_0`, `var_1`…), avec `rename,editType`.
- Dans les deux cas, le modèle YAML ne contient **aucune** clé `LocalVariables` ni `StackFrameType` :
  le modèle est régénéré à chaque analyse, variables comprises, et l'endroit où un nom ou un type doit
  être écrit pour être conservé était le premier point à prouver.
- Copies des binaires : `samples/`
  (`sample-shared`, `sample-vm`). Ce sont les binaires de Thomas : ne pas les commiter.

## Extension des intentions (`POST /api/uv/edits`)
| Action | Corps | Cibles |
|---|---|---|
| `rename` (étendu) | `{"action":"rename","target","value"}` | plus `/local-variable/…`, `/stack-frame-variable/…`, `/segment/…`, `/struct-field/…` **si c'est prouvé** |
| `retype` (nouveau) | `{"action":"retype","target","value":"<expression de type C>"}` | `/local-variable/…`, `/stack-frame-variable/…`, `/segment/…`, `/cabi-argument/…`, et le type de retour via `/return-value/…` ou via le prototype de `/function/…`, **si c'est prouvé** |

`Edit.action` devient `"rename" | "comment" | "retype"`. Pour `retype`, `before` et `after` sont l'expression
de type sous forme de texte (`"int32_t"`, `"const char *"`), et `label` vaut par exemple
`"Retype var_3: generic64_t → int32_t *"`.

### Expression de type acceptée
`<nom de type> [const] [*…] [ [N] ]`, par exemple : `int32_t`, `uint8_t *`, `const char *`, `struct_767 *`,
`uint8_t[16]`, `char **`.
- Le nom doit désigner un type **qui existe** : un primitif du moteur (le service établit la liste exacte, du type
  `int8_t`…`uint64_t`, `generic*_t`, `float*`, `void`, `bool` selon ce que le modèle accepte) ou un type
  nommé du modèle (`TypeDefinitions`). Sinon : `400 unknown-type`, avec un message qui cite le nom.
- Une syntaxe invalide donne `400 invalid-type`. `void` est interdit seul, sauf pour un type de retour.
- Une taille incompatible (par exemple un argument de 8 octets retypé en tableau de 64), si le moteur la refuse :
  `409 type-conflict`, avec le message du moteur reformulé en anglais.

## Nouvelle route
| Méthode | Route | Réponse |
|---|---|---|
| GET | `/api/uv/types` | `{ epoch, types: TypeEntry[] }` (pour l'autocomplétion) |
| GET | `/api/uv/edits/current?target=<location>` | `{ target, name?: string, type?: string }` : valeur courante, pour préremplir les champs |

```ts
type TypeEntry = {
  name: string;           // "int32_t", "struct_767", "size_t"
  kind: "primitive" | "struct" | "union" | "enum" | "typedef" | "function";
  size?: number;          // octets, si connu
};
```

## Règles
- Undo et redo de `retype` suivent le même mécanisme que `rename` : diff inverse et contrôle `history-conflict`.
- Une cible qui n'est pas prouvée reste en `422 unsupported-target`, avec un message qui dit ce qui manque.
  **Aucune cible n'est activée sans preuve réelle.**
- **`409 type-ignored`** (avenant du 2026-11-26) : le moteur inscrit le `Type` d'une `LocalVariable` dans le
  modèle mais conserve parfois le type qu'il a inféré ; le C ne change alors pas. Le service relit le C
  après application, **annule l'édition** et répond
  `409 {"error":{"code":"type-ignored","message":"The engine kept the inferred type int32_t for this variable."}}`.
  Aucune édition ne « réussit » sans effet visible. Mesuré à l'époque sur `sample-vm` : 7 refus et 5 succès sur 12
  combinaisons variable × type (`docs/archive/smoke-types.md` §3).
- **`409 shared-location`** (avenant du 2026-11-26) : avant d'appliquer un `rename` ou un `retype` sur
  `/local-variable/…`, le service compte les variables de la fonction qui partagent la même `Location`.
  S'il y en a plus d'une, il **n'applique rien** et répond
  `409 {"error":{"code":"shared-location","message":"This variable shares its location with N other variables; the change would apply to all of them."}}`.
  C'est une limite du modèle (l'entrée `LocalVariable` est appliquée à toutes les variables de même
  `Location`) : sur `sample-shared`, les 50 variables partagent une seule adresse, donc aucun renommage n'y est possible.
- Après un `retype`, l'epoch change. L'index de lecture (bloc Lecture) se reconstruit comme après un renommage.
- Toutes les opérations passent par la file sérialisée du moteur.

## Interface
- Le menu contextuel ajoute **Change type…** sur toute cible dont `data-allowed-actions` contient
  `editType` **et** que le service accepte (raccourci **Y**, comme dans IDA). Le champ est prérempli avec
  le type courant (`/api/uv/edits/current`), avec une autocomplétion sur `/api/uv/types` qui tolère `*`, `[N]`
  et `const`. Entrée valide, Échap ou un clic à l'extérieur annule, et l'erreur s'affiche sous le champ.
- **Rename** devient disponible sur les nouvelles cibles prouvées (variables locales, de pile, globales,
  champs de structure).
- Sur une cible que le service refuse (`422`), l'entrée du menu reste visible mais désactivée, et son
  info-bulle explique pourquoi (message du service). Pas d'entrée qui échoue après un clic.
- Undo et redo affichent le libellé du `retype`.
- Interface en anglais ; commentaires de code et commits en français.

## Hygiène Docker (rappel ferme)
N'utiliser **jamais** l'image `ultraviolet:local`, ni le conteneur `ultraviolet` (port 7777), ni le volume
`ultraviolet-data`, ni le conteneur `uv-integ` (port 7778, Thomas teste dessus) et son volume `uv-integ-data`.
Construire avec `UV_IMAGE=ultraviolet:<agent>-types`, son propre conteneur, son propre volume et un port
`127.0.0.1` libre. Tout est supprimé à la fin (image comprise).

---

# Section ghidra — Data Type Manager (bloc G6)

Cette section **fait foi** pour G6 (service, session Java, web). Les routes `rizin/*` ci-dessus restent propres
à Rizin ; Ghidra a ses propres routes `/api/uv/types…`. Elle lève les refus `422 unsupported-for-engine` de
`service.ts` pour la famille `type`. Design : `design/ultraviolet/types-manager/SPEC.md`.
Tout projet **rizin** répond `422 unsupported-for-engine` à ces routes (sauf `GET /api/uv/types`, inchangé :
autocomplétion).

## Conventions
- **Adresses** : le service parle en adresses du service (`0x406920`). La session Java parle en adresses
  **Ghidra** (`0x106920`) : le service convertit (`toGhidraTarget` / `toServiceAddress`) dans les deux sens.
  Toute adresse dans une réponse HTTP ci-dessous est une adresse du service.
- **`path`** d'un type = chemin de catégorie Ghidra + nom : `/auto/astruct`, `/int`, `/generic_clib/size_t`.
  Racine = `/`. Dans une URL : `/api/uv/types/<path sans le premier "/">`, chaque segment passé par
  `encodeURIComponent`. Les premiers segments `apply`, `auto-struct`, `parse-header`, `archives` sont réservés aux
  routes ci-dessous (un type racine de ce nom n'est pas adressable par `<path>`).
- **Erreurs** : `{"error":{"code","message", …champs en plus}}`. Messages en anglais.
- **Écritures** : chaque route d'écriture renvoie, en plus de son corps, les champs `EditState`
  (`epoch`, `undo`, `redo`, `canUndo`, `canRedo`, comme `ghidraEditState`) et entre au **journal** (undo/redo
  du `POST /api/uv/undo` et `/redo` existants). Une écriture = une transaction Ghidra = une sauvegarde.
- Après toute écriture, le modèle est ré-exporté (le C change) ; l'`epoch` augmente.

## Formes JSON

```ts
type TypeKind = "struct" | "union" | "enum" | "typedef" | "pointer" | "array" | "function" | "primitive";

/** Une ligne de l'arbre / de l'autocomplétion. `TypeEntry` d'aujourd'hui (name, kind, size) + 3 champs. */
interface GhidraTypeEntry {
  name: string;          // "ctx_t"
  kind: TypeKind;
  size?: number;         // octets ; absent si inconnu (ex. struct vide : 0 est présent, function : absent)
  path: string;          // "/auto/ctx_t"
  category: string;      // "/auto" ; "/" pour la racine
  archive: string;       // "program" (types du programme) | "BuiltInTypes" | nom d'archive appliquée ("generic_clib")
}

interface GhidraMember {
  index: number;         // rang dans la struct (0…)
  offset: number;        // octets depuis le début (décimal)
  name: string;          // "" pour un remplissage sans nom
  type: string;          // "uint32_t", "char *", "undefined4", "ctx_t *"
  size: number;          // octets
  comment: string;       // "" si aucun
  padding: boolean;      // true : composant `undefined…` sans nom (remplissage)
}

interface GhidraTypeDetail extends GhidraTypeEntry {
  cDeclaration: string;                         // C que POST /types accepte (aller-retour garanti)
  members: GhidraMember[];                      // struct / union ; [] sinon
  enumValues?: Array<{ name: string; value: number }>;   // enum
  base?: string;                                // typedef / pointer / array : type visé ("char", "uint8_t[16]")
  usageCount: number;                           // nombre d'usages (cf. type-in-use)
}

interface TypeUsage {
  address: string | null;   // adresse du service ; null pour kind "field"
  function: string | null;  // nom de la fonction contenant ; null si globale/champ
  kind: "global" | "local" | "param" | "return" | "field" | "data";
  owner?: string;           // kind "field" : path du type qui contient ce champ
}

/** Delta de journal rendu par chaque écriture ; le service le conserve et le rejoue. */
interface TypeDelta {
  types: Array<{ path: string; before: string | null; after: string | null }>; // déclarations C ; null = absent
  applies: Array<{ target: string; before: string; after: string }>;           // applications de type
  archive?: { name: string; added: string[] };                                  // apply d'archive
}
```

## 1. `GET /api/uv/types[?category=<path>&q=<texte>&kind=<kind>]`
Remplace, **pour ghidra seulement**, l'ancienne liste de chaînes. Réponse `200` :
```json
{ "epoch": 7, "engine": "ghidra",
  "types": [ GhidraTypeEntry… ],
  "categories": ["/", "/auto", "/generic_clib"] }
```
`categories` : toutes les catégories (même vides), triées. `category` filtre sur la catégorie **et ses sous-catégories**.
`q` : sous-chaîne insensible à la casse sur le nom. `kind` : filtre. Types triés par `path`.
Inclut les types du programme, les archives appliquées et les built-ins. Session : `types.list`.
Les consommateurs historiques (autocomplétion « Change type… ») ne lisent que `name`, `kind`, `size`.

## 2. `GET /api/uv/types/<path>`
`200` `GhidraTypeDetail`. `404 type-not-found`. Session : `types.get`.

## 3. `POST /api/uv/types`
Corps `{ "declaration": string, "replace"?: boolean (défaut true), "category"?: string (défaut "/") }`.
Compile le C avec `ghidra.app.util.cparser.C.CParser` dans le gestionnaire de types du programme ; plusieurs
déclarations dans un même corps créent plusieurs types. Un type de même nom est **remplacé** (`replace:true`) ;
sinon `409 type-exists`. Réponse `200` :
`{ "types": GhidraTypeDetail[] (les types créés ou remplacés), "replaced": string[] (paths), …EditState }`.
Erreurs : `400 invalid-request` (pas de `declaration`), **`400 invalid-declaration`** :
`{"error":{"code":"invalid-declaration","message":"…","line":3,"column":14}}` (1-based ; `line`/`column` toujours présents,
`0` si le parseur n'en donne pas), `409 type-exists`. Session : `types.define`.
Journal : action `create-type` (aucun type remplacé) ou `edit-type`, libellé `Create type <nom>` / `Edit type <nom>`.
Undo : chaque `types[i]` revient à `before` (`null` → suppression forcée, sinon `types.define` de l'ancienne déclaration).

## 4. `DELETE /api/uv/types/<path>[?force=true]`
`200` `{ "deleted": "<path>", …EditState }`. `404 type-not-found`.
Type utilisé et pas de `force` : **`409`**
`{"error":{"code":"type-in-use","message":"…","usageCount":3,"usages":[TypeUsage…]}}` (`usages` plafonné à 200,
`usageCount` est le total). Avec `force=true`, Ghidra remplace les usages par `undefined`. Session : `types.delete`.
Journal : `delete-type`, libellé `Delete type <nom>`. Undo = `types.define` de la déclaration d'avant (les usages
remis à `undefined` ne sont **pas** restaurés : limite documentée).

## 5. `POST /api/uv/types/apply`
Corps `{ "target": string, "type": string }`. `target` : cibles d'édition existantes —
`/function/0x…/local/<nom>`, `/function/0x…/param/<n>`, `/function/0x…/return`, `/global/0x…`, `/address/0x…` (donnée) —
plus `/type/<path>/field/<index>` (champ de struct, retypage). `type` : expression de type C
(`ctx_t *`, `uint8_t[16]`, `undefined4`). Réponse `200` :
`{ "target", "before": string, "after": string, "changedFunctions": string[] (adresses de service), …EditState }`.
Erreurs : `400 unknown-type`, `400 invalid-type`, `422 unsupported-target`, `409 type-conflict` (données qui se
chevauchent, taille incompatible). Session : `types.apply`. Journal : `apply-type`, libellé
`Apply <type> to <cible>` ; undo = `types.apply` avec `before`.

## 6. `POST /api/uv/types/auto-struct`
Corps `{ "function": "0x401136", "variable": "param_1" }` (`function` : adresse de l'entrée ; `variable` : nom de la
variable du décompileur). Exécute `FillOutStructureCmd` sur la variable : crée la struct (catégorie `/auto`) **et
l'applique** à la variable. Réponse `200` :
```json
{ "type": GhidraTypeDetail, "variable": "param_1", "before": "undefined8", "after": "astruct *",
  "snapshot": { …instantané C de la fonction, forme de CONTRACT-decompile.md… }, …EditState }
```
Erreurs : `404 unknown-function`, `422 unsupported-target` (variable introuvable), `409 auto-struct-empty`
(aucun accès relevé : rien n'est créé). Session : `types.autoStruct`. Journal : `auto-struct`, libellé
`Auto create structure <nom>` ; undo : retype de la variable à `before` **puis** suppression forcée de la struct.

## 7. `POST /api/uv/types/parse-header[?dryRun=true]`
Corps : `multipart/form-data` avec un fichier `file` (`.h`, ≤ 1 Mio), **ou** `application/json` `{ "source": "<C>" }`.
- `dryRun=true` : compile dans un gestionnaire **temporaire** ; rien n'est créé. `200`
  `{ "dryRun": true, "count": 3, "types": GhidraTypeDetail[] }`.
- sinon : crée / remplace dans le programme. `200` `{ "dryRun": false, "count", "types": GhidraTypeDetail[], "replaced": string[], …EditState }`.
Erreurs : `400 invalid-declaration` (avec `line`, `column`), `400 invalid-request` (ni `file` ni `source`),
`413 file-too-large`. Les `#include` de fichiers système ne sont pas résolus (erreur de parse localisée).
Session : `types.parseHeader` (`{source, dryRun}`). Journal : `import-header`, libellé `Import <N> types`.

## 8. Archives
- `GET /api/uv/types/archives` → `200 { "archives": [ { "name": "generic_clib", "applied": false, "typeCount": 1342 } ] }`.
  Source : `/ghidra/Ghidra/Features/Base/data/typeinfo/**/*.gdt` ; `name` = nom de fichier sans `.gdt` (unique,
  sinon préfixé par le dossier). `applied` : déjà dans le programme. Session : `types.archive` `{action:"list"}`.
- `POST /api/uv/types/archives/apply` corps `{ "name": string }` → `200 { "name", "imported": 1342, …EditState }`
  (idempotent : une 2ᵉ application importe 0). `404 archive-not-found`. Session : `types.archive` `{action:"apply", name}`.
  Journal : `apply-archive`, libellé `Apply archive <nom>` ; undo = suppression forcée des `added`.

## Compatibilité `POST /api/uv/edits`
Pour que les entrées de menu et l'`InlineEditor` existants marchent sans changement, sur un projet **ghidra** :
`create-type` / `edit-type` (cible `/type/<nom ou path>`, `value` = déclaration C) équivalent au `POST /types` du §3 et
`delete-type` au `DELETE` sans `force` du §4 (même corps de réponse `EditState`, mêmes erreurs).

## Capacités
`CAPABILITIES.ghidra.type = ["list", "get", "create-type", "edit-type", "delete-type", "apply-type", "auto-struct", "import-header", "archives"]`
(pas de `info` : `GET /api/uv/rizin/type` reste propre à Rizin). La fixture
`web/src/test/capabilities.fixture.json` suit la table.

## Session Java (`docs/CONTRACT-ghidra-session.md`, opérations `types.*`)
Une requête = une ligne JSON ; lecture seule sans transaction ; écriture : transaction fermée/ouverte + sauvegarde
comme `apply`. Erreur : `{"ok":false,"body":{"code","message", …}}` ; les codes sont ceux ci-dessus.
Adresses = adresses **Ghidra** (hex).

| Opération | Requête | Réponse (`body`) |
|---|---|---|
| `types.list` | `{category?, q?, kind?}` | `{types: GhidraTypeEntry[], categories: string[]}` |
| `types.get` | `{path}` | `GhidraTypeDetail` (usages comptés, adresses Ghidra) ; erreur `type-not-found` |
| `types.define` | `{declaration, replace, category, dryRun?}` | `{types: GhidraTypeDetail[], replaced: string[], delta: TypeDelta}` ; erreur `invalid-declaration` `{line,column}` / `type-exists` |
| `types.delete` | `{paths: string[], force}` | `{deleted: string[], delta}` ou, si utilisé sans `force`, `{deleted: [], inUse: {usageCount, usages: TypeUsage[]}}` (aucun changement) ; `type-not-found` |
| `types.apply` | `{target, type}` (cible en adresse Ghidra) | `{before, after, changedFunctions: string[], delta}` ; `unknown-type` / `invalid-type` / `unsupported-target` / `type-conflict` |
| `types.autoStruct` | `{function, variable}` | `{type: GhidraTypeDetail, variable, before, after, snapshot, delta}` ; `unknown-function` / `unsupported-target` / `auto-struct-empty` |
| `types.parseHeader` | `{source, dryRun}` | comme `types.define` (`dryRun` : pas de `delta`, rien d'écrit) |
| `types.archive` | `{action:"list"}` / `{action:"apply", name}` | `{archives:[…]}` / `{name, imported, delta}` ; `archive-not-found` |

Le `delta` est ce que le service met au journal (`before`/`after` de l'entrée = le delta sérialisé, côté « avant »
et côté « après »). Rejouer un `delta` = `types.define` (replace) des `after`, `types.delete` (force) des `null`,
`types.apply` des `applies`, ré-application de l'archive.

## Notes d'implémentation du service (bloc G6, sous-agent B)

- Statuts HTTP des erreurs de session (`TYPE_ERROR_STATUS`, `service/src/engines/ghidra-types.ts`) : `invalid-declaration`,
  `invalid-type`, `unknown-type` → 400 ; `type-not-found`, `unknown-function`, `archive-not-found` → 404 ;
  `type-exists`, `type-in-use`, `type-conflict`, `auto-struct-empty` → 409 ; `unsupported-target` → 422.
  `type-in-use` : `usages` est tronqué à 200 entrées (`usageCount` reste le total).
- L'`epoch` est tenu par le service, par projet ghidra : il augmente à chaque écriture de type, à chaque
  édition ghidra existante et à chaque undo/redo ; `GET /api/uv/types` (ghidra) le renvoie avec `engine`,
  `types`, `categories`.
- Le journal garde des **cibles du service** (`/global/0x406920`) ; la conversion vers Ghidra se fait au rejeu.
- Une écriture qui ne change rien (delta vide, p. ex. archive déjà appliquée) ne laisse ni entrée de journal ni ré-export.
- `POST /api/uv/edits` `delete-type` sur ghidra équivaut à `DELETE /api/uv/types/<path>` **sans** `force`.
- Les routes `/api/uv/types/*` d'un projet rizin répondent `422 unsupported-for-engine` ; sans projet actif `409 no-active-project`.
