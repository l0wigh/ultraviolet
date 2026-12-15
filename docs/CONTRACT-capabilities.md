# Contrat : capacités par moteur

G3 du plan Ghidra. Un seul endroit décrit ce que le moteur (Ghidra, seul moteur depuis G15) sait faire : la constante `CAPABILITIES` de `service/src/capabilities.ts`. Trois lecteurs, aucune copie :

1. `GET /api/uv/capabilities` la publie ;
2. chaque refus `422 unsupported-for-engine` restant de `service.ts` la consulte (`supports(moteur, famille, action)`) ;
3. l'interface masque les actions qu'elle n'accorde pas (`web/src/lib/capabilities.ts`).

## 1. Route

`GET /api/uv/capabilities` : projet actif obligatoire. Aucune autre méthode (`405 method-not-allowed`).

```json
{
  "engine": "ghidra",
  "actions": {
    "function": ["rename", "comment", "signature", "create-function", "delete-function", "set-cc", "noreturn", "clear-noreturn", "inline", "varargs", "attributes", "frame", "edit-frame"],
    "local-variable": ["rename", "retype", "split-var", "merge-vars"],
    "global": ["rename", "retype", "rename-global", "rename-flag"],
    "segment": ["rename"],
    "address": ["comment", "disassemble", "undefine", "define-data", "define-string", "convert", "equate", "call-override", "create-name", "delete-name", "rename-flag"],
    "type": ["list", "get", "create-type", "edit-type", "delete-type", "apply-type", "auto-struct", "import-header", "archives", "target-type"],
    "decompiler": ["options", "slice"],
    "command": ["uv"],
    "symbols": ["tree", "bookmarks", "bookmark-add", "bookmark-delete", "reference-add", "reference-delete", "comment-kinds"],
    "search": ["bytes", "instruction", "scalar", "text", "strings"],
    "analysis": ["options", "set-options", "run", "cancel", "fid", "fid-populate", "debug-info", "log"],
    "interop": ["import-gzf", "export-gzf", "export-sarif", "import-sarif", "export-c"],
    "diff": ["compare", "apply"]
  }
}
```

- `engine` : `"ghidra"`, le moteur du projet actif (un projet d'un autre moteur n'est jamais `ready`, voir `docs/CONTRACT-bloc1.md`).
- `actions` : **toutes** les familles sont présentes, une liste vide dit « rien de cela pour ce moteur ». L'ordre des familles et des actions est celui de la table.
- `409 no-active-project` (`No project is open. Open a project first.`) sans projet actif, comme les autres routes de projet.
- La réponse ne dépend que du projet (moteur, langage) : l'interface peut la garder pour toute la session du projet.

### G5 : famille `emulator` (dépend du langage, pas du moteur)

Hors `CAPABILITIES` : elle dépend du `language` du projet. `GET /api/uv/capabilities` publie en plus `actions.emulator` **uniquement quand le langage est connu** (projet ghidra : `language` stocké, sinon celui du `model.json`) :

| langage du projet | `actions.emulator` |
|---|---|
| `x86:…` (32/64) | `["debug"]` |
| tout autre (`ARM:…`, `AARCH64:…`, `MIPS:…`) | `[]` |
| inconnu (modèle illisible) | clé **absente** |

Exemple (projet ARM) : `{ "engine": "ghidra", "actions": { "function": […], …, "command": ["uv"], "emulator": [] } }`.
Le web lit `canDoIfDeclared(table, "emulator", "debug")` : famille absente ⇒ rien n'est masqué ; famille présente sans `debug` ⇒ l'onglet Debug disparaît. Garde service : `POST /emu/start` d'un projet non-x86 → `422 unsupported-for-engine` `The emulator only supports x86 programs; this project uses another processor.` (passe par `supports("…", "emulator", "debug", language)`).

## 2. Familles

Les familles sont celles des cibles que l'interface manipule. `action` est le nom envoyé à `POST /api/uv/edits` quand il en existe un ; sinon un nom de lecture ou de mode (précisé ci-dessous).

| Famille | Cibles PTML | Ce qu'elle couvre |
|---|---|---|
| `function` | `/function/0x…`, et `/address/0x…` pour `create-function`, `delete-function`, `set-cc`, `noreturn`, `clear-noreturn`, `inline`, `varargs` (G7 : aussi `/function/0x…/frame/<offset>` pour le journal du frame) | la fonction : nom, commentaire, signature, création, suppression, attributs |
| `local-variable` | `/function/0x…/local/<nom>`, `/param/<n>`, `/return` | variables locales, paramètres, type de retour |
| `global` | `/global/0x…` | globales et données nommées |
| `segment` | `/segment/0x…` | blocs mémoire |
| `address` | `/address/0x…` | une adresse : commentaire d'instruction, transformations de l'unité de code |
| `type` | `/type/<nom>` | types déclarés par l'utilisateur |
| `decompiler` | — | réglages du décompilateur |
| `command` | — | modes de la barre de commandes |

Actions qui ne sont pas des `action` d'édition :

| Famille / action | Sens |
|---|---|
| `function` / `attributes`, `frame`, `edit-frame` | Ghidra (G7) : `GET /api/uv/functions/<id>/attributes`, `GET` et `POST /api/uv/functions/<id>/frame` (`docs/CONTRACT-function-attrs.md`) |
| `type` / `target-type` | Ghidra (G7) : `GET /api/uv/types/target?target=<PTML>` |
| `type` / `list`, `get`, `apply-type`, `auto-struct`, `import-header`, `archives` | Ghidra (G6) : `GET /api/uv/types[/<path>]`, `POST /api/uv/types/apply`, `/auto-struct`, `/parse-header`, `GET /api/uv/types/archives`, `POST /api/uv/types/archives/apply` (`docs/CONTRACT-types.md`)  |
| `decompiler` / `options` | Ghidra (G8) : `GET` et `PUT /api/uv/decompiler/options` (`docs/CONTRACT-decompiler-advanced.md`) |
| `decompiler` / `slice` | Ghidra (G8) : `GET /api/uv/decompile/slice` |
| `symbols` (G9) | Ghidra : `tree` = `GET /api/uv/symbols/tree` ; `bookmarks` = `GET /api/uv/bookmarks` ; `bookmark-add` / `bookmark-delete` = `POST` / `DELETE /api/uv/bookmarks` ; `reference-add` / `reference-delete` = `POST` / `DELETE /api/uv/references` ; `comment-kinds` = `kind` (`eol`, `pre`, `post`, `plate`, `repeatable`) du `comment` d'adresse. (`docs/CONTRACT-symbols.md`) |
| `search` (G10) | Ghidra : un mode de `POST /api/uv/search` avec `mode` par action (`bytes`, `instruction`, `scalar`, `text`, `strings`) ; le `GET /api/uv/search` historique reste disponible (`docs/CONTRACT-search.md`) |
| `analysis` (G11) | Ghidra : `options` = `GET /api/uv/analysis/options` ; `set-options` = `PUT` ; `run` = `POST /api/uv/analysis/run` ; `cancel` ; `fid` = `POST /api/uv/analysis/fid` ; `fid-populate` ; `debug-info` = `POST /api/uv/projects/<id>/debug-info` ; `log` = `GET /api/uv/analysis/log`. (`docs/CONTRACT-analysis.md` G11) |
| `interop` (G13) | Ghidra : `import-gzf` = `POST /api/uv/projects` d'un fichier `.gzf` ; `export-gzf` / `export-sarif` / `export-c` = `GET /api/uv/projects/<id>/export?format=gzf\|sarif\|c` ; `import-sarif` = `POST /api/uv/projects/<id>/import-sarif`. (`docs/CONTRACT-interop.md` G13) |
| `diff` (G14) | Ghidra : `compare` = `POST /api/uv/diff` (lance), `GET /api/uv/diff/<id>` (suivi), `POST /api/uv/diff/<id>/cancel`, `GET /api/uv/diff/function` ; `apply` = `POST /api/uv/diff/apply` (`docs/CONTRACT-diff.md`). |
| `address` / `create-name`, `delete-name`, `rename-flag` ; `global` / `rename-global`, `rename-flag` | Ghidra (G9) : labels, actions de `POST /api/uv/edits` (`docs/CONTRACT-symbols.md` §2.1) |
| `address` / `convert`, `equate`, `call-override` ; `local-variable` / `split-var`, `merge-vars` | Ghidra (G8) : actions de `POST /api/uv/edits` (`docs/CONTRACT-decompiler-advanced.md`) |
| `command` / `uv` | le langage `uv>` |

## 3. Table

### ghidra

| Famille | Actions |
|---|---|
| `function` | `rename`, `comment`, `signature`, `create-function`, `delete-function`, `set-cc`, `noreturn`, `clear-noreturn`, `inline`, `varargs`, `attributes`, `frame`, `edit-frame` |
| `local-variable` | `rename`, `retype`, `split-var`, `merge-vars` |
| `global` | `rename`, `retype`, `rename-global`, `rename-flag` |
| `segment` | `rename` |
| `address` | `comment`, `disassemble`, `undefine`, `define-data`, `define-string`, `convert`, `equate`, `call-override`, `create-name`, `delete-name`, `rename-flag` |
| `type` | `list`, `get`, `create-type`, `edit-type`, `delete-type`, `apply-type`, `auto-struct`, `import-header`, `archives`, `target-type` |
| `decompiler` | `options`, `slice` |
| `command` | `uv` |
| `symbols` | `tree`, `bookmarks`, `bookmark-add`, `bookmark-delete`, `reference-add`, `reference-delete`, `comment-kinds` |
| `search` | `bytes`, `instruction`, `scalar`, `text`, `strings` |
| `analysis` | `options`, `set-options`, `run`, `cancel`, `fid`, `fid-populate`, `debug-info`, `log` |
| `interop` | `import-gzf`, `export-gzf`, `export-sarif`, `import-sarif`, `export-c` |
| `diff` | `compare`, `apply` |

## 4. Refus

Ghidra est le seul moteur : un projet d'un autre moteur n'est jamais `ready` (`409 engine-removed` à l'ouverture), donc les refus `422 unsupported-for-engine` par moteur ne sont plus atteints. Les gardes restantes dans `service.ts` appellent `supports(...)` et restent là comme filet. La seule garde qui ne dépend pas d'un moteur :

| Branche de `service.ts` | (famille, action) | Réponse |
|---|---|---|
| `POST /edits` : `signature` (garde de rétrécissement de type) | `function` / `signature` | `501 not-implemented-for-engine` : `Full signature editing is only available for the ghidra engine.` Inatteignable aujourd'hui. |

### Refus volontairement hors de la table

Ils ne répondent pas à « ce moteur sait-il faire (famille, action) ? » et ne sont pas touchés :

| Où | Réponse | Pourquoi |
|---|---|---|
| assembleur du patch (`service.ts`) | `503 unsupported-for-engine` `The assembler is not available.` | dépend du désassembleur injecté (binaire absent), pas du moteur |
| `x` hexdump (`service.ts`) | `503 not-implemented-for-engine` `The hexdump process is not available.` | dépend du processus `hexdump`, pas du moteur |
| `indexStatus` en fin de fonction | `501 not-implemented-for-engine` | résiduel : inatteignable (ghidra répond plus haut) |
| fin de `GET /types` et de `GET /edits/current` | `501 not-implemented-for-engine` `Not implemented for this engine.` | atteint sans projet actif ; ce n'est pas une action |
| `app.ts`, routes hors `GH_COVERED` | `501 not-implemented-for-engine` | couverture **de route**, pas d'action ; l'interface n'appelle aucune route non couverte |

`capabilities.test.ts` lit `service.ts` : tout nouveau refus `unsupported-for-engine` ou `not-implemented-for-engine` qui n'appelle pas `supports(...)` et qui n'est pas dans cette liste fait échouer la suite.

## 5. Interface

- `loadCapabilities()` appelle la route à l'ouverture du projet. En cas d'échec (service ancien, réseau) elle renvoie `null` et **rien n'est masqué** : on retombe sur le comportement d'avant.
- Les menus **masquent** une action absente de la table. Ils n'en grisent pas : une action qui n'existe pas pour ce moteur n'est pas proposée.
- `CapabilityStore` (refus `422` mémorisé par famille) reste en filet de sécurité derrière la table : une cible refusée malgré la table n'est pas reproposée.
- Ce que la table gouverne côté interface : le menu contextuel du C et de l'ASM (fonction, variable, globale, type, options du décompilateur), le menu et les touches `P U C D A` du Listing (le pense-bête n'affiche que les touches accordées), le menu des segments.
- Hors table, par choix : « Show PLT stubs » (un filtre, pas une action), le bandeau de patch (`PatchBanner`) et les options d'import (`analysis` pour ghidra).
- Les choix de **rendu** (par exemple `InlineEditor`) ne sont pas des capacités et ne lisent pas la table.

## 6. Règle de revue

**Chaque bloc qui ajoute une capacité met à jour `CAPABILITIES`.**

Avec la table : le contrat (§3), `web/src/test/capabilities.fixture.json` (que `capabilities.test.ts` compare à la table), puis le code. Une PR qui ajoute une action `POST /edits` ou une route sans toucher la table ne passe pas la revue. Une PR qui ajoute un refus `unsupported-for-engine` sans `supports(...)` ne passe pas les tests.
