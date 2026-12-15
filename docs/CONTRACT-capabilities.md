# Contrat : capacités par moteur

G3 du plan Ghidra. Un seul endroit décrit ce que chaque moteur sait faire : la constante `CAPABILITIES` de `service/src/capabilities.ts`. Trois lecteurs, aucune copie :

1. `GET /api/uv/capabilities` la publie ;
2. chaque refus `422 unsupported-for-engine` de `service.ts` la consulte (`supports(moteur, famille, action)`) ;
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

- `engine` : `"rizin"` ou `"ghidra"`, le moteur du projet actif.
- `actions` : **toutes** les familles sont présentes, une liste vide dit « rien de cela pour ce moteur ». L'ordre des familles et des actions est celui de la table.
- `409 no-active-project` (`No project is open. Open a project first.`) sans projet actif, comme les autres routes de projet.
- La réponse ne change qu'avec le moteur : l'interface peut la garder pour toute la session du projet.

### G5 : famille `emulator` (dépend du langage, pas du moteur)

Hors `CAPABILITIES` : elle dépend du `language` du projet. `GET /api/uv/capabilities` publie en plus `actions.emulator` **uniquement quand le langage est connu** (projet ghidra : `language` stocké, sinon celui du `model.json`) :

| langage du projet | `actions.emulator` |
|---|---|
| `x86:…` (32/64) | `["debug"]` |
| tout autre (`ARM:…`, `AARCH64:…`, `MIPS:…`) | `[]` |
| inconnu (rizin, modèle illisible) | clé **absente** |

Exemple (projet ARM) : `{ "engine": "ghidra", "actions": { "function": […], …, "command": ["uv"], "emulator": [] } }`.
Le web lit `canDoIfDeclared(table, "emulator", "debug")` : famille absente ⇒ rien n'est masqué ; famille présente sans `debug` ⇒ l'onglet Debug disparaît. Garde service : `POST /emu/start` d'un projet non-x86 → `422 unsupported-for-engine` `The emulator only supports x86 programs; this project uses another processor.` (passe par `supports("…", "emulator", "debug", language)`).

## 2. Familles

Les familles sont celles des cibles que l'interface manipule. `action` est le nom envoyé à `POST /api/uv/edits` quand il en existe un ; sinon un nom de lecture ou de mode (précisé ci-dessous).

| Famille | Cibles PTML | Ce qu'elle couvre |
|---|---|---|
| `function` | `/function/0x…`, et `/address/0x…` pour `create-function`, `delete-function`, `set-cc`, `noreturn`, `clear-noreturn`, `inline`, `varargs` (G7 : aussi `/function/0x…/frame/<offset>` pour le journal du frame) | la fonction : nom, commentaire, signature, création, suppression, attributs |
| `local-variable` | `/function/0x…/local/<nom>`, `/param/<n>`, `/return`, `/rz-var/…` | variables locales, paramètres, type de retour |
| `global` | `/global/0x…` (ghidra), `/address/0x…` (rizin) | globales et données nommées |
| `segment` | `/segment/0x…` | blocs mémoire |
| `address` | `/address/0x…` | une adresse : commentaire d'instruction, transformations de l'unité de code |
| `type` | `/type/<nom>` | types déclarés par l'utilisateur |
| `decompiler` | — | réglages du décompilateur |
| `command` | — | modes de la barre de commandes |

Actions qui ne sont pas des `action` d'édition :

| Famille / action | Sens |
|---|---|
| `function` / `info` | `GET /api/uv/rizin/function` : attributs de la fonction (convention d'appel, noreturn) |
| `type` / `info` | `GET /api/uv/rizin/type` : déclaration et usages d'un type |
| `function` / `attributes`, `frame`, `edit-frame` | Ghidra (G7) : `GET /api/uv/functions/<id>/attributes`, `GET` et `POST /api/uv/functions/<id>/frame` (`docs/CONTRACT-function-attrs.md`) |
| `type` / `target-type` | Ghidra (G7) : `GET /api/uv/types/target?target=<PTML>` |
| `type` / `list`, `get`, `apply-type`, `auto-struct`, `import-header`, `archives` | Ghidra (G6) : `GET /api/uv/types[/<path>]`, `POST /api/uv/types/apply`, `/auto-struct`, `/parse-header`, `GET /api/uv/types/archives`, `POST /api/uv/types/archives/apply` (`docs/CONTRACT-types.md`) ; la liste de ghidra n'a pas `info` |
| `decompiler` / `options` | Rizin : `GET` et `PUT /api/uv/rizin/options` ; Ghidra (G8) : `GET` et `PUT /api/uv/decompiler/options` (`docs/CONTRACT-decompiler-advanced.md`) |
| `decompiler` / `slice` | Ghidra (G8) : `GET /api/uv/decompile/slice` |
| `symbols` (G9) | Ghidra : `tree` = `GET /api/uv/symbols/tree` ; `bookmarks` = `GET /api/uv/bookmarks` ; `bookmark-add` / `bookmark-delete` = `POST` / `DELETE /api/uv/bookmarks` ; `reference-add` / `reference-delete` = `POST` / `DELETE /api/uv/references` ; `comment-kinds` = `kind` (`eol`, `pre`, `post`, `plate`, `repeatable`) du `comment` d'adresse. Rizin : `[]` (`docs/CONTRACT-symbols.md`) |
| `search` (G10) | Ghidra : un mode de `POST /api/uv/search` avec `mode` par action (`bytes`, `instruction`, `scalar`, `text`, `strings`) ; le `GET /api/uv/search` historique reste commun aux deux moteurs. Rizin : `[]` (`422 unsupported-for-engine` sur tout `POST` avec `mode`, `docs/CONTRACT-search.md`) |
| `analysis` (G11) | Ghidra : `options` = `GET /api/uv/analysis/options` ; `set-options` = `PUT` ; `run` = `POST /api/uv/analysis/run` ; `cancel` ; `fid` = `POST /api/uv/analysis/fid` ; `fid-populate` ; `debug-info` = `POST /api/uv/projects/<id>/debug-info` ; `log` = `GET /api/uv/analysis/log`. Rizin : `[]` (`docs/CONTRACT-analysis.md` G11) |
| `interop` (G13) | Ghidra : `import-gzf` = `POST /api/uv/projects` d'un fichier `.gzf` ; `export-gzf` / `export-sarif` / `export-c` = `GET /api/uv/projects/<id>/export?format=gzf\|sarif\|c` ; `import-sarif` = `POST /api/uv/projects/<id>/import-sarif`. Rizin : `[]` (`docs/CONTRACT-interop.md` G13) |
| `diff` (G14) | Ghidra : `compare` = `POST /api/uv/diff` (lance), `GET /api/uv/diff/<id>` (suivi), `POST /api/uv/diff/<id>/cancel`, `GET /api/uv/diff/function` ; `apply` = `POST /api/uv/diff/apply` (`docs/CONTRACT-diff.md`). Rizin : 422 `unsupported-for-engine`. |
| `address` / `create-name`, `delete-name`, `rename-flag` ; `global` / `rename-global`, `rename-flag` | Ghidra (G9) : labels, actions de `POST /api/uv/edits` (`docs/CONTRACT-symbols.md` §2.1) |
| `address` / `convert`, `equate`, `call-override` ; `local-variable` / `split-var`, `merge-vars` | Ghidra (G8) : actions de `POST /api/uv/edits` (`docs/CONTRACT-decompiler-advanced.md`) |
| `command` / `uv` | le langage `uv>` |
| `command` / `native` | une commande native rizin gardée (`rz …`, mode `rizin`) |
| `command` / `rz` | le mode `rz>` (lecture seule, liste blanche) |

## 3. Tables

### rizin

| Famille | Actions |
|---|---|
| `function` | `rename`, `comment`, `signature`, `create-function`, `delete-function`, `set-cc`, `noreturn`, `clear-noreturn`, `info` |
| `local-variable` | `rename`, `retype` |
| `global` | `create-global`, `convert-global`, `rename-global`, `retype-global`, `delete-global`, `rename-flag` |
| `segment` | — |
| `address` | `comment`, `undefine`, `define-data`, `define-string` |
| `type` | `create-type`, `edit-type`, `delete-type`, `info` |
| `decompiler` | `options` |
| `command` | `uv`, `native`, `rz` |
| `symbols` | — |
| `search` | — |
| `analysis` | — |
| `interop` | — |
| `diff` | — |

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

`global` n'a pas les mêmes noms d'un moteur à l'autre : c'est le format du fil. Rizin édite une globale par `/address/…` avec `rename-global`, `retype-global`… ; ghidra par `/global/0x…` avec `rename` et `retype`. La table dit ce que chaque moteur **accepte**.

## 4. Refus : ce qui reste identique

Une action absente de la table pour le moteur du projet reste refusée **comme avant** : même statut, même `code`, même `message`. Aucun client existant ne voit de différence.

| Branche de `service.ts` | (famille, action) | Réponse |
|---|---|---|
| `rizinFunctionInfo` | `function` / `info` | `422 unsupported-for-engine` : `Function attributes are only available for rizin projects.` |
| `rizinTypeInfo` | `type` / `info` | `422 unsupported-for-engine` : `Type definitions are only available for rizin projects.` |
| `POST /edits` : `disassemble` | `address` / `disassemble` | `422 unsupported-for-engine` : `"disassemble" is not available for the rizin engine.` |
| `POST /edits` : `set-cc`, `noreturn`, `clear-noreturn` | `function` / l'action | accepté par ghidra depuis G7 (session `function.set`) ; `422 unsupported-for-engine` pour un moteur qui ne l'accorde pas |
| `POST /edits` : `inline`, `varargs` ; `GET /functions/<id>/attributes`, `GET`/`POST /functions/<id>/frame` ; `GET /types/target` | `function` ou `type` / l'action | `422 unsupported-for-engine` sur un projet rizin (`"inline" is not available for the rizin engine.`, `Function attributes and the stack frame are only available for ghidra projects.`) |
| `POST /edits` : actions globales | `global` / l'action | `422 unsupported-for-engine` : `Global/data edits are only available for rizin projects.` (ghidra : `rename-global` et `rename-flag` depuis G9) |
| `POST /edits` : actions de type | `type` / l'action | `422 unsupported-for-engine` : `Type edits are only available for rizin projects.` (ghidra : accepté depuis G6, mêmes `create-type` / `edit-type` / `delete-type`) |
| Routes `/api/uv/types…` de ghidra (G6) | `type` / l'action de la route | projet rizin : `422 unsupported-for-engine` : `The Data Type Manager is only available for ghidra projects.` |
| `POST /edits` : `signature` (garde de rétrécissement de type) | `function` / `signature` | `501 not-implemented-for-engine` : `Full signature editing is only available for the ghidra engine.` Inatteignable aujourd'hui : les deux moteurs la prennent. |
| `POST /command` mode `rz` | `command` / `rz` | `422 unsupported-for-engine` : `The rz> mode is only available for rizin projects.` |
| `POST /command` commande native | `command` / `native` | `422 unsupported-for-engine` : `Native commands are only available for rizin projects.` |
| `GET` et `PUT /rizin/options` | `decompiler` / `options` | `422 unsupported-for-engine` : `Decompiler options are only available for rizin projects.` |

Les messages parlent de Rizin même quand la table s'élargit : ils ne sont pas calculés. Un moteur qui gagne une capacité la gagne dans la table, et son message de refus cesse d'être servi.

### Refus volontairement hors de la table

Ils ne répondent pas à « ce moteur sait-il faire (famille, action) ? » et ne sont pas touchés :

| Où | Réponse | Pourquoi |
|---|---|---|
| assembleur du patch (`service.ts`) | `503 unsupported-for-engine` `The assembler is not available.` | dépend du désassembleur injecté (binaire absent), pas du moteur |
| `x` hexdump (`service.ts`) | `503 not-implemented-for-engine` `The hexdump process is not available.` | dépend du processus `hexdump`, pas du moteur |
| `indexStatus` en fin de fonction | `501 not-implemented-for-engine` | résiduel : aucun moteur ne l'atteint (rizin et ghidra répondent plus haut) |
| fin de `GET /types` et de `GET /edits/current` | `501 not-implemented-for-engine` `Not implemented for this engine.` | atteint sans projet actif ; ce n'est pas une action |
| `app.ts`, routes hors `GH_COVERED` / `RZ_COVERED` | `501 not-implemented-for-engine` | couverture **de route** par moteur, pas d'action ; l'interface n'appelle aucune route non couverte |
| `wrong-engine` (409, routes rizin) | — | autre code, hors du périmètre du contrat |

`capabilities.test.ts` lit `service.ts` : tout nouveau refus `unsupported-for-engine` ou `not-implemented-for-engine` qui n'appelle pas `supports(...)` et qui n'est pas dans cette liste fait échouer la suite.

## 5. Interface

- `loadCapabilities()` appelle la route à l'ouverture du projet. En cas d'échec (service ancien, réseau) elle renvoie `null` et **rien n'est masqué** : on retombe sur le comportement d'avant.
- Les menus **masquent** une action absente de la table. Ils n'en grisent pas : une action qui n'existe pas pour ce moteur n'est pas proposée.
- `CapabilityStore` (refus `422` mémorisé par famille) reste en filet de sécurité derrière la table : une cible refusée malgré la table n'est pas reproposée.
- Ce que la table gouverne côté interface : le menu contextuel du C et de l'ASM (fonction, variable, globale, type, options du décompilateur), le menu et les touches `P U C D A` du Listing (le pense-bête n'affiche que les touches accordées), le menu des segments, et la bascule `uv>` / `rz>` de la barre de commande. Aucune requête `rizin/function`, `rizin/type` ou `rizin/options` n'est émise quand la table ne les accorde pas.
- Hors table, par choix : « Show PLT stubs » (un filtre, pas une action), le bandeau de patch (`PatchBanner`) et les options d'import (`analysis` pour ghidra).
- Les choix de **rendu** par moteur (`SignatureEditor` rizin, `InlineEditor` ghidra) ne sont pas des capacités et ne lisent pas la table.

## 6. Règle de revue

**Chaque bloc qui ajoute une capacité met à jour `CAPABILITIES`.**

Avec la table : le contrat (§3), `web/src/test/capabilities.fixture.json` (que `capabilities.test.ts` compare à la table), puis le code. Une PR qui ajoute une action `POST /edits` ou une route propre à un moteur sans toucher la table ne passe pas la revue. Une PR qui ajoute un refus `unsupported-for-engine` sans `supports(...)` ne passe pas les tests.
