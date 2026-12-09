# Contrat — opérations structurelles (corriger l'analyse)

Statut : livré côté **ghidra** (branche `feat/structure-ghidra`). rizin et rev.ng
répondent `422 unsupported-for-engine` jusqu'au bloc B2.

Route inchangée : `POST /api/uv/edits` `{ action, target, value }`. Cible :
`/address/0x<hex>` (**espace d'adresses du service**, comme partout ailleurs).

| action | value | effet | Ghidra | rizin | rev.ng |
|---|---|---|---|---|---|
| `create-function` | nom optionnel (`""` = nom par défaut du moteur) | désassemble si besoin puis crée une fonction | ✔ `DisassembleCommand` + `CreateFunctionCmd` | ✔ `af` (+ `afn`) | ✔ diff `/Functions` |
| `delete-function` | `""` | supprime la fonction qui commence à l'adresse | ✔ | ✔ `af-` | ✔ diff |
| `disassemble` | `""` | transforme les octets en code | ✔ | 422 | 422 |
| `undefine` | `""` | retire code/données définis à l'adresse | ✔ | ✔ `C-` | 422 |
| `define-data` | type C (`uint32_t`, `char[16]`, `struct_x`) | crée une donnée typée | ✔ | ✔ `Cd <size>` | 422 |
| `define-string` | `""` | chaîne C terminée par 0 | ✔ | ✔ `Cs [<size>]` | 422 |

```json
{ "action": "create-function", "target": "/address/0x10017c0", "value": "main" }
```

## Réponses

`200 { action, target, before, after, engine, code? }` où `before`/`after` sont des
**états d'unité** :

| état | sens |
|---|---|
| `undefined` | aucun code, aucune donnée définie |
| `code` | instruction désassemblée, sans fonction |
| `data:<type>` | donnée typée (type tel que Ghidra l'affiche, ex. `data:uint32_t`) |
| `string` | chaîne terminée par 0 |
| `function:<nom>` | fonction dont l'entrée est à cette adresse |

Exemple : `create-function` sur une adresse vierge → `before: "undefined"`,
`after: "function:main"`.

## Erreurs

| code | HTTP | quand |
|---|---|---|
| `invalid-address` | 400 | adresse absente ou hors segment chargé |
| `invalid-type` | 400 | `define-data` dont le type ne se résout pas — **validé avant** de lancer le moteur |
| `already-function` | 409 | `create-function` sur une adresse qui porte déjà une fonction |
| `not-a-function` | 409 | `delete-function` sans fonction à cette adresse |
| `edit-not-applied` | 409 | le moteur a refusé (message du moteur dans `message`) |
| `unsupported-for-engine` | 422 | action non portée par ce moteur (rizin/rev.ng en attendant B2) |
| `unsupported-target` | 422 | action inconnue |

## Historique

Une entrée par édition : `action`, `target` (`/address/0x…`), `before`, `after`.
`undo` = `restore` avec `value = before` ; `redo` = `restore` avec `value = after`.
`restore` est **interne** (jamais accepté depuis le client, jamais journalisé).

Une opération sans effet (déjà dans l'état demandé) répond `200` sans entrée
d'historique.

## Fraîcheur des index

`GET /api/uv/index/functions` reflète la nouvelle liste **immédiatement** après le
`200` : une opération structurelle déclenche un ré-export complet du modèle
(réouverture `-process -noanalysis`, jamais une réanalyse), comme un renommage de
globale ou de segment.

## Limites connues (mesurées en B0, `docs/archive/STEP-UP-SPIKES.md`)

1. **Ghidra — désassemblage obligatoire avant création.** Une adresse qui porte
   une **donnée** (cas de `main` de `revchall` : `lea rdi,[0x10017c0]` produit une
   référence DATA) fait échouer `CreateFunctionCmd`
   (`Function entryPoint may not be created on defined data`). `create-function`
   désassemble donc d'abord : c'est ce qui rend le cas Thomas possible.
2. **rev.ng — corps vide.** Une fonction déclarée par diff à une adresse déjà
   couverte par une plage isolée existe et est servie, mais **son corps est vide**
   (`{ }`) : rev.ng n'isole pas deux fonctions qui se chevauchent. Aucun `409`
   inventé pour autant (R0.4).
3. **rev.ng — `revng_abort` sur appel indirect.** L'appel
   `call *(%r15,%rax,1)` (via GOT) n'a pas de cible résoluble ; la *function
   isolation* de rev.ng modélise la sortie comme un `longjmp` et le décompilateur
   écrit `revng_abort("A longjmp was taken")`. C'est une **limite du moteur**
   (aucune option d'analyse ne la couvre), pas un réglage manquant (R0.3).
4. **Coût.** Une opération structurelle coûte **10 à 17 s** (Ghidra neuf +
   réouverture + ré-export complet) : c'est le prix du chemin d'édition actuel, et
   la raison d'être du bloc perf (processus Ghidra persistant).
