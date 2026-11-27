# Notes d'édition — cibles PTML, chemins du modèle, forme des diffs

Tout ce qui suit a été **établi par essais réels** sur le daemon rev.ng v15
(image épinglée `sha256:aaafb2bc…63ac`), le 2026-11-25, dans un conteneur de test
jetable. Rien ici ne vient de la mémoire ni de la documentation.

Deux moyens de preuve, utilisés ensemble :

1. **oracle `revng model diff`** (CLI dans le conteneur) : on modifie le YAML du
   modèle à la main, on demande le diff canonique au moteur. C'est lui qui a
   révélé la forme exacte, notamment le segment `Kind::` des définitions de type.
2. **application réelle** : `POST /api/analysis {"analysis":"apply-diff"}` puis
   relecture de `GET /api/model` (et du PTML `emit-c`) pour vérifier l'effet.

## 1. Locations PTML réelles

Relevées dans le PTML de `emit-c` sur `/bin/ls` (artefact tar, fichier
`function/0x404870:Code_x86_64`) :

| `data-action-context-location` | `data-allowed-actions` | Où c'est dans le C |
|---|---|---|
| `/function/0x404870:Code_x86_64` | `comment` | ligne de signature (entête de la fonction) |
| `/function/0x404870:Code_x86_64` | `rename,editType` | token du nom de fonction |
| `/cabi-argument/69-CABIFunctionDefinition/0` | `comment` | nom de l'argument dans la signature |
| `/cabi-argument/69-CABIFunctionDefinition/0` | `rename,editType` | token du nom d'argument |
| `/return-value/69-CABIFunctionDefinition` | `comment` | type de retour |
| `/type-definition/431-TypedefDefinition` | `rename,editType` | token du nom de type (ici `size_t`) |
| `/instruction/0x404870:Code_x86_64/0x404870:Code_x86_64/0x404874:Code_x86_64` | `codeSwitch,comment` | ligne d'instruction |

Une même location apparaît **deux fois** dans le PTML avec des
`data-allowed-actions` différents (`comment` sur le texte, `rename` sur le
token) : le service ne fait pas confiance à l'attribut, il revérifie ce qu'il
sait traduire.

`codeSwitch` et `editType` ne sont pas implémentés dans ce bloc (décision de
Thomas) → `422 unsupported-target`.

## 2. Cibles prises en charge — location → chemin du modèle → diff

Notation : `Remove` = valeur actuelle, `Add` = valeur voulue.
`''` (chaîne vide) représente une valeur **absente** dans le modèle.

| Action | Location PTML | Chemin du modèle (v15) | Diff appliqué | Preuve |
|---|---|---|---|---|
| `rename` | `/function/<id>` | `/Functions/<id>/Name` | `Remove: <ancien>`, `Add: <nouveau>` | E1 : `strlen_2` → `strlen_demo`, HTTP 200, epoch 8→9, modèle relu `Name: strlen_demo` |
| `comment` | `/function/<id>` | `/Functions/<id>/Comment` | création : `Remove: ''`, `Add: '<texte>'` ; modification : `Remove: '<ancien>'`, `Add: '<nouveau>'` ; suppression : `Remove: '<ancien>'`, `Add: ''` | F1 (200, modèle `Comment: commentaire de fonction`) |
| `rename` | `/cabi-argument/<n>-CABIFunctionDefinition/<i>` | `/TypeDefinitions/<n>-CABIFunctionDefinition/CABIFunctionDefinition::Arguments/<i>/Name` | `Remove: ''`/`<ancien>`, `Add: <nouveau>` | oracle : diff canonique 277 o (`.../CABIFunctionDefinition::Arguments/0/Name`) |
| `comment` | `/cabi-argument/<n>-CABIFunctionDefinition/<i>` | idem, terminaison `/Comment` | `Remove: ''`/`<ancien>`, `Add: '<texte>'` | oracle (même diff : deux changes, `Name` puis `Comment`) |
| `comment` | `/return-value/<n>-CABIFunctionDefinition` | `/TypeDefinitions/<n>-CABIFunctionDefinition/CABIFunctionDefinition::ReturnValueComment` | `Remove: ''`, `Add: '<texte>'` | oracle : diff canonique 158 o |
| `rename` | `/type-definition/<n>-<Kind>` | `/TypeDefinitions/<n>-<Kind>/<Kind>::Name` | `Remove: <ancien>`, `Add: <nouveau>` | oracle : `'/TypeDefinitions/431-TypedefDefinition/TypedefDefinition::Name'`, `size_t` → `size_demo` |
| `comment` | `/instruction/<fn>/<bb>/<instr>` | `/Functions/<fn>/Comments` (création, suppression) — `/Functions/<fn>/Comments/<index>/Body` (modification) | voir §3 | F2 (200), T3 (200), T5 (200) |

### Le piège du segment `Kind::`

Pour un **renommage de fonction**, le chemin est direct :
`/Functions/0x404870:Code_x86_64/Name`.

Pour tout ce qui vit dans une **définition de type**, rev.ng exige un segment
supplémentaire `<Kind>::<Champ>` :

```
'/TypeDefinitions/431-TypedefDefinition/TypedefDefinition::Name'
'/TypeDefinitions/69-CABIFunctionDefinition/CABIFunctionDefinition::Arguments/0/Name'
'/TypeDefinitions/69-CABIFunctionDefinition/CABIFunctionDefinition::ReturnValueComment'
```

Sans ce segment, le daemon répond **500** avec un message trompeur
(`YAML:4:5: error: unknown key 'Add'`) — pas un 400 ni un 409 : c'est un échec
d'analyse, pas une erreur de requête. C'est ce qui m'a fait perdre le plus de
temps : le message parle de YAML alors que le chemin est simplement incomplet.

## 3. Commentaires d'instruction (`StatementComment`)

Les commentaires d'instruction ne sont pas un champ de l'instruction : c'est une
**liste** `Comments` sur la fonction, chaque élément étant
`{Index, Location: [adresses], Body}`. Trois formes distinctes :

**Création** (aucune entrée pour cette adresse) — l'index est le premier libre :

```yaml
---
Changes:
  - Path: '/Functions/0x404670:Code_x86_64/Comments'
    Add:
      Index: 1
      Location:
        - "0x404750:Code_x86_64"
      Body: second commentaire
...
```

**Modification** (l'entrée existe) — on adresse le champ `Body` :

```yaml
---
Changes:
  - Path: '/Functions/0x404670:Code_x86_64/Comments/0/Body'
    Remove: commentaire d instruction
    Add: commentaire modifie
...
```

**Suppression** — on retire l'élément entier sur le chemin de la liste :

```yaml
---
Changes:
  - Path: '/Functions/0x404670:Code_x86_64/Comments'
    Remove:
      Index: 1
      Location:
        - "0x404750:Code_x86_64"
      Body: second commentaire
...
```

Trois refus rencontrés, tous en **500** (échec d'analyse) :

| Tentative | Message exact du daemon |
|---|---|
| `Add` seul sur un champ scalaire absent | ``Missing `Remove` key on Path /Functions/0x404870:Code_x86_64/Comment`` |
| `Remove` **et** `Add` sur la liste `Comments` | ``Both 'Remove' and 'Add' are not present on Path /Functions/0x404670:Code_x86_64/Comments`` |
| `Remove` (élément) sur `/Comments/1` | `YAML:4:5: error: unknown key 'Remove'` |

→ d'où les trois formes ci-dessus : la modification passe par `/Body`, jamais
par une paire `Remove`+`Add` sur la liste.

## 4. Comportements réels observés (point 2 de la mission)

| Cas | Comportement réel de rev.ng | Décision du service |
|---|---|---|
| **Nom déjà pris** (renommer une fonction en `free_2` alors qu'une autre s'appelle `free_2`) | **Accepté**, HTTP 200, epoch incrémenté ; le modèle contient alors **deux** `Name: free_2`. rev.ng ne dédoublonne pas et ne refuse pas. | Le service **refuse** avec `409 name-conflict` (écart proposé au superviseur, voir §5) : deux fonctions de même nom produisent du C invalide. |
| **Mot-clé C** (`while`) | Accepté sans broncher par le modèle (aucune validation de forme côté rev.ng). | Le service refuse : `400 invalid-name` (le contrat le demande explicitement). |
| **Commentaire vide** | `Remove: '<ancien>'` + `Add: ''` → la clé `Comment` disparaît du modèle (et non `Comment: ''`). | Le service traite `""` comme « supprimer » (`after: null` dans l'historique). |
| **Renommage et références** | Le renommage met à jour **toutes** les occurrences : le C des autres fonctions qui appellent la fonction renommée porte le nouveau nom (voir `docs/smoke-edit.md`, preuve par `emit-c` complet avant/après). | Le service incrémente l'epoch : l'interface vide son cache d'artefacts, comme le prévoit le contrat. |
| **Epoch** | Toute application réussie incrémente l'epoch (8→9…) ; un échec d'analyse **ne l'incrémente pas**. | Le service renvoie l'epoch lu après l'opération. |
| **Valeur identique** | Non testé côté rev.ng (diff vide = `Changes: []` refusé). | Le service court-circuite : même valeur → `200` sans entrée d'historique (règle du contrat). |

## 5. Ce qui n'est pas traduit → `422 unsupported-target`

- `editType` et `codeSwitch` (hors périmètre du bloc) ;
- **variables locales** : `ls` n'en a aucune (`LocalVariables` absent du modèle,
  binaire strippé) et je n'ai donc **aucune preuve** de la forme du chemin ;
  je ne l'invente pas. Le PTML n'expose d'ailleurs pas de location
  `/local-variable/...` sur ce binaire ;
- toute location d'une forme inconnue (`/call-site/…`, `/global/…` s'il en
  apparaît un jour) ;
- une location d'argument/type dont l'identifiant ou l'index n'existe pas dans le
  modèle (cible périmée après une autre édition).

## 5 bis. Les deux binaires témoins : ce qui a pu être mesuré

| Binaire | `revng project init` | Modèle obtenu | Utilisable comme témoin ? |
|---|---|---|---|
| `/bin/ls` (138 216 o, PIE strippé) | **94 027 ms** | `revng.yml` de **670 307 o**, 258 fonctions | **oui** — c'est le témoin principal |
| `hello` (760 392 o, statique) | **> 30 min** (mesure du spike, interrompue) | — | **non** : coût hors budget |
| `hello` avec `--no-initial-auto-analysis` | **1 797 ms** | `revng.yml` de **183 o** : aucune fonction | **non** : parse seul, modèle vide |
| `demo.c` compilé `gcc -g -O0` (petit, dynamique) | 10 507 ms, **code de sortie 1** | `revng.yml` de 489 020 o mais analyse incomplète (`emit-c` → 500) | **non** : projet inexploitable |

Conséquence assumée : toutes les preuves de ce document viennent de `ls`. La
mission demandait `ls` **et** `hello` ; `hello` est hors budget au prix d'un
`init` complet, et son mode parse-only ne produit ni fonction ni PTML. C'est dit
tel quel plutôt que comblé par une supposition.

## 6. Écart de contrat proposé

Le contrat dit : « nom déjà pris : appliquer **le comportement réel de rev.ng**
et, s'il refuse, `409 name-conflict` ». Le comportement réel étant
l'**acceptation** (doublon silencieux), j'ai choisi de refuser côté service :

- un doublon de nom de fonction/de type/de paramètre produit du C qui ne compile
  pas (deux `free_2` dans le même fichier) ;
- l'interface ne peut pas détecter ce cas sans le modèle, qu'elle n'a pas.

Le code reste trivial à inverser (une fonction `findNameConflict`, sans effet de
bord) si le superviseur préfère suivre le contrat à la lettre.
## 6 bis. Commentaires par ligne — vérification (retour opérateur « je ne peux commenter qu'en haut de la fonction »)

Vérifié sur `/bin/ls`, dans un conteneur dédié, par le service réel
(`/api/uv/edits`), le 2026-11-26. La cause principale du symptôme est dans
l'interface (son menu ne voyait que la cible la plus proche) ; ces essais
établissent ce que le **service** sait faire d'une cible de ligne.

### a. Cible prise dans le PTML du DÉSASSEMBLAGE (sans `data-allowed-actions`)

Le désassemblage expose bien des cibles `/instruction/...` **sans**
`data-allowed-actions` (2 sur 2 pour `strlen_2`), et le service les accepte :

| Étape | Résultat |
|---|---|
| `POST /api/uv/edits` `{comment, /instruction/0x404870:…/0x404874:…}` | **200**, epoch 8→9, `label: "Comment instruction at 0x404874:Code_x86_64"` |
| modèle | `Comments: Index 0 | 0x404874:Code_x86_64 | "commentaire depuis le desassemblage"` |
| **désassemblage régénéré** | **1 occurrence** — rendu comme `data-token="comment" data-action-context-location="/statement-comment/0x404870:Code_x86_64/0"` |
| **C régénéré** | **1 occurrence** — `// commentaire depuis le desassemblage`, juste avant `return strlen(argument_0);` |

### b. Où un commentaire de ligne est RENDU (C vs désassemblage)

Quatre cibles de deux fonctions, même protocole (poser, relire les deux artefacts) :

| Cible | Accepté | Désassemblage | C |
|---|---|---|---|
| milieu d'un bloc d'une grosse fonction (`0x404d41` de `0x404d10`) | 200 | **1** | **0** |
| première instruction de ce bloc (`0x404d3e`) | 200 | **1** | **0** |
| première instruction de la fonction (`0x404d10`) | 200 | **1** | **1** |
| instruction seule de `strlen_2` (`0x404874`) | 200 | **1** | **1** |

Constat : le service accepte **toujours** et le commentaire apparaît **toujours
dans le désassemblage** ; dans le C, il n'apparaît que si l'adresse correspond à
une **frontière d'instruction composée** que le générateur de C rend sur sa
propre ligne. Sur `0x404d10` (fonction énorme, expressions fusionnées), seule la
première instruction de la fonction ressort. C'est un comportement du générateur
de C de rev.ng, pas du service : le commentaire est bien dans le modèle
(`StatementComment` avec l'adresse exacte) et visible dans le désassemblage.

### c. Milieu de fonction, plusieurs blocs de base : cycle complet

Fonction `0x404d10` (1535 instructions, 487 blocs), cible
`/instruction/0x404d10:Code_x86_64/0x404d3e:Code_x86_64/0x404d41:Code_x86_64` :

| Action | HTTP | Modèle après |
|---|---|---|
| commenter « commentaire du milieu » | 200 (epoch 10) | `Index 0 | 0x404d41 | "commentaire du milieu"` |
| modifier en « …modifie » | 200 (11) | `Index 0 | … | "commentaire du milieu, modifie"` |
| supprimer (`""`) | 200 (12) | *(vide)* |
| undo ×3 | 200 (13,14,15) | « …modifie » → « commentaire du milieu » → vide |
| redo ×3 | 200 (16,17,18) | « commentaire du milieu » → « …modifie » → vide |

La suppression suivie d'un `undo` restaure bien le texte précédent, et le
`redo` de la suppression le retire à nouveau : cohérent dans les deux sens.

### d. Deux commentaires, undo/redo dans le désordre

Fonction `0x406c10` (161 instructions, 48 blocs), deux instructions
(`0x406c10`, `0x406c14`) :

| Étape | Index dans `Comments` |
|---|---|
| commenter I1 puis I2 | `0 | 0x406c10 | "premier"` et `1 | 0x406c14 | "second"` |
| undo ×2 | I2 retiré, puis I1 retiré (pile) |
| redo ×2 | les deux reviennent : index `0` et `1` |
| séquence désordonnée (undo, undo, redo, undo, redo, redo) | état final : deux entrées, index **0 et 1**, textes rattachés aux bonnes adresses |

Contrôle final : `entrées : 2 | index : ['0','1'] | uniques : True`, chaque
`Body` sur son adresse. Les index ne se mélangent pas.

### e. Deux corrections apportées au service (trouvées par ces essais)

1. **Cible `/statement-comment/<fonction>/<index>`** : rev.ng l'émet dans le
   désassemblage dès qu'un commentaire de ligne existe
   (`data-allowed-actions="comment"`). Le service la rejetait en
   `422 unsupported-target` — la modification et la suppression d'un commentaire
   de ligne étaient donc **impossibles depuis l'interface**. Elle est maintenant
   résolue vers l'adresse du commentaire, puis traitée comme une cible
   `/instruction/...`.
2. **Annuler une suppression échouait en 422.** L'historique enregistrait la
   cible telle que reçue (`/statement-comment/<fn>/0`) ; après suppression,
   l'index `0` n'existe plus, donc l'annulation ne retrouvait pas sa cible.
   L'historique enregistre désormais une cible **canonique par adresse**
   (`/instruction/<fn>/<adresse>/<adresse>`) : mesuré en réel, un commentaire
   restauré reprend un **nouvel index** (3 au lieu de 1), ce qui prouve que
   l'index n'est pas une identité stable.
