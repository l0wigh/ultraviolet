# `edit-c-type` : forcer rev.ng à régénérer le C après un changement de type

Enquête menée dans un conteneur dédié (`ultraviolet:integ`, port 7810, projet neuf
`/bin/ls` sha256 `833d6f9c…`), image détruite à la fin. Aucune implémentation
n'est faite ici : ce document dit quelle analyse appeler, avec quelle
configuration, et ce que ça prouve.

## Résumé

- **`edit-c-type` marche pour les arguments** et régénère le C. C'est la voie à
  prendre pour un retype.
- Sa configuration n'est pas un diff ni un chemin : c'est une chaîne **YAML** à
  deux clés, `LocationToEdit` (`/type-definition/<id>`) et `CCode` (la définition
  de type **complète**, en C).
- Le C à fournir est celui de l'artefact **`emit-single-type-definition`**
  (`type.h`), avec **un nom de typedef différent** de celui déjà présent :
  l'analyse compile le `CCode` **en plus** de l'entête existant, donc réutiliser
  le nom lève `clang: error: typedef redefinition with different types`.
- `apply-diff` n'est pas cassé « en général » : il régénère le C quand le
  changement est **scalaire** (`PrimitiveType::PrimitiveKind`), mais il laisse un
  **C périmé** dès que le changement est **structurel** (`Arguments/N/Type` qui
  passe d'un `PrimitiveType` à un `PointerType`). C'est exactement notre cas.
  Sur cet état, un `emit-c` ultérieur **tue le démon** (reproduit deux fois).

## 1. Configuration exacte

### Découverte

`revng project analyze edit-c-type --help` n'expose que les options de pipeline
(`--list`, `-o`, `--debug`). La configuration réelle se lit dans les erreurs du
démon, qui valident le YAML clé par clé :

```
configuration ""                      -> YAML:1:1: error: not a mapping
configuration "<clé>: <texte>"        -> YAML:1:1: error: missing required key 'LocationToEdit'
{LocationToEdit: …, Text: …}          -> YAML:1:1: error: missing required key 'CCode'
{LocationToEdit: /TypeDefinitions/<id>, CCode: "…"} -> "Invalid location"
{LocationToEdit: /type-definition/<id>, CCode: "…"} -> clang: typedef redefinition …
```

### Forme qui marche

```yaml
LocationToEdit: /type-definition/1886-CABIFunctionDefinition
CCode: |
  typedef _ABI(SystemV_x86_64) void cabifunction_1886_edited(uint64_t, uint8_t **);
```

Appel HTTP (c'est ainsi que le service passe déjà `apply-diff`) :

```sh
curl -s -X POST http://127.0.0.1:8000/api/analysis \
  -H 'content-type: application/json' \
  -d '{"analysis":"edit-c-type","epoch":<epoch courant>,
       "configuration":{"edit-c-type":"LocationToEdit: /type-definition/1886-CABIFunctionDefinition\nCCode: |\n  typedef _ABI(SystemV_x86_64) void cabifunction_1886_edited(uint64_t, uint8_t **);\n"}}'
```

Réponse : `{"epoch":9,"diff":"---\nChanges:\n  - Path: '/TypeDefinitions/1886-CABIFunctionDefinition/CABIFunctionDefinition::Arguments/1/Type/…'"}`.
L'epoch avance et un C régénéré est servi.

### L'entrée à fournir vient de `emit-single-type-definition`

`POST /api/artifact {"artifact":"emit-single-type-definition","epoch":N,"format":"tar","objects":["/type-definition/1886-CABIFunctionDefinition"]}`
rend un `type.h` d'une ligne :

```c
typedef _ABI(SystemV_x86_64) void cabifunction_1886(generic64_t, generic64_t *);
```

Attention au conteneur : `single-type` est un `CTypeContainer`, les objets
s'écrivent `/type-definition/<id>`. `/TypeDefinitions/<id>`, `type-definitions/…`
ou `<id>` seul donnent `RuntimeError: Failed deserializing ObjectID`.

## 2. Preuve : le C est régénéré

Projet neuf, fonction `/function/0x404c00:Code_x86_64`, prototype
`/TypeDefinitions/1886-CABIFunctionDefinition` (l'id dépend du projet ; le brief
citait 1899 pour un autre projet).

```
epoch 8 : _NORETURN _ABI(SystemV_x86_64) void function_0x404c00_Code_x86_64(generic64_t argument_0, generic64_t *argument_1) {
edit-c-type {LocationToEdit: /type-definition/1886-…, CCode: "typedef … cabifunction_1886_edited(uint64_t, uint8_t **);"}
        -> 200 {"epoch":9, "diff": "…/Arguments/1/Type/PointerType::PointeeType …"}
epoch 9 : _NORETURN _ABI(SystemV_x86_64) void function_0x404c00_Code_x86_64(uint64_t argument_0, uint8_t **argument_1) {
```

`edits/current` et le C sont alors d'accord : **`edit-c-type` régénère bien le C**.

## 3. `apply-diff` contre `edit-c-type`

### Changement scalaire : `apply-diff` régénère aussi

```
epoch 9  : … (uint64_t argument_0, uint8_t **argument_1)
apply-diff  Path: '…/Arguments/1/Type/PointerType::PointeeType/PointerType::PointeeType/PrimitiveType::PrimitiveKind'
            Remove: Unsigned   Add: Signed
        -> 200 {"epoch":10,"diff":"…PrimitiveKind…"}
epoch 10 : … (uint64_t argument_0, int8_t **argument_1)
```

### Changement structurel : `apply-diff` laisse un C périmé

```
epoch 10 : … (uint64_t argument_0, int8_t **argument_1)
apply-diff  Path: '…/Arguments/0/Type'
            Remove: {Kind: PrimitiveType, PrimitiveKind: Unsigned, Size: 8}
            Add:    {Kind: PointerType, PointeeType: {Kind: PrimitiveType, PrimitiveKind: Unsigned, Size: 8}}
        -> 200 {"epoch":11,"diff":"…/Arguments/0/Type …"}
epoch 11 : … (uint64_t argument_0, int8_t **argument_1)     <- le `*` n'apparaît pas
```

C'est la reproduction exacte du défaut du brief : le modèle a bougé (la réponse
`apply-diff` le confirme), l'epoch a avancé, le C non.

Aggravant : juste après, toute requête `emit-c` sur ce projet **coupe la
connexion du démon** (`http.client.RemoteDisconnected`), deux fois de suite, y
compris après `POST /open` qui relance le démon. L'état « type structurellement
changé sans régénération » n'est pas seulement périmé, il est instable.

### Ce que ça implique

Le problème n'est pas `apply-diff` en soi, c'est le **chemin** qu'il emprunte :
il écrit le nœud de type sans invalider les analyses C de la fonction. Les
changements de primitive passent par une invalidation qui existe ; les
changements de structure, non. `edit-c-type` passe par l'import de C, qui
recompile les définitions et invalide ce qu'il faut.

## 4. Pièges de `edit-c-type`

1. **Nom du typedef** : `CCode` est compilé en plus de l'entête courant. Garder
   `cabifunction_1886` donne
   `clang:2:35: error: typedef redefinition with different types ('void (generic64_t, uint8_t **)' … vs 'void (generic64_t, generic64_t *)' …)`.
   Il faut renommer (`…_edited`) : la correspondance se fait par `LocationToEdit`,
   pas par le nom.
2. **`generic64_t` n'est pas du C** : c'est le rendu de `PrimitiveType(Generic)`.
   En réimport, il devient `uint64_t` — argument 0 est passé de `generic64_t` à
   `uint64_t` dans la preuve ci-dessus. Un retype réécrit donc **toute** la
   définition : le service doit renvoyer les types des autres arguments tels que
   le modèle les voit, et vérifier ensuite que seul l'argument visé a bougé.
3. **`CCode` = la définition complète**, pas un fragment ni une expression de type.
4. L'appel est **idempotent** : rejouer le même contenu sur un modèle déjà à jour
   répond `200` avec `diff: "---\n{}\n..."` et n'avance pas l'epoch.

## 5. Autres analyses

| analyse | configuration | usage |
|---|---|---|
| `apply-diff` | `{Path, Remove, Add}` — YAML de diff | scalaire OK, structurel ⇒ C périmé (§3) |
| `edit-c-type` | `{LocationToEdit, CCode}` (YAML) | retype d'arguments/champs/retours : **régénère le C** |
| `edit-c-body` | `{Function: <MetaAddress>, …}` | édition du corps C d'une fonction |
| `edit-by-name` | `{Function: <MetaAddress>, …}` | renommage par nom C |
| `set-model` | modèle YAML complet | écriture massive — **dangereux** (§5.1) |

### `edit-by-name` et `edit-c-body`

Leur configuration est un mapping dont la première clé exigée est `Function`,
une **MetaAddress** (`0x404c00:Code_x86_64`), pas une location :

```
{}                                  -> missing required key 'Function'
{Function: ''}                      -> YAML:1:11: error: not a MetaAddress
{Function: '0x404c00:Code_x86_64'}  -> 500 (traceback)
```

Les clés suivantes n'ont pas pu être déterminées : la sonde a été interrompue
par la destruction accidentelle du modèle du projet d'essai (§5.1), après quoi
**toutes** les analyses répondaient 500. À reprendre sur un projet neuf avec
`Function` bien formée, en itérant sur les `missing required key '…'`.

### 5.1 `set-model` avec une configuration vide efface le modèle

```
set-model {}  -> 200 {"epoch":9,"diff":"---\nChanges:\n  - Path: '/Architecture'\n    Remove: x86_64\n    Add: Invalid\n  - Path: '/OperatingSystem'\n    Remove: Linux\n    Add: Invalid\n  - Path: '/EntryPoint'\n    Remove: \"0x406760:Code_x86_…"}
```

`200`, l'epoch avance, et le modèle est remplacé par un modèle vide
(architecture et OS `Invalid`, point d'entrée supprimé). Après ça, toutes les
analyses du projet échouent en 500. C'est un piège à ne jamais approcher depuis
un service : `set-model` n'a de sens qu'avec un modèle complet et vérifié.

## 6. Recommandation pour le service

1. Pour un `retype` : ne plus passer par `apply-diff`. Émettre
   `emit-single-type-definition` sur le `/type-definition/<id>` du prototype,
   réécrire la déclaration (nom renommé), appeler `edit-c-type`, puis vérifier le
   C régénéré comme le fait déjà `#verifyRetypeC`.
2. Garder `apply-diff` pour les changements scalaires (commentaires, noms,
   primitives).
3. Refuser explicitement (409) un retype structurel qui n'a pas régénéré le C,
   et ne jamais renvoyer 200 sur la seule avancée d'epoch — c'est le faux succès
   qu'on a déjà corrigé une fois.
4. Comparer le diff renvoyé par `edit-c-type` au changement demandé : c'est lui
   qui dit ce que rev.ng a réellement appliqué (il a révélé ici le
   `generic64_t` → `uint64_t` inattendu).

## 7. Repro

Sondes versionnées (aucune n'écrit hors du conteneur) :

- `spike/probes/probe-edit-c-type.py` — émet `type.h`, le réécrit, appelle
  `edit-c-type`, compare la signature C avant/après.
- `spike/probes/probe-apply-diff-vs-edit-c-type.py` — A/B sur la même cible.
- `spike/probes/probe-analysis-keys.py` — découverte des clés de configuration
  d'une analyse par ses messages d'erreur.

## 8. Implémentation dans le service

Le retype d'un **argument** ne passe plus par `apply-diff` quand la forme du
type change : `#retypeArgumentViaC` (service.ts) émet
`emit-single-type-definition`, réécrit la déclaration (typedef renommé
`…_edited`), appelle `edit-c-type`, puis :

1. refuse si le diff ne touche pas l'argument visé ;
2. rétablit par des diffs scalaires les normalisations faites ailleurs
   (`generic64_t` → `uint64_t`) sur les **autres arguments** et sur le
   **type de retour** — sinon le C bouge là où l'utilisateur n'a rien demandé ;
3. vérifie le C régénéré ; si le type voulu porte une primitive Generic, il
   rétablit d'abord cette primitive par un diff scalaire (cas d'une annulation
   vers le type d'origine) ;
4. si le C ne reflète toujours pas le type : **annule** (diff inverse + scalaires)
   et répond 409 `type-ignored` — le modèle revient exactement à son état
   d'avant, jamais de 200 sur la seule avancée d'epoch.

L'annulation et le rétablissement passent par le même chemin (le journal rejoue
un `retype` avec la valeur inverse), donc `undo`/`redo` régénèrent le C.

Mesures : sur un projet où l'argument visé est un pointeur générique, le C passe
de `generic64_t *argument_1` à `uint8_t **argument_1` (200), et l'`undo` ramène
`generic64_t *argument_1`. Sur un projet où l'argument est un `size_t`
(typedef), rev.ng ne régénère pas le C : le service répond 409 et laisse
`edits/current` inchangé.
