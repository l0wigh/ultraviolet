# Notes du bloc Types — preuves par essais réels

Établi le 2026-11-26 sur les binaires de Thomas (`sample-shared`, 1 fonction / 50 variables
locales ; `sample-vm`, 44 fonctions / 140 variables locales), daemon
rev.ng v15 (image épinglée `sha256:aaafb2bc57cdc…`), dans mon propre conteneur
(`uv-types-exp`, ports 7787 et 7788). Les copies des binaires ne sont **pas**
commitées.

## 0. Le mécanisme, tel que rev.ng le documente

`/revng/root/share/doc/revng/user-manual/tutorial/comments-and-local-variables.md`
(§ « Under the hood ») et le schéma `project/model/_generated.py` donnent la
règle, que les essais ci-dessous confirment :

```yaml
Functions:
  - Entry: "0x4000f0:Code_x86_64"
    LocalVariables:
      - Name: value          # le nom
        Type:                # optionnel : force le type
          Kind: PrimitiveType
          PrimitiveKind: Signed
          Size: 8
        Location:            # identité : adresses des instructions qui l'utilisent
          - "0x40010b:Code_x86_64"
```

> « It must match exactly the set rev.ng reports for the variable in the emitted
> artifacts; otherwise this entry is ignored and an automatic name and type are
> used. »

**Conséquence vérifiée** : un `Location` incomplet ne provoque aucune erreur —
rev.ng ignore silencieusement l'entrée (HTTP 200, époque incrémentée, C
inchangé). C'est le piège principal de ce bloc.

## 1. Tableau des cibles

| Cible PTML | Prouvée ? | Chemin du modèle | Diff appliqué | Résultat mesuré |
|---|---|---|---|---|
| `/local-variable/<fn>/<n>` — **nom** | **oui** | `/Functions/<fn>/LocalVariables` (liste) | `Add: {Name: renamed_6, Location: [0x11b5e:Code_x86_64]}` | HTTP 200, époque +1, **`renamed_6` apparaît 5 fois dans le C régénéré** de `0x11a9b` |
| `/local-variable/<fn>/<n>` — **type** | **oui** | idem | `Remove: {Name: vm_counter}` puis `Add: {Name: vm_counter, Type: {…}, Location: […]}` | HTTP 200, `Type` inscrit dans le modèle, C régénéré avec le nouveau type |
| `/segment/<n>` — nom (variable globale) | **oui** | `/Segments/<StartAddress>/Name` | `Remove: ''`, `Add: seg_test` | HTTP 200, `Name: seg_test` relu dans le modèle |
| `/cabi-argument/…` — nom | **oui** | `/TypeDefinitions/<id>-CABIFunctionDefinition/CABIFunctionDefinition::Arguments/<i>/Name` | `Remove: s`, `Add: buffer` | HTTP 200, `Name: buffer` dans la définition 25 |
| `/cabi-argument/…` — type | **oui** | `…/Arguments/<i>/Type` | `Remove: {PointerType…Size 1, IsConst}`, `Add: {…Size 4}` | HTTP 200, argument 0 devenu `int32_t *` |
| `/return-value/…` — type | **oui** | `/TypeDefinitions/<id>-CABIFunctionDefinition/CABIFunctionDefinition::ReturnType` | `Remove: {Signed, 4}`, `Add: {Unsigned, 8}` | HTTP 200, `ReturnType: Unsigned 8` relu |
| `/struct-field/…` | **non éprouvée** | `/TypeDefinitions/<id>-StructDefinition/…StructDefinition::Fields/<i>/<champ>` (schéma) | — | aucun binaire de test ne porte de cible `/struct-field/` avec `editType` (`sample-vm` : `rename` seul) → **refusée** en `422 unsupported-target` |
| prototype de `/function/…` (type de retour direct) | **non retenue** | le prototype est un `DefinedType` vers une `CABIFunctionDefinition` | — | la voie prouvée passe par la `CABIFunctionDefinition` (`/return-value/…`), pas par le prototype : on ne l'active pas |

### Chemins refusés par rev.ng (mesurés, pas devinés)

| Chemin essayé | Message exact |
|---|---|
| `/Segments/0/Name` | `` Path not present: /Segments/:Invalid/Name `` — les segments sont **clés par `StartAddress`**, pas par index |
| `/Functions/<fn>/Prototype/ReturnType` | `` unknown key 'Add' `` — le prototype est une référence de type, pas une structure de retour |
| `/TypeDefinitions/0-CABIFunctionDefinition/CABIFunctionDefinition::ReturnType` avec `Remove: ''` | `` not a mapping `` / `` No concrete type for Kind `` — `Remove` doit décrire le `Type` courant |
| `LocalVariables` avec `Remove: ''` | `` not a mapping `` |
| `LocalVariables` avec `Remove: {}` | `` missing required key 'Name' `` |
| `LocalVariables` avec `Remove: []` | `` not a mapping `` |
| `LocalVariables` : `Remove: {Name: inexistant}` | `` Subtree removal failed `` |
| `LocalVariables` : `Add` d'un `Name` déjà présent, sans `Remove` | `` Subtree addition failed `` — **le type se change en retirant puis en ajoutant** |

### Forme normalisée renvoyée par rev.ng

Quand on envoie un `Type` complet, rev.ng **le décompose lui-même** en chemins
scalaires et renvoie le diff normalisé :

```json
{"epoch":17,"diff":"---\nChanges:\n  - Path: '/TypeDefinitions/25-CABIFunctionDefinition/CABIFunctionDefinition::ReturnType/PrimitiveType::PrimitiveKind'\n    Remove: Signed\n    Add: Unsigned\n  - Path: '.../ReturnType/PrimitiveType::Size'\n    Remove: 4\n    Add: 8\n...\n"}
```

C'est ce qui permet à l'undo d'être exact : il suffit d'inverser les feuilles.

## 2. Étendue réelle du mécanisme « Location » (limite à connaître)

Sur `sample-shared`, **les 50 variables locales ont exactement le même `Location`**
(`[0x40010b:Code_x86_64]`) : le binaire n'a qu'une instruction qui les touche
toutes. Conséquence mesurée : typage d'une variable ⇒ **les 50 deviennent
`int32_t *`** dans le C. Ce n'est pas un défaut du service : rev.ng ne peut pas
distinguer deux variables de même `Location`. Sur `sample-vm`, 79 des 140
variables ont un `Location` à une seule instruction, et le renommage n'affecte
que la variable visée (5 occurrences dans le C).

Le service extrait le `Location` du PTML : pour chaque occurrence de
`/local-variable/<fn>/<n>`, il prend **toutes** les instructions ancêtres qui
appartiennent à `<fn>` (une variable peut apparaître dans un fragment inliné
d'une autre fonction, dont les adresses ne comptent pas).

## 3. Primitifs acceptés (vérifiés par diff)

`void` (retour seulement, taille 0), `int8_t`/`uint8_t` (1), `int16_t`/`uint16_t`
(2), `int32_t`/`uint32_t` (4), `int64_t`/`uint64_t` (8), `float` (4),
`double` (8), `generic8_t`/`generic16_t`/`generic32_t`/`generic64_t` (1/2/4/8).
Le schéma impose `Size ∈ {1,2,4,8,16}` pour les entiers, `{4,8}` pour les
flottants, et 0 pour `void`.

Références de type : `{Kind: PrimitiveType, PrimitiveKind, Size}`,
`{Kind: PointerType, PointerSize: 8, PointeeType: …}`,
`{Kind: DefinedType, Definition: "/TypeDefinitions/<id>-<Kind>"}`,
`{Kind: ArrayType, ElementCount, ElementType: …}`, plus `IsConst: true` à
n'importe quel niveau (`const char *` = `PointerType → PrimitiveType Signed 1
avec IsConst`).
