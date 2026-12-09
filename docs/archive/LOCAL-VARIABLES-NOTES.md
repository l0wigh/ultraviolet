# Variables locales rev.ng : ce que le modèle permet (et ne permet pas)

Enquête sur un conteneur dédié (`ultraviolet:integ`), projet neuf `/bin/ls`
(sha256 `833d6f9c…`), fonction `/function/0x404c00:Code_x86_64`. Ce document dit
où vivent les variables locales dans le modèle rev.ng, ce que `edit-c-type`
change réellement, et pourquoi le service refuse (409) au lieu d'accepter.

## 1. Où sont les variables locales

Le modèle attache à chaque fonction un **struct de frame** :

```
- Entry: "0x404c00:Code_x86_64"
  StackFrame:
    Type:
      Kind: DefinedType
      Definition: '/TypeDefinitions/908-StructDefinition'
```

`emit-single-type-definition` sur `/type-definition/908-StructDefinition` rend
la définition éditable, où les variables de pile apparaissent comme des champs :

```c
struct _SINGLETON _PACKED _SIZE(168) struct_908 {
  union_977 *offset_0 _STARTS_AT(0);
  union_1349 offset_8 _STARTS_AT(8);
  generic32_t offset_16 _STARTS_AT(16);
  ...
  generic8_t offset_63 _STARTS_AT(63);
  struct_1019 offset_80 _STARTS_AT(80);
};
```

et le C décompilé les lit comme des champs de la variable de frame :

```c
struct_908 stack;
stack.offset_40 = -1UL;
stack.offset_63 = 0;
if (stack.offset_63) { … }
```

À côté, le C contient des **temporaires** `var_N`, qui ne sont pas des champs du
struct (`/local-variable/0x404c00:Code_x86_64/3` → `var_15`) :

```c
uint32_t var_15;
var_15 = stack.offset_28;
```

Deux familles, donc : les champs du frame (`stack.offset_N`) et les temporaires
(`var_N`, exposés en `/local-variable/…`).

## 2. `edit-c-type` sur le struct de frame

Essai : `generic8_t offset_63` → `int8_t offset_63`, struct renommé
`struct_908_edited` (obligatoire : l'analyse compile le C **en plus** de
l'entête existant, même nom ⇒ `typedef redefinition`).

```
edit-c-type -> 200 {"epoch":9,"diff":"…/StructDefinition::Name Remove: '' Add: struct_908_edited …
                             …/Arguments|Fields/… …"}
entête après : ['uint64_t offset_40 _STARTS_AT(40);', 'int8_t offset_63 _STARTS_AT(63);']
C : 22 lignes modifiées
  -  struct_908 stack;
  +  struct_908_edited stack;
  -    generic32_t var_4 = stack.offset_16;
  +    uint32_t var_4 = stack.offset_16;
  -    generic64_t var_5;
  +    uint64_t var_5;
```

Trois effets, dont **deux non voulus** :

1. le nom du type de frame change dans tout le C (`struct_908_edited`) ;
2. **tous** les champs `genericNN_t` du struct deviennent `uintNN_t`
   (`generic64_t offset_40` → `uint64_t offset_40`) : `generic64_t` n'existe pas
   en C, l'import le normalise ;
3. les accès `stack.offset_63` eux-mêmes ne changent pas d'écriture — seuls les
   temporaires dérivés changent de type.

Autrement dit : changer un champ de frame par `edit-c-type` modifie le C, mais
pas au bon endroit, et en renommant le type de frame. Ce n'est pas une édition
localisée.

## 3. Retype d'une variable locale (`/local-variable/…`)

Le service écrit l'entrée `/Functions/<fonction>/LocalVariables`
(`map-remove` + `map-add` avec `Name`, `Type`, `Location`) puis vérifie le C.
Mesures sur `ls` :

| cible | type courant | retype | résultat |
|---|---|---|---|
| `/local-variable/0x404c00:…/21` (`var_0`) | `generic64_t` | `uint32_t` | **409 `shared-location`** : la variable partage ses adresses avec une autre, rev.ng appliquerait le changement aux deux |
| `…/0` (`var_34`), `…/1` (`var_45`), `…/2` (`var_21`) | — | `uint32_t` | **409 `type-ignored`** : le C ne suit pas |
| `…/3` (`var_15`) | `uint32_t` | `uint16_t` | **409 `type-ignored`** — C avant `uint32_t var_15;`, C après `uint32_t var_15;` |
| `…/3` (`var_15`) | `uint32_t` | `uint32_t` | 200, aucun changement (même valeur : entrée d'historique vide) |

Brut, pour `var_15` :

```
current avant : {'name': 'var_15', 'type': 'uint32_t'}
C avant       : ['uint32_t var_15;']
retype uint16_t : 409
C après       : ['uint32_t var_15;'] | current: uint32_t
undo          : 409    (rien dans l'historique)
```

## 4. Conclusion et comportement du service

- **Les variables locales ne se retypent pas** avec ce moteur : rev.ng conserve
  le type qu'il a inféré pour un temporaire, et passer par le struct de frame
  renomme le type et normalise tous les champs génériques.
- Le service **refuse** donc, avec un code explicite :
  - `409 shared-location` quand la variable partage ses adresses avec une autre
    (rev.ng appliquerait le changement aux deux) ;
  - `409 type-ignored` quand le C régénéré ne reflète pas le type demandé
    (`#declaredType` sur le C, puis annulation du diff).
- Rien n'entre dans l'historique dans ces cas : `canUndo` reste faux, et
  `edits/current` garde le type réel.
- Le point 4 du brief (« sinon faire refuser proprement ») est donc le
  comportement retenu, avec les deux codes ci-dessus.

## 5. Ce qu'il faudrait pour aller plus loin

- Éditer le champ de frame **sans renommer le type** : il faudrait que rev.ng
  accepte un import qui remplace la définition au même nom (aujourd'hui
  `typedef redefinition`), ou un artefact d'édition dédié.
- Restaurer ensuite, champ par champ, les primitives `Generic` normalisées
  (comme pour les arguments, `service/src/revng-ctype.ts`), pour que seul le
  champ visé change — faisable, mais le C ne montrerait toujours pas le type du
  temporaire, qui est la cible de l'utilisateur.

Sondes : `spike/probes/probe-local-types.py`, `spike/probes/probe-local-frame-field.py`.
