# Contrat — attributs de fonction et frame de pile, Ghidra (bloc G7)

**Fait foi** pour les 4 sous-agents (A Java, B service, C panneau Function + menu, D reliquats G6). Moteur : **ghidra
uniquement** (rizin garde `set-cc` / `noreturn` / `clear-noreturn` via `rizin/function`, inchangé). Messages d'erreur en
anglais. Adresses : le service parle en adresses du service (`0x406920`), la session Java en adresses **Ghidra**
(`0x106920`) — conversion par `toGhidraTarget` / `ghidraToService` (cf. `CONTRACT-types.md`).

## 1. Session Java (`UvServer`, nouveau fichier `UvFunction.java`, ops `function.*` et `types.targetType`)

Même discipline que `types.*` : lecture seule = pas de transaction ; écriture = une requête = une transaction = une
sauvegarde, tout annulé en cas d'échec. `closeDecompiler()` avant une écriture. Erreur : `{ok:false, body:{code, message}}`.

| Op | Requête | Réponse `body` |
|---|---|---|
| `function.info` | `{function: "0x106920"}` | `FunctionInfo` |
| `function.set` | `{function, attribute, value}` | `{attribute, before, after, info: FunctionInfo}` |
| `function.frame` | `{function}` | `FrameBody` |
| `function.frameEdit` | `{function, action, offset, name?, type?, variable?}` | `{action, offset, before: FrameVariable\|null, after: FrameVariable\|null}` |
| `types.targetType` | `{target}` (cible en adresse Ghidra) | `{path, name, kind, text, editable}` |

```ts
interface FunctionInfo {
  address: string;               // "0x106920" (Ghidra) ; le service renvoie l'adresse du service
  name: string;
  callingConvention: string;     // Function.getCallingConventionName() : "__cdecl", "unknown", "default"…
  callingConventions: string[];  // ["unknown","default", …getCompilerSpec().getCallingConventions() noms]
  noReturn: boolean;             // Function.hasNoReturn()
  inline: boolean;               // Function.isInline()
  varArgs: boolean;              // Function.hasVarArgs()
  isThunk: boolean;
  signature: string;             // même forme que le champ `signature` du modèle
}
interface FrameVariable {
  offset: number;                // décalage dans le frame (signé : < 0 locales, ≥ parameterOffset paramètres)
  name: string;
  type: string;                  // texte du type (`int`, `char *`, `Circle`…)
  size: number;                  // octets
  kind: "param" | "local";
  comment?: string;
}
interface FrameBody {
  address: string; name: string;
  frame: { localSize: number; parameterSize: number; parameterOffset: number;
           returnAddressOffset: number; growsNegative: boolean };
  variables: FrameVariable[];    // variables à stockage PILE, triées par offset croissant
}
```

- `function.set` `attribute` ∈ `"callingConvention"` (`value`: nom, doit être dans `callingConventions`, sinon
  `invalid-value`) | `"noReturn"` | `"inline"` | `"varArgs"` (`value`: booléen JSON). `before` / `after` : la valeur
  (chaîne ou booléen). Aucun changement (`before === after`) : réponse `ok`, rien d'écrit.
- `function.frameEdit` `action` : `"rename"` (`offset`, `name`), `"retype"` (`offset`, `type` — même résolveur de
  types que `types.apply`), `"create"` (`offset`, `name`, `type` ; la taille vient du type ; stockage pile),
  `"delete"` (`offset`), `"restore"` (`offset`, `variable`: `FrameVariable | null` — état voulu à cet offset :
  `null` = supprimer, sinon créer ou aligner nom + type ; sert au undo/redo). `before` / `after` = la variable à cet
  offset avant / après (`null` = absente).
- `types.targetType` : le **type de base** (pointeurs, tableaux et typedefs vers un pointeur retirés) de la cible
  `/function/0x…/local/<nom>`, `/param/N`, `/return`, `/global/0x…`, `/address/0x…` (donnée), `/type/<nom>/field/N`.
  `path` = chemin de type du programme (`/auto/astruct`), `text` = le type affiché de la cible (`Circle *`),
  `editable` = `true` si c'est un struct / union / enum / typedef du programme (`kind` comme `TypeKind`). Erreurs :
  `unsupported-target`, `type-not-found` (cible sans type exploitable).
- Codes d'erreur des ops `function.*` (statuts HTTP choisis par B) : `function-not-found` (404), `invalid-value` (400),
  `invalid-name` (400), `invalid-type` (400), `invalid-offset` (400), `variable-not-found` (404),
  `variable-exists` (409, `create` sur un offset occupé ou chevauchant), `name-conflict` (409), `unsupported-attribute` (400).

## 2. HTTP (service, B) — projet ghidra actif, sinon `422 unsupported-for-engine` ; erreurs `{error:{code,message}}`

Toutes les écritures : entrée de **journal** (undo / redo du `POST /api/uv/undo` / `redo` existants), ré-export du
modèle (le C des appelants change), `epoch` augmente, corps = résultat + champs `EditState` (`epoch`, `undo`, `redo`,
`canUndo`, `canRedo`), comme `ghidraEditState`.

### 2.1 `POST /api/uv/edits` — nouvelles actions

| `action` | `value` | `target` | Journal (`before` → `after`) |
|---|---|---|---|
| `set-cc` | nom de convention | `/function/0x…[:espace]` (ou `/address/0x…` = entrée de fonction) | nom → nom |
| `noreturn` | `""` | idem | `"false"` → `"true"` |
| `clear-noreturn` | `""` | idem | `"true"` → `"false"` |
| `inline` | `"true"` \| `"false"` | idem | `"true"`/`"false"` |
| `varargs` | `"true"` \| `"false"` | idem | `"true"`/`"false"` |

Réponse 200 : `{action, target, before, after, engine:"ghidra", code:null, …EditState}`. Valeur identique à l'actuelle :
200 **sans** entrée de journal (comme `rename`). Erreurs : `400 invalid-value` (convention inconnue ou booléen mal
formé), `404 function-not-found`, `409 already-noreturn` / `not-noreturn` (comme Rizin), `422 unsupported-target`.
Undo = `function.set` avec `before` ; redo = avec `after`. Le C de l'**appelant** doit être ré-exporté (c'est tout
l'intérêt de `noreturn`).

### 2.2 Lecture
- `GET /api/uv/functions/<id>/attributes` → `FunctionInfo` (adresse du service). `<id>` = adresse `0x406920`, ou
  `/function/0x406920:ram` encodé (`encodeURIComponent`) ; les deux sont acceptés. `404 function-not-found`.
- `GET /api/uv/functions/<id>/frame` → `FrameBody` (adresse du service ; le reste inchangé).
- `GET /api/uv/types/target?target=<PTML>` → `{path, name, kind, text, editable}` (session `types.targetType`).
  Segment réservé `target` (en plus de `apply`, `auto-struct`, `parse-header`, `archives`). `404 type-not-found`,
  `422 unsupported-target`.

### 2.3 `POST /api/uv/functions/<id>/frame`
Corps `{action: "rename"|"retype"|"create"|"delete", offset: number, name?: string, type?: string}`.
Réponse 200 : `{action, offset, before: FrameVariable|null, after: FrameVariable|null, frame: FrameBody, …EditState}`.
Journal : `action` = `frame-rename` | `frame-retype` | `frame-create` | `frame-delete`, `target` =
`/function/0x406920/frame/<offset>` (adresse service), `before` / `after` = `JSON.stringify(FrameVariable|null)`.
Undo / redo = `function.frameEdit` `restore` avec le côté voulu. Erreurs : `400 invalid-request` (champ manquant),
puis les codes de session ci-dessus.

### 2.4 `CAPABILITIES.ghidra`
- `function` : `["rename","comment","signature","create-function","delete-function","set-cc","noreturn","clear-noreturn","inline","varargs","attributes","frame","edit-frame"]`
  (**pas** `info` : c'est la lecture Rizin `rizin/function`, que l'UI Ghidra n'appelle pas).
- `type` : ajouter `"target-type"`.
- Rizin : inchangé (`inline`, `varargs`, `attributes`, `frame`, `edit-frame`, `target-type` absents).
- La fixture web de capacités et `CONTRACT-capabilities.md` suivent.

## 3. Web (C et D) — client partagé `web/src/api/ghidra-function.ts` (déjà écrit, ne pas le réécrire)

`ghidraFunction.attributes(id)`, `.frame(id)`, `.frameEdit(id, body)`, `.set(action, target, value)` (via
`POST /edits`), `ghidraTypes.targetType(target)` (dans `ghidra-types.ts`), évènement `uv:function-changed`
(`notifyFunctionChanged()`) émis après toute écriture ; `Workspace.tsx` y recharge le C comme pour `uv:types-changed`.

- **C** : `FunctionPanel.tsx` (+ tests), touche `F` (libre : `RizinWorkspace` gère `h r ; g espace x E y n t Tab`),
  menu contextuel Ghidra : « Calling convention » (sous-menu), « Mark as noreturn » / « Clear noreturn », « Create
  function here… » dans le C **et** l'ASM Ghidra, reprise du repli sur la cible `/function/0x…` du PR #98 pour
  Delete. Textes UI en anglais.
- **D** : « Edit type… » depuis le C (cible → `ghidraTypes.targetType` → `StructEditorDialog`/éditeur du type ; masqué si
  `editable` est faux), `T` et glisser-déposer d'un type sur une ligne de données du Listing ASM (`/address/0x…`,
  `types.apply` accepte déjà `/address/0x…`).
- C et D modifient tous deux `RizinWorkspace.tsx` : **hunks minimaux**, le code neuf va dans de nouveaux fichiers ;
  Orion résout les conflits.


## Notes d'implémentation du service (G7, sous-agent B)

Code : `service/src/engines/ghidra-function.ts` (logique pure), câblage dans `service/src/service.ts`
(`typesTarget`, `functionAttributes`, `functionFrame`, `functionFrameEdit`, `#functionEdit`, `#functionStep`), routes dans
`service/src/app.ts` (`functionsRoute`, segment réservé `target` de `typesRoute`). Tests : `service/test/ghidra-function.test.ts`
(pur), `service/test/ghidra-function-routes.test.ts` (routes sur la session simulée `test/ghidra-function-fake-store.ts`).

| Route / action | Fonction du service | Opération de session |
|---|---|---|
| `POST /edits` `set-cc` `noreturn` `clear-noreturn` `inline` `varargs` (ghidra) | `#functionEdit` | `function.set` |
| `GET /functions/<id>/attributes` | `functionAttributes` | `function.info` |
| `GET /functions/<id>/frame` | `functionFrame` | `function.frame` |
| `POST /functions/<id>/frame` | `functionFrameEdit` | `function.frameEdit`, puis `function.frame` |
| `GET /types/target` | `typesTarget` | `types.targetType` |
| undo / redo des entrées G7 | `#functionStep` | `function.set` (côté voulu) ou `function.frameEdit` `restore` |

Choix là où le contrat est muet ou ambigu :
- **`noreturn` / `clear-noreturn` sur une valeur identique** : le contrat dit à la fois « valeur identique → 200 sans journal » et
  « `409 already-noreturn` / `not-noreturn` (comme Rizin) ». Retenu : ces deux actions répondent `409` (comme Rizin) ; `set-cc`, `inline`,
  `varargs` et les `frameEdit` sans changement répondent `200` sans entrée de journal ni ré-export.
- **Erreurs de la session** : `function.*` suit la règle de `types.*` dans `ghidra-engine.ts` (une erreur métier de la session ne la
  tue pas et n'ouvre pas de repli) ; le code HTTP vient de `FUNCTION_ERROR_STATUS`, puis `TYPE_ERROR_STATUS` pour `types.targetType`.
- **Journal** : `before` / `after` d'un attribut = le texte de la valeur (`"__cdecl"`, `"true"`) ; d'une variable du frame =
  `JSON.stringify(FrameVariable | null)`. Le rejeu n'utilise que le journal, jamais l'état courant.
- **Corps de `POST …/frame`** : `offset` doit être un entier JSON ; `rename`/`create` exigent `name`, `retype`/`create` exigent `type`
  (`400 invalid-request` sinon, sans appel à la session).
- **`<id>` illisible** (ni `0x…` ni `/function/0x…`) : `400 invalid-request`. Route inconnue sous `/functions/` : `404 not-found`.
- **`web/src/test/capabilities.fixture.json`** mis à jour (le test de capacités du service la compare à `CAPABILITIES`). Les tests web
  `lib/capabilities.test.ts` (`canDo(ghidra,"function","noreturn")` attendu faux) et `screens/capabilities-menu.test.tsx` (menu fonction
  ghidra sans noreturn ni convention) reposent sur l'ancienne table : à ajuster par C.
