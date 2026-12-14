# Contrat — symboles, commentaires, bookmarks, références, Ghidra (bloc G9)

**Fait foi** pour les 4 sous-agents (A Java, B service, C panneau Functions + Bookmarks + `Ctrl+D`, D commentaires, labels,
références, `source` des xrefs). Moteur : **ghidra uniquement** (Rizin inchangé : `422 unsupported-for-engine` sur les
routes nouvelles). Textes d'erreur en anglais. Adresses : le service parle en adresses du service (`0x401234`), la session
Java en adresses **Ghidra** (`0x101234`) ; conversion `serviceToGhidra` / `ghidraToService` (cf. `CONTRACT-types.md`).
Design : `design/ultraviolet/symbols-bookmarks/SPEC.md`. Même schéma que G8 (`CONTRACT-decompiler-advanced.md`) : une
requête de session = une transaction = une sauvegarde ; **`before` / `after` = texte opaque pour le service** (JSON défini par
A, suffisant pour rétablir l'état exact), stocké au journal et renvoyé tel quel à `symbols.restore`.

## 1. Session Java (`UvServer`, nouveau fichier `UvSymbols.java`, ops `symbols.*`)

Lecture = pas de transaction. Écriture : `closeDecompiler()` avant, tout annulé en cas d'échec. Erreur : `{ok:false, body:{code, message}}`.

| Op | Requête | Réponse `body` |
|---|---|---|
| `symbols.tree` | `{}` | `{root: TreeNode, truncated: boolean}` |
| `symbols.labelCreate` | `{address, name}` | `{before, after, name}` |
| `symbols.labelRename` | `{address, name, from?}` (`from` : nom actuel ; défaut = le label principal) | `{before, after, name}` |
| `symbols.labelDelete` | `{address, name?}` (défaut = le label principal) | `{before, after, name}` |
| `symbols.comment` | `{address, kind, text}` (`text:""` efface) | `{before, after}` (texte du commentaire avant / après, `""` = aucun) |
| `symbols.comments` | `{from, to}` (bornes incluses) | `{comments: CommentEntry[]}` (uniquement les adresses qui en portent) |
| `symbols.bookmarks` | `{type?, category?}` | `{bookmarks: Bookmark[]}` |
| `symbols.bookmarkAdd` | `{address, type, category, comment}` | `{bookmark: Bookmark, before, after}` |
| `symbols.bookmarkDelete` | `{bookmarkId}` | `{bookmark: Bookmark, before, after}` |
| `symbols.refAdd` | `{from, to, type, operandIndex}` | `{reference: Reference, before, after}` |
| `symbols.refDelete` | `{from, to, operandIndex}` | `{reference: Reference, before, after}` |
| `symbols.restore` | `{kind, address, state, ...}` voir ci-dessous | `{before, after}` |

```ts
type TreeKind = "global" | "namespace" | "class" | "function" | "method" | "label";
interface TreeNode {
  kind: TreeKind;
  name: string;          // **démanglé** (Ghidra : `Symbol.getName()` après l'analyseur de démanglage ; jamais `_ZN…`)
  address?: string;      // adresse Ghidra (fonction, méthode, label) ; absente pour global / namespace / class
  count?: number;        // nombre de descendants fonction + méthode + label (nœuds interne seulement)
  children?: TreeNode[]; // triés : namespace, class, puis function/method, puis label ; alphabétique dans chaque groupe
}
interface CommentEntry { address: string; eol?: string; pre?: string; post?: string; plate?: string; repeatable?: string; }
interface Bookmark {
  id: string;            // "b<BookmarkId>" (stable tant que le signet existe)
  type: "Note" | "Warning" | "Error" | "Analysis" | "Info";
  category: string;
  address: string;       // Ghidra (le service convertit)
  comment: string;
  readOnly: boolean;
}
interface Reference { from: string; to: string; type: "data" | "call" | "jump"; operandIndex: number; source: "auto" | "manual"; }
```

- **Arbre** : racine `{kind:"global", name:"Global"}`. Espaces de noms Ghidra (`Namespace`) → `namespace` ; `GhidraClass` →
  `class` ; une fonction dans une classe → `method`, dans un namespace / global → `function` ; un label (symbole non-fonction,
  source ≠ `DEFAULT`, ni `FUN_`/`LAB_`/`DAT_` dynamiques) → `label`. Dans un namespace : ses classes, ses sous-namespaces, ses
  fonctions, ses labels. Les noms sont ceux du **gestionnaire de symboles** après l'analyse (C++ : `Foo::bar` → classe `Foo`,
  méthode `bar`). Plafond 20 000 nœuds (`truncated:true`, les labels sautent d'abord). `count` seulement sur les nœuds avec enfants.
- **Labels** (`SymbolTable.createLabel`, `SourceType.USER_DEFINED`, namespace global ; `setPrimary()` sur le nouveau).
  `before` / `after` : JSON `{"labels":[{"name","primary","source","namespace?"}],"function?","functionSource?"}` — tous les labels
  **non-fonction** de l'adresse (liste vide = aucun) ; `function` / `functionSource` si l'adresse est une entrée de fonction (un rename sur
  l'entrée renomme la fonction, donc l'état doit la porter pour être annulable). `labelCreate` : `name-conflict` si le nom existe déjà **à une autre adresse** (le global namespace refuse les
  doublons dans notre usage) ; `label-exists` si le label identique est déjà à cette adresse. `labelRename` : renomme le label
  principal (ou `from`) ; si l'adresse n'a aucun label : `label-not-found`. Une **fonction** a son propre nom : `labelRename`
  sur l'entrée d'une fonction renomme la fonction (comme `rename`), `labelDelete` sur une entrée de fonction → `cannot-delete`.
- **Commentaires** : `kind` ∈ `eol | pre | post | plate | repeatable` ↔ `CommentType.EOL | PRE | POST | PLATE | REPEATABLE`,
  posés sur l'unité de code qui **contient** l'adresse (`getCodeUnitContaining`). `symbols.comments` renvoie, par adresse
  d'unité, les cinq champs distincts (champ absent = pas de commentaire de ce type ; texte multiligne avec `\n`).
  `"comment"` d'une **fonction** (`/function/…`) reste `Function.setComment` (G7), inchangé.
- **Bookmarks** (`BookmarkManager`). `Note` : toujours modifiable. `Warning` / `Error` posés par Ultraviolet : la session stocke
  la catégorie préfixée `uv:` et la **rend sans préfixe** ; `readOnly:false` pour ces seuls signets. Tout le reste
  (`Analysis`, `Info`, `Warning` / `Error` créés par Ghidra) : `readOnly:true`. `bookmarkAdd` : `type` ∈ `Note|Warning|Error`
  sinon `invalid-type` ; un signet (adresse, type, catégorie) existant est **remplacé** (Ghidra) → `before` porte l'ancien
  commentaire. `bookmarkDelete` d'un `readOnly` : `bookmark-read-only`. `before` / `after` : JSON
  `{"address","type","category","comment"}` du signet avant / après (`""` = n'existait pas / n'existe plus).
- **Références** (`ReferenceManager`, `SourceType.USER_DEFINED`). `type` : `data` → `RefType.DATA`, `call` →
  `RefType.UNCONDITIONAL_CALL`, `jump` → `RefType.UNCONDITIONAL_JUMP`. `operandIndex` ≥ 0 (opérande de l'instruction `from` ;
  `-1` = `from` sans opérande, ref « mnémonique »). `refDelete` : seulement `source: manual` (USER_DEFINED), sinon
  `not-manual`. `before` / `after` : JSON `{"from","to","type","operandIndex"}` ou `""`.
- **`symbols.restore`** `{kind, address, state, ...}` rétablit **`state`** (côté voulu) :
  `kind:"label"` → `state` = JSON labels de l'adresse ; `kind:"comment"` + `commentKind` → `state` = texte ;
  `kind:"bookmark"` + `type`, `category` → `state` = JSON signet (`""` supprime) ; `kind:"reference"` + `to`, `operandIndex` →
  `state` = JSON référence (`""` supprime). Rend `{before, after}` de son propre passage.
- Codes d'erreur Java : `invalid-request`, `invalid-address`, `invalid-name`, `invalid-kind`, `invalid-type`, `invalid-reference`,
  `address-not-mapped`, `label-not-found`, `label-exists`, `name-conflict`, `cannot-delete`, `bookmark-not-found`,
  `bookmark-read-only`, `reference-exists`, `reference-not-found`, `not-manual`.

## 2. Service HTTP

Statuts : `invalid-request` `invalid-address` `invalid-name` `invalid-kind` `invalid-type` `invalid-reference` → **400** ;
`label-not-found` `bookmark-not-found` `reference-not-found` → **404** ; `name-conflict` `label-exists` `reference-exists` → **409** ;
`address-not-mapped` `cannot-delete` `bookmark-read-only` `not-manual` → **422** ; moteur autre que ghidra →
`422 unsupported-for-engine`. Toutes les écritures : journal (`edits.json`), `bumpEpoch`, réponse `{ ...résultat, ...editState }`
(comme G8 : `canUndo` / `canRedo`). Valeur identique (`before === after`) → `200` sans entrée de journal.

### 2.1 Labels — `POST /api/uv/edits`

| `action` | `target` | `value` | Effet |
|---|---|---|---|
| `create-name` | `/address/0x401234` | nom | `symbols.labelCreate` |
| `rename-flag` | `/address/0x401234` | nom | `symbols.labelRename` |
| `rename-global` | `/address/0x401234` (idem Rizin) | nom | `symbols.labelRename` (même effet pour Ghidra : une globale = un label) |
| `delete-name` (**nouveau**) | `/address/0x401234` | `""` | `symbols.labelDelete` |

`value` valide : identifiant `[A-Za-z_.$][\w.$@?]*` (≤ 256), sinon `400 invalid-name`. Après l'écriture : **ré-export du
modèle** (`reexport`, comme `noreturn` G7 / `equate` G8) pour que le C, l'ASM et `index/names` voient le nom ; invalide le C
des fonctions du projet. Journal : libellés `Create label foo`, `Rename label a to b`, `Delete label foo` ; cible
`/address/0x401234` ; `before` / `after` = états JSON de la session (opaques). Rejeu : `symbols.restore {kind:"label"}`.

### 2.2 Commentaires — `POST /api/uv/edits` `{action:"comment", target, value, kind?}`

`kind` ∈ `eol | pre | post | plate | repeatable`, **`eol` par défaut** (comportement actuel). `target` = `/address/0x401234`
(les commentaires de fonction `/function/0x…` ignorent `kind` et restent `Function.setComment`). Autre `kind` → `400
invalid-kind`. Rizin : `kind` autre que `eol` → `422 unsupported-for-engine`. Pour Ghidra, **tous** les commentaires d'adresse
passent par `symbols.comment` (y compris `eol`) : `before` = vrai commentaire d'avant (l'ancien code journalisait `""`).
Journal : cible `/address/0x401234` pour `eol`, `/address/0x401234/comment/<kind>` sinon ; `before` / `after` = textes ;
libellé `Comment (pre) at 0x401234`. Après l'écriture : le C de la fonction qui contient l'adresse est invalidé (le décompileur
imprime les commentaires pre/post/eol/plate dans le C) ; **pas de ré-export** (les commentaires sont lus en direct, §2.5).

### 2.3 Bookmarks — `GET` / `POST` / `DELETE /api/uv/bookmarks`

- `GET /api/uv/bookmarks?type=&category=` → `200 { epoch, engine:"ghidra", bookmarks: Bookmark[], counts: {Note,Warning,Error,Analysis,Info: number} }`.
  `Bookmark.address` en adresse du service ; tri adresse croissante, puis type. `type` inconnu → `400 invalid-type`.
- `POST /api/uv/bookmarks` corps `{ address, type: "Note"|"Warning"|"Error", category?: string, comment?: string }` →
  `201 { bookmark, ...editState }`. `category` défaut = `type` ; `comment` défaut `""`. `address` : hex service ou nom de symbole
  connu, sinon `400 invalid-address` (message `Invalid address "0xZZZ": expected hex address or known symbol.`). Remplacement
  d'un signet identique : `200`.
- `DELETE /api/uv/bookmarks?id=b12` → `200 { bookmark, ...editState }` ; `404 bookmark-not-found` ; `422 bookmark-read-only`.
- Journal : `bookmark-add` / `bookmark-delete` (**nouvelles** actions de `Edit.action`), cible `/bookmark/0x401234`,
  libellés `Add bookmark Note at 0x401234`, `Remove bookmark …` ; rejeu `symbols.restore {kind:"bookmark"}`. Pas de ré-export ni
  d'invalidation du C.

### 2.4 Références manuelles — `POST` / `DELETE /api/uv/references`

- `POST /api/uv/references` corps `{ from, to, type: "data"|"call"|"jump", operandIndex: number }` →
  `201 { reference: Reference, ...editState }` (`source:"manual"`). `from` doit être une adresse **mappée** (`422 address-not-mapped`) ;
  `type` inconnu → `400 invalid-type` ; `operandIndex` entier ≥ -1 sinon `400 invalid-reference` ; référence identique déjà
  présente → `409 reference-exists`.
- `DELETE /api/uv/references?from=&to=&operandIndex=` → `200 { reference, ...editState }` ; `404 reference-not-found` ;
  `422 not-manual` (une référence `auto` ne se supprime pas).
- Journal : `reference-add` / `reference-delete`, cible `/reference/0x401234/0x405000/<operandIndex>`, libellés
  `Add data reference 0x401234 → 0x405000` ; rejeu `symbols.restore {kind:"reference"}`. Après l'écriture : **ré-export du
  modèle** (le modèle porte les xrefs) et invalidation du C.

### 2.5 Lecture : arbre, commentaires, xrefs

- `GET /api/uv/symbols/tree` → `200 { epoch, engine:"ghidra", root: TreeNode (adresses du service), truncated }` ; mis en cache par
  `epoch`. Rizin → `422 unsupported-for-engine`.
- **Commentaires dans le flux ASM** : `GET /api/uv/rz/disasm?function=`, `GET /api/uv/disasm/lines?function=` et
  `GET /api/uv/disasm/linear` ajoutent à **chaque ligne** (`RzInstruction`, `DisasmLine`, ligne linéaire) :
  `comments?: { eol?, pre?, post?, plate?, repeatable? }` (champs distincts, jamais fusionnés ; absent si aucun) et
  `repeatedFrom?: Array<{ address: string, text: string }>` (commentaires **repeatable** des adresses que l'instruction
  référence : « propagé dans les xrefs »). `comment` (existant) = `comments.eol`. Lu en direct par `symbols.comments`
  (une requête par appel, bornes = plage des lignes ; session indisponible → champs absents, pas d'erreur).
- **Commentaires dans le C** : ils sont dans le C du décompileur (jetons `c.comment`) ; le C est invalidé à chaque écriture §2.2.
- `GET /api/uv/xrefs/address?address=` : chaque `AddressRef` gagne `source: "auto" | "manual"`, `operandIndex?: number` et
  `comment?: string` (commentaire **repeatable** de l'adresse demandée, répété sur chaque ligne). Le modèle exporté
  (`xrefs[]`) gagne `source` (`"manual"` si `Reference.getSource() == USER_DEFINED`) et `operandIndex`. Le panneau de
  références du C (`xrefs/from`) n'est pas modifié.
- **Labels dans l'ASM** : `RzInstruction.label` reflète les labels utilisateur (via le ré-export).

### 2.6 Capacités (`CAPABILITIES.ghidra`, règle §6 : `capabilities.ts`, `docs/CONTRACT-capabilities.md`, `web/src/test/capabilities.fixture.json`)

- `address: + create-name, delete-name, rename-flag` ; `global: + rename-global, rename-flag` ; `function`: inchangé.
- Nouvelle famille **`symbols`** : ghidra `["tree", "bookmarks", "bookmark-add", "bookmark-delete", "reference-add", "reference-delete", "comment-kinds"]`, rizin `[]`.
- `CapabilityFamily` gagne `"symbols"` (service et web).

## 3. Web

Client partagé : `web/src/api/ghidra-symbols.ts` (types + `ghidraSymbols.tree/bookmarks/addBookmark/removeBookmark/addReference/removeReference`,
`commentEdit`, `labelEdit`, événements `SYMBOLS_CHANGED_EVENT`). Textes de l'UI en anglais, classes réelles de l'app
(`SAVE_CLASS`, `CANCEL_CLASS`, `SECONDARY_CLASS`, `CARD_CLASS`, `Segmented`, champs `h-[26px] rounded-md border border-border bg-well`),
cases à cocher `accent-[var(--color-uv-solid)]`, **aucun titre en majuscules espacées**, aucun nom interne (`SymbolTable`,
`BookmarkManager`, `ReferenceManager`, `session`, `epoch`), aucune nouvelle couleur (tokens existants uniquement :
`iris-bright`, `iris-soft`, `amber`, `mint`, `danger`, `text-dim-fog`, `text-t2/t3`, `border-uv-solid`…).
`Ctrl+D` : `preventDefault()` obligatoire, ne se déclenche pas dans un `<input>` / `<textarea>`, et **ne doit pas** capter `d`
seul (`define-data`, `command-keys.ts`). `Shift+S` (slice, G8) et `Ctrl+Shift+S` (split) restent inchangés.

**Note** : le champ de `symbols.bookmarkDelete` s'appelle `bookmarkId` (et non `id`, qui écraserait l'identifiant de requête du protocole de session).
