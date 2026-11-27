# Smoke réel — bloc Types (`ultraviolet-types-3`)

Conteneur de test **`uv-types-smoke`** (image `ultraviolet:backend-types` construite depuis la
branche `feat/types-service`), volume `uv-types-smoke-data`, `127.0.0.1:7786`.
**`ultraviolet` (7777), `uv-integ` (7778) et `ultraviolet:local` n'ont pas été touchés.**
Binaire : copie de `sample-vm` (non commitée).

## 0. Préparation

```console
  upload HTTP 201
  analyse ready
  open HTTP 200
  index prêt
```

## 1. Bug 1 — la séquence d'édition et son historique

Séquence demandée, sur la fonction `0x10af6` :

```console
  rename /local-variable/0x10af6:Code_x86_64/15 = sv_local          → HTTP 200 (ok), epoch 8
  retype /local-variable/0x10af6:Code_x86_64/15 = int32_t *         → HTTP 409 (type-ignored)
  retype /cabi-argument/364-CABIFunctionDefinition/0 = uint8_t *    → HTTP 200 (ok), epoch 10
  retype /return-value/364-CABIFunctionDefinition = uint64_t        → HTTP 200 (ok), epoch 11
```

Le renommage est bien appliqué (le C affiche `sv_local`) ; le `retype` de la variable locale est
**refusé** parce que rev.ng conserve le type inféré (§3), donc il n'entre pas dans l'historique.
Il reste donc trois éditions, et l'historique suit exactement :

```console
  undo 1 → HTTP 200 (ok)
  undo 2 → HTTP 200 (ok)
  undo 3 → HTTP 200 (ok)
  undo 4 → HTTP 409 (nothing-to-undo)
  redo 1 → HTTP 200 (ok)
  redo 2 → HTTP 200 (ok)
  redo 3 → HTTP 200 (ok)
  redo 4 → HTTP 409 (nothing-to-redo)
```

C'était le bug : l'undo répondait `409 history-conflict` dès la première annulation parce que le
contrôle lisait `null` là où `/edits/current` donnait le type. Correctif : **un seul lecteur**
(`currentValue`, qui délègue à `currentType` pour un `retype`) sert le contrôle d'undo/redo,
`/edits/current` et le `before` des éditions.

Extraits de C correspondants :

```c
// après les trois éditions (et après redo)
uint64_t function_0x10af6_Code_x86_64(uint8_t *argument_0, generic64_t argument_1, …) {
            int32_t sv_local = fseek((FILE_6 *) var_11, stack.offset_0, 0);
            if (sv_local) {

// après les trois undo
generic64_t function_0x10af6_Code_x86_64(generic64_t argument_0, generic64_t argument_1, …) {
  struct_367 var_0 = function_0x10e27_Code_x86_64(…);
```

## 2. Bug 2 — le type d'une variable locale a-t-il un effet ?

Essai **direct sur le daemon** (sans le service), sur `/local-variable/0x10af6:Code_x86_64/15`,
`Location = 0x10c5b` :

```console
== A. renommage seul (contrôle)
  apply → HTTP 200
   déclaration vue : int32_t probe_name = fseek((FILE_6 *) var_11, stack.offset_0, 0);

== B/C/D. même entrée avec un Type (int64_t, uint32_t, int32_t *)
  apply → HTTP 500      (l'entrée existe déjà : rev.ng refuse un ajout sans retrait)

== Remove puis Add avec Type int64_t (le chemin du service)
  apply → HTTP 200
  diff normalisé par rev.ng :
    Path: '/Functions/0x10af6:Code_x86_64/LocalVariables/probe_name/Type'
    Add:  {Kind: PrimitiveType, PrimitiveKind: Signed, Size: 8}
   C : int32_t probe_name = fseek((FILE_6 *) var_11, stack.offset_0, 0);
```

**Réponse** : rev.ng **inscrit** le `Type` dans le modèle (le diff normalisé le prouve) mais ne
l'applique pas toujours au C. Sur cette variable — initialisée par un appel qui renvoie
`int32_t` — le type affiché reste `int32_t` : le `Name` est honoré, le `Type` est ignoré.

En revanche, sur d'autres variables de la même fonction, le type **prend** ; c'est mesuré
variable par variable (§3) — la condition exacte dépend de la variable (taille/initialisation) et
n'est pas documentée par rev.ng.

## 3. Vérification d'effet, sur plusieurs variables et plusieurs types

```console
  /local-variable/0x10af6:Code_x86_64/15 → int64_t    : HTTP 409 (type-ignored)
  /local-variable/0x10af6:Code_x86_64/15 → uint32_t   : HTTP 409 (type-ignored)
  /local-variable/0x10af6:Code_x86_64/15 → int32_t *  : HTTP 409 (type-ignored)
  /local-variable/0x10af6:Code_x86_64/2  → int64_t    : HTTP 409 (type-ignored)
  /local-variable/0x10af6:Code_x86_64/2  → uint32_t   : HTTP 409 (type-ignored)
  /local-variable/0x10af6:Code_x86_64/2  → int32_t *  : HTTP 409 (type-ignored)
  /local-variable/0x10af6:Code_x86_64/6  → int64_t    : HTTP 200 (ok)
  /local-variable/0x10af6:Code_x86_64/6  → uint32_t   : HTTP 409 (type-ignored)
  /local-variable/0x10af6:Code_x86_64/6  → int32_t *  : HTTP 200 (ok)
  /local-variable/0x10af6:Code_x86_64/9  → int64_t    : HTTP 200 (ok)
  /local-variable/0x10af6:Code_x86_64/9  → uint32_t   : HTTP 200 (ok)
  /local-variable/0x10af6:Code_x86_64/9  → int32_t *  : HTTP 409 (type-ignored)
```

Le service relit le C de la fonction après `apply-diff` : si le type déclaré n'est pas celui
demandé, il **annule le diff** et répond `409 type-ignored` avec le type réellement conservé
(`rev.ng kept the inferred type int32_t for this variable.`). Aucun changement qui « réussit »
sans effet visible.

## 4. Cause des deux bugs et correctifs

| Bug | Cause | Correctif |
|---|---|---|
| 1. undo/redo en `409 history-conflict` | le contrôle appelait `currentValue(target, action, model)`, qui ne gérait que `rename` et `comment` : pour un `retype`, il renvoyait `null`, alors que `/edits/current` lisait le type dans le modèle | **un seul lecteur** : `currentValue` délègue à `currentType` pour `retype` ; `#stepHistory`, `/edits/current` et le `before` des éditions passent tous par lui, avec le même contexte de variables locales |
| 2. type de variable locale sans effet | rev.ng inscrit `LocalVariables/.../Type` mais garde parfois le type inféré ; le service ne vérifiait pas l'effet (et mon contrôle comparait le type à un **nom de variable**, donc il ne trouvait jamais la déclaration) | vérification après `apply-diff` : relecture du C, comparaison avec le type demandé, **annulation** du diff et `409 type-ignored` sinon |
