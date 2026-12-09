# Ultraviolet — bloc Types : contrat entre le service et l'interface

Rédigé par le superviseur le 2026-11-26. Décision de Thomas : on lance ce bloc avec
une **preuve d'abord**, puis le renommage et le typage des variables, plus le typage des arguments et du type
de retour. Ce document fait foi pour les deux agents, et tout changement passe par le superviseur.
`CONTRACT-edit.md` reste valable : ce bloc l'étend (mêmes routes `/api/uv/edits`, même historique
undo/redo).

## Hors périmètre
Créer ou modifier une structure, une union ou un enum (ajouter un champ, etc.), et créer un nouveau type nommé.
On ne fait qu'**appliquer des types existants** ou des expressions construites à partir d'eux
(pointeur, tableau, qualificatif `const`).

## Constat de départ (superviseur, lecture seule, binaires de Thomas)
- `sample-vm` (44 fonctions) : le PTML `emit-c` déclare `rename,editType` sur 581 cibles
  `/local-variable/…`, sur des cibles `/stack-frame-variable/…`, `/segment/…` (globales),
  `/cabi-argument/…`, `/function/…`, `/dynamic-function/…` et `/type-definition/…`.
  Les cibles `/struct-field/…` ne portent que `rename`.
- `sample-shared` (1 fonction) : 104 cibles `/local-variable/<fn>/<n>` (`var_0`, `var_1`…), avec `rename,editType`.
- Dans les deux cas, le modèle YAML ne contient **aucune** clé `LocalVariables` ni `StackFrameType` :
  le modèle est régénéré à chaque analyse, variables comprises, et l'endroit où un nom ou un type doit
  être écrit pour être conservé était le premier point à prouver.
- Copies des binaires : `samples/`
  (`sample-shared`, `sample-vm`). Ce sont les binaires de Thomas : ne pas les commiter.

## Extension des intentions (`POST /api/uv/edits`)
| Action | Corps | Cibles |
|---|---|---|
| `rename` (étendu) | `{"action":"rename","target","value"}` | plus `/local-variable/…`, `/stack-frame-variable/…`, `/segment/…`, `/struct-field/…` **si c'est prouvé** |
| `retype` (nouveau) | `{"action":"retype","target","value":"<expression de type C>"}` | `/local-variable/…`, `/stack-frame-variable/…`, `/segment/…`, `/cabi-argument/…`, et le type de retour via `/return-value/…` ou via le prototype de `/function/…`, **si c'est prouvé** |

`Edit.action` devient `"rename" | "comment" | "retype"`. Pour `retype`, `before` et `after` sont l'expression
de type sous forme de texte (`"int32_t"`, `"const char *"`), et `label` vaut par exemple
`"Retype var_3: generic64_t → int32_t *"`.

### Expression de type acceptée
`<nom de type> [const] [*…] [ [N] ]`, par exemple : `int32_t`, `uint8_t *`, `const char *`, `struct_767 *`,
`uint8_t[16]`, `char **`.
- Le nom doit désigner un type **qui existe** : un primitif du moteur (le service établit la liste exacte, du type
  `int8_t`…`uint64_t`, `generic*_t`, `float*`, `void`, `bool` selon ce que le modèle accepte) ou un type
  nommé du modèle (`TypeDefinitions`). Sinon : `400 unknown-type`, avec un message qui cite le nom.
- Une syntaxe invalide donne `400 invalid-type`. `void` est interdit seul, sauf pour un type de retour.
- Une taille incompatible (par exemple un argument de 8 octets retypé en tableau de 64), si le moteur la refuse :
  `409 type-conflict`, avec le message du moteur reformulé en anglais.

## Nouvelle route
| Méthode | Route | Réponse |
|---|---|---|
| GET | `/api/uv/types` | `{ epoch, types: TypeEntry[] }` (pour l'autocomplétion) |
| GET | `/api/uv/edits/current?target=<location>` | `{ target, name?: string, type?: string }` : valeur courante, pour préremplir les champs |

```ts
type TypeEntry = {
  name: string;           // "int32_t", "struct_767", "size_t"
  kind: "primitive" | "struct" | "union" | "enum" | "typedef" | "function";
  size?: number;          // octets, si connu
};
```

## Règles
- Undo et redo de `retype` suivent le même mécanisme que `rename` : diff inverse et contrôle `history-conflict`.
- Une cible qui n'est pas prouvée reste en `422 unsupported-target`, avec un message qui dit ce qui manque.
  **Aucune cible n'est activée sans preuve réelle.**
- **`409 type-ignored`** (avenant du 2026-11-26) : le moteur inscrit le `Type` d'une `LocalVariable` dans le
  modèle mais conserve parfois le type qu'il a inféré ; le C ne change alors pas. Le service relit le C
  après application, **annule l'édition** et répond
  `409 {"error":{"code":"type-ignored","message":"The engine kept the inferred type int32_t for this variable."}}`.
  Aucune édition ne « réussit » sans effet visible. Mesuré à l'époque sur `sample-vm` : 7 refus et 5 succès sur 12
  combinaisons variable × type (`docs/archive/smoke-types.md` §3).
- **`409 shared-location`** (avenant du 2026-11-26) : avant d'appliquer un `rename` ou un `retype` sur
  `/local-variable/…`, le service compte les variables de la fonction qui partagent la même `Location`.
  S'il y en a plus d'une, il **n'applique rien** et répond
  `409 {"error":{"code":"shared-location","message":"This variable shares its location with N other variables; the change would apply to all of them."}}`.
  C'est une limite du modèle (l'entrée `LocalVariable` est appliquée à toutes les variables de même
  `Location`) : sur `sample-shared`, les 50 variables partagent une seule adresse, donc aucun renommage n'y est possible.
- Après un `retype`, l'epoch change. L'index de lecture (bloc Lecture) se reconstruit comme après un renommage.
- Toutes les opérations passent par la file sérialisée du moteur.

## Interface
- Le menu contextuel ajoute **Change type…** sur toute cible dont `data-allowed-actions` contient
  `editType` **et** que le service accepte (raccourci **Y**, comme dans IDA). Le champ est prérempli avec
  le type courant (`/api/uv/edits/current`), avec une autocomplétion sur `/api/uv/types` qui tolère `*`, `[N]`
  et `const`. Entrée valide, Échap ou un clic à l'extérieur annule, et l'erreur s'affiche sous le champ.
- **Rename** devient disponible sur les nouvelles cibles prouvées (variables locales, de pile, globales,
  champs de structure).
- Sur une cible que le service refuse (`422`), l'entrée du menu reste visible mais désactivée, et son
  info-bulle explique pourquoi (message du service). Pas d'entrée qui échoue après un clic.
- Undo et redo affichent le libellé du `retype`.
- Interface en anglais ; commentaires de code et commits en français.

## Hygiène Docker (rappel ferme)
N'utiliser **jamais** l'image `ultraviolet:local`, ni le conteneur `ultraviolet` (port 7777), ni le volume
`ultraviolet-data`, ni le conteneur `uv-integ` (port 7778, Thomas teste dessus) et son volume `uv-integ-data`.
Construire avec `UV_IMAGE=ultraviolet:<agent>-types`, son propre conteneur, son propre volume et un port
`127.0.0.1` libre. Tout est supprimé à la fin (image comprise).
