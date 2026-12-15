# Contrat — barre de commandes (`POST /api/uv/command`)

Un seul point d'entrée, un seul langage : `uv`. Il n'existe plus de mode de commande
brute du moteur (retiré en G15).

## Requête

```
POST /api/uv/command
{ "line": "<texte>", "mode": "uv" }      // mode par défaut : "uv", seule valeur
```

Réponse `200` :

```json
{
  "ok": true,
  "command": "create-function",
  "output": "create-function at 0x10017c0",
  "effects": {
    "reload": true,
    "functionsChanged": true,
    "navigate": "/function/0x10017c0:Code_x86_64",
    "navigateAddress": "0x1001846"
  }
}
```

- `command` : le `kind` effectif (`help`, `goto`, `create-function`, `delete-function`,
  `disassemble`, `undefine`, `define-data`, `define-string`, `rename`, `comment`,
  `signature`, `xrefs`, `undo`, `redo`).
- `output` : texte affichable (liste d'aide, liste de xrefs, hexdump).
- `effects.reload` : l'interface doit recharger le C et le listing.
- `effects.functionsChanged` : l'index des fonctions a changé.
- `effects.navigate` : id de fonction (`/function/0x…:<espace>`, par exemple `:ram`) ou adresse
  (`/address/0x…`) vers laquelle aller, sinon `null`.
- `effects.navigateAddress` : l'adresse **visée**, normalisée en `0x…` minuscule, ou `null`.
  Il est renseigné par `goto` seulement — c'est un **ajout** : `navigate` garde son type et
  son sens, pour ne rien casser. `navigate` dit quelle vue ouvrir, `navigateAddress` dit
  quelle instruction sélectionner : `g 0x1001846` ouvre `main` (`/function/0x10017c0:…`)
  mais l'adresse demandée est `0x1001846`. `g main` donne l'adresse d'entrée de `main`.
  Toutes les autres commandes portent `"navigateAddress": null`.
- `effects.edit` (facultatif) : l'état d'historique renvoyé par `/edits`, pour que la
  barre mette à jour Undo/Redo sans second appel.

`GET /api/uv/command/help` → `{ commands: [{ name, aliases, usage, engines, description, example }] }`.

> Changement C1 : `x` **n'est plus** l'alias de `xrefs` — c'est l'hexdump.
> `xrefs` garde son nom, sans alias.

## `GET /api/uv/command/complete?line=<texte>`

Autocomplétion expliquée :

```json
{
  "items": [
    { "insert": "rename ", "usage": "n <addr|name> <new>", "description": "Rename a function or a label", "allowed": true }
  ],
  "current": { "usage": "n <addr|name> <new>", "description": "…", "example": "n main entry" }
}
```

- `items` : au plus **30** entrées, complétant le **premier mot** de la commande en cours.
- `current` : décrit la commande déjà tapée quand l'utilisateur est **dans les arguments**, sinon
  `null`.
- Table statique : aucun moteur n'est interrogé.

## Erreurs

| code | HTTP | quand |
|---|---|---|
| `invalid-command` | 400 | ligne vide, commande inconnue, usage incomplet — `message` porte l'usage |
| `no-active-project` | 409 | aucun projet ouvert |
| erreurs de `/edits` | — | relayées **telles quelles** (`409 already-function`, `400 invalid-type`, `422 unsupported-for-engine`…) |

## Langage `uv`

Une adresse s'écrit `0x…`, en hexadécimal nu (`10017c0`), ou par un **nom** résolu comme
`/api/uv/resolve`. Un nom purement hexadécimal sans chiffre (`cafe`) reste un nom ; avec un
chiffre (`cafe1`) c'est une adresse.

| Commande | Alias | Usage | Effet |
|---|---|---|---|
| `help` | `?` | `help [cmd]` | `output` = liste / usage |
| `goto` | `g` | `g <addr\|name>` | `navigate` |
| `func` | `p` | `p <addr> [name]` | `create-function` |
| `delfunc` | — | `delfunc <addr>` | `delete-function` |
| `code` | `c` | `c <addr>` | `disassemble` |
| `undef` | `u` | `u <addr>` | `undefine` |
| `data` | `d` | `d <addr> <type>` | `define-data` |
| `str` | `a` | `a <addr>` | `define-string` |
| `rename` | `n` | `n <addr\|name> <nouveau>` | `rename` |
| `comment` | `;` | `; <addr> <texte>` | `comment` (le `;` peut coller : `;0x10 texte`) |
| `sig` | — | `sig <addr\|name> <prototype C>` | `signature` |
| `xrefs` | — | `xrefs <addr\|name>` | `output` = xrefs |
| `x` | — | `x <addr> [len]` | `output` = hexdump (défaut 64, max 4096) |
| `patch` | — | `patch <addr\|name> <hex…>` | POST `bytes` |
| `asm` | — | `asm <addr\|name> <instr>[; instr…]` | POST `asm` |
| `nop` | — | `nop <addr\|name> [count]` | POST `nop` (défaut 1 instruction) |
| `invert` | — | `invert <addr\|name>` | POST `invert` (bascule le bit 0 d'un `Jcc`) |
| `unpatch` | — | `unpatch <addr\|name>\|all` | DELETE du patch qui **contient** `<addr>`, ou de tous |
| `patches` | — | `patches` | `output` = lignes `adresse  original -> patché  kind  source` |
| `export` | — | `export [dif]` | `output` = URL relative `/api/uv/patches/export[?format=dif]` |
| `reload` | — | `reload` | `effects.reload: true`, aucune mutation |
| `undo` / `redo` | — | | historique du moteur actif |

Les éditions passent par le **même** chemin que `POST /edits` : mêmes validations, même
historique, mêmes erreurs.

### Commandes de patching

Les quatre commandes qui créent un patch (`patch`, `asm`, `nop`, `invert`) passent par le **même**
chemin que `POST /api/uv/patches` : mêmes validations, même store `patches.json`, même
resynchronisation du moteur, mêmes erreurs (`400 invalid-bytes`, `404 unmapped-address`,
`404 not-a-jump`, `409 edit-not-applied`, `422 unsupported-for-engine`).

```jsonc
// "nop 0x1001922"  →  200
{ "ok": true, "command": "nop",
  "output": "0x1001922  754b -> 9090  nop (2 bytes)",
  "effects": { "reload": true, "functionsChanged": false, "navigate": null, "edit": { /* … */ } } }
```

- `unpatch <addr>` retire le patch dont l'**intervalle** contient l'adresse : `invert` en couvre
  deux (`0f85`), donc `unpatch` sur le second octet retire bien ce patch. Aucun patch ne couvre
  l'adresse → `404 patch-not-found`.
- `unpatch all` retire tous les patchs du projet (les octets d'origine reviennent).
- `patches` ne modifie rien (`effects.reload: false`).
- `export` ne renvoie **pas** le binaire : seulement l'URL à télécharger, que l'UI rend cliquable.

Les formes exactes que l'UI envoie déjà (`Shift+N`, `Shift+J`, `Shift+R`) sont :

```
nop 0x1001922
invert 0x1001846
unpatch 0x1001846
```
