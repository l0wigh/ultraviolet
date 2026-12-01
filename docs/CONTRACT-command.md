# Contrat — barre de commandes (`POST /api/uv/command`)

Deux modes, un seul point d'entrée. Le mode `uv` est un petit langage commun aux trois
moteurs ; le mode `rizin` envoie une commande rizin brute, sous **liste blanche**.

## Requête

```
POST /api/uv/command
{ "line": "<texte>", "mode": "uv" | "rizin" }      // mode par défaut : "uv"
```

Réponse `200` :

```json
{
  "ok": true,
  "command": "create-function",
  "output": "create-function at 0x10017c0",
  "effects": { "reload": true, "functionsChanged": true, "navigate": "/function/0x10017c0:Code_x86_64" }
}
```

- `command` : le `kind` effectif (`help`, `goto`, `create-function`, `delete-function`,
  `disassemble`, `undefine`, `define-data`, `define-string`, `rename`, `comment`,
  `signature`, `xrefs`, `undo`, `redo`, `native`).
- `output` : texte affichable (sortie rizin, liste d'aide, liste de xrefs). Une sortie
  native est **tronquée à 256 Kio** et terminée par `… (output truncated)`.
- `effects.reload` : l'interface doit recharger le C et le listing.
- `effects.functionsChanged` : l'index des fonctions a changé.
- `effects.navigate` : id de fonction (`/function/0x…:Code_x86_64`) ou adresse
  (`/address/0x…`) vers laquelle aller, sinon `null`.
- `effects.edit` (facultatif) : l'état d'historique renvoyé par `/edits`, pour que la
  barre mette à jour Undo/Redo sans second appel.

`GET /api/uv/command/help` → `{ commands: [{ name, aliases, usage, engines }] }` (aide et
autocomplétion).

## Erreurs

| code | HTTP | quand |
|---|---|---|
| `invalid-command` | 400 | ligne vide, commande inconnue, usage incomplet — `message` porte l'usage ; **mutation rizin sans `@ 0x…`** |
| `forbidden-command` | 403 | commande rizin hors liste blanche, ou caractère `!`, `\|`, `>`, `` ` ``, `$(` |
| `unsupported-for-engine` | 422 | mode `rizin` sur un projet non-rizin |
| `no-active-project` | 409 | aucun projet ouvert |
| erreurs de `/edits` | — | relayées **telles quelles** (`409 already-function`, `400 invalid-type`, `422 unsupported-for-engine`…) |

## Langage `uv` (trois moteurs)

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
| `sig` | — | `sig <addr\|name> <prototype C>` | `signature` (ghidra seulement) |
| `xrefs` | `x` | `x <addr\|name>` | `output` = xrefs |
| `undo` / `redo` | — | | historique du moteur actif |
| `rz` | — | `rz <commande rizin>` | identique au mode `rizin` |

Les éditions passent par le **même** chemin que `POST /edits` : mêmes validations, même
historique, mêmes erreurs.

## Mode `rizin` — liste blanche

Le processus rizin vit dans le conteneur du service : la garde est une **liste blanche**,
pas une liste noire. Mesuré en B0 : `e cfg.sandbox` **n'existe pas** dans notre rizin et
`!echo pwned` s'exécute — une liste noire serait toujours en retard d'une famille.

**Caractères refusés partout** (même en lecture) : `!`, `|`, `>`, `` ` ``, `$(`.

**Autorisé en lecture** (aucun `@` requis) :

| Têtes | Rôle |
|---|---|
| `p*` | désassemblage (`pd`, `pdf`, `pdg`, `px`, `ps`…) |
| `i*` | informations (`ij`, `iSj`, `is`, `ii`, `izz`…) |
| `afl`, `afi`, `afb` | listes, informations et blocs de fonctions |
| `axt`, `axf` | xrefs (vers / depuis) |
| `iz` | chaînes |
| `/` | recherche |
| `?` | aide (`?` seul affiche l'aide) |
| `echo` | affiche son argument sur **stdout** |

> `?e` **n'existe pas** dans notre rizin (0.9.1) : la commande échoue sur stderr
> (`Error while parsing command`), donc la sortie utile est vide. L'équivalent est
> `echo <texte>`, qui écrit sur stdout. Les erreurs de rizin vont sur stderr et ne
> sont pas renvoyées dans `output`.

**Autorisé en mutation** (familles d'analyse **uniquement**) :

| Têtes | Rôle |
|---|---|
| `af` | analyser une fonction |
| `afn` | nommer une fonction |
| `af-` | supprimer une fonction |
| `afv…` | variables (renommer, retyper) |
| `Cd`, `Cs`, `C-` | marques de données |
| `CC…` | commentaires |

`t…` (types) est **volontairement exclu** : `to` charge un fichier de types depuis le
disque.

**Une mutation exige un `@ 0x…` explicite.** Sans adresse, la réponse est
`400 invalid-command` avec le message exact :

```
Mutating commands need an explicit @ address.
```

`@ <nom>` est refusé pour la même raison : le rejeu à froid peut appliquer la commande dans
un rizin où le nom n'existe pas encore.

**Journalisation** : une mutation native forme une entrée d'historique
`{ action: "native", commands: [...] }`, rejouée par le même plan que les autres
(`replayPlan`). L'undo repasse donc par la reconstruction (`#rzRebuild`) — aucun second
mécanisme d'historique.
