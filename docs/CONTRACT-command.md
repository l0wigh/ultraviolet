# Contrat — barre de commandes (`POST /api/uv/command`)

Deux modes, un seul point d'entrée. Le mode `uv` est un petit langage commun aux deux
moteurs ; le mode `rizin` envoie une commande rizin brute, sous **liste blanche**.

## Requête

```
POST /api/uv/command
{ "line": "<texte>", "mode": "uv" | "rizin" | "rz" }      // mode par défaut : "uv"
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
  `signature`, `xrefs`, `undo`, `redo`, `native`).
- `output` : texte affichable (sortie rizin, liste d'aide, liste de xrefs). Une sortie
  native est **tronquée à 256 Kio** et terminée par `… (output truncated)`.
- `effects.reload` : l'interface doit recharger le C et le listing.
- `effects.functionsChanged` : l'index des fonctions a changé.
- `effects.navigate` : id de fonction (`/function/0x…:<espace>` : `:ram` ghidra, `:Code_x86_64` rizin) ou adresse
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

> Changement C1 : `x` **n'est plus** l'alias de `xrefs` — c'est l'hexdump (`px`), comme dans rizin.
> `xrefs` garde son nom, sans alias.

## `GET /api/uv/command/complete?line=<texte>&mode=uv|rizin`

Autocomplétion expliquée :

```json
{
  "items": [
    { "insert": "afn ", "usage": "afn <new name>", "description": "Rename function at current seek", "allowed": true }
  ],
  "current": { "usage": "afn <new name> @ <addr>", "description": "…", "example": "afn op_add @ 0x10019a0" }
}
```

- `items` : au plus **30** entrées, complétant le **premier mot** de la commande en cours. En mode
  rizin, la commande en cours est le **dernier segment** après `;`. Une entrée refusée par la garde
  n'est jamais proposée.
- `current` : décrit la commande déjà tapée quand l'utilisateur est **dans les arguments**, sinon
  `null`. En mode rizin, une commande de mutation gagne ` @ <addr>` et un exemple.
- Mode `uv` : table statique (aucun moteur interrogé). Mode `rizin` : aide native `<préfixe>?`
  (préfixe de 1 à 2 caractères) — **`?*j` segfaulte, jamais utilisé** — mise en cache par préfixe
  pour la vie du service. Hors projet rizin, `items` est vide plutôt qu'inventé.
- Mesuré : **4 ms** à froid, **2 ms** à chaud sur `line=af&mode=rizin`.

## Erreurs

| code | HTTP | quand |
|---|---|---|
| `invalid-command` | 400 | ligne vide, commande inconnue, usage incomplet — `message` porte l'usage ; **mutation rizin sans `@ 0x…`** |
| `forbidden-command` | 403 | commande rizin hors liste blanche, ou caractère `!`, `\|`, `>`, `` ` ``, `$(` |
| `unsupported-for-engine` | 422 | mode `rizin` sur un projet non-rizin |
| `no-active-project` | 409 | aucun projet ouvert |
| erreurs de `/edits` | — | relayées **telles quelles** (`409 already-function`, `400 invalid-type`, `422 unsupported-for-engine`…) |

## Langage `uv` (deux moteurs)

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
| `xrefs` | — | `xrefs <addr\|name>` | `output` = xrefs |
| `x` | — | `x <addr> [len]` | `output` = hexdump `px` (défaut 64, max 4096) |
| `patch` | — | `patch <addr\|name> <hex…>` | POST `bytes` |
| `asm` | — | `asm <addr\|name> <instr>[; instr…]` | POST `asm` |
| `nop` | — | `nop <addr\|name> [count]` | POST `nop` (défaut 1 instruction) |
| `invert` | — | `invert <addr\|name>` | POST `invert` (bascule le bit 0 d'un `Jcc`) |
| `unpatch` | — | `unpatch <addr\|name>\|all` | DELETE du patch qui **contient** `<addr>`, ou de tous |
| `patches` | — | `patches` | `output` = lignes `adresse  original -> patché  kind  source` |
| `export` | — | `export [dif]` | `output` = URL relative `/api/uv/patches/export[?format=dif]` |
| `reload` | — | `reload` | `effects.reload: true`, aucune mutation |
| `undo` / `redo` | — | | historique du moteur actif |
| `rz` | — | `rz <commande rizin>` | identique au mode `rizin` |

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

## Mode `rizin` — écritures binaires réécrites

`wx`, `wa` et `wao` sont acceptés depuis P3, mais **ne sont jamais exécutés bruts** : `/command`
les réécrit en POST du store de patchs. `@` est obligatoire, comme pour toute mutation.

| ligne tapée | réécrite en | effet |
|---|---|---|
| `wx <hex> @ <addr>` | `{kind:"bytes", address, bytes}` | patch d'octets |
| `wa <asm> @ <addr>` | `{kind:"asm", address, asm}` | assemblage puis patch |
| `wao nop @ <addr>` | `{kind:"nop", address, count:1}` | instructions remplacées par des `90` |
| `wao recj @ <addr>` | `{kind:"invert", address}` | bascule le bit 0 du `Jcc` |

Tout autre `w*` reste refusé en `403 forbidden-command` (`wt`, `wf`, `w0`, `wv`, …), et une forme
invalide répond `400 invalid-command` avec l'usage.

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
| `?` | aide (`?` seul), `?af` = aide de `af` |
| `%` | calculs : `% 0x10+1`, `%vi 0x10+1` |
| `echo` | affiche son argument sur **stdout** |

> `?v`, `?vi` et `? <expr>` **n'existent pas** dans notre rizin (0.9.1) : le service les traduit
> vers la famille `%` (`?v 0x10+1` → `%v 0x10+1` → `0x11`, `? 0x10017c0` → table de conversions).
> `?` seul et `?af` (aide) ne sont pas traduits.
>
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

`af-*` (supprimer **toutes** les fonctions) est refusé, comme `C-*` : ce n'est pas une mutation à
une adresse.

**`pdg` / `pdf` hors d'une fonction** répondent `400 not-a-function` :
`No function at 0x10019a0. Create one first (P, \`func <addr>\` or \`af @ <addr>\`).`

`@ <nom>` est refusé pour la même raison : le rejeu à froid peut appliquer la commande dans
un rizin où le nom n'existe pas encore.

**Journalisation** : une mutation native forme une entrée d'historique
`{ action: "native", commands: [...] }`, rejouée par le même plan que les autres
(`replayPlan`). L'undo repasse donc par la reconstruction (`#rzRebuild`) — aucun second
mécanisme d'historique.

## Mode `rz` (prompt `rz>`) — commande rizin brute, **lecture seule**

Ajouté au lot design v3/3. Le dock bascule entre `uv>` et `rz>` **seulement sur un projet Rizin**
(clic sur l'invite ou `Ctrl+.`) ; le mode est mémorisé par projet (`uv.commandMode.<projet>`).

```
POST /api/uv/command
{ "line": "px 32 @ 0x401000", "mode": "rz" }
```

Réponse `200` : `{ ok, command: "native", output, truncated, effects: { reload: false, … } }`.
`output` est la sortie stdout de rizin, **tronquée à 256 Kio** et terminée par
`… (output truncated)` ; `truncated` vaut alors `true`.

Contrairement au mode `rizin` (ci-dessus, qui accepte aussi des mutations d'analyse), `rz`
n'écrit **rien** : aucune réécriture en patch, aucune entrée de journal, aucun rechargement.

### Liste blanche exacte

Une ligne = **une** commande `<tête> [≤ 3 arguments] [@ <cible>]`. La tête doit être **égale** à
une de celles-ci (pas de préfixe : `pdfs`, `pd?`, `iz-` sont refusés) :

| Tête | Usage | Rôle |
|---|---|---|
| `afl` | `afl` | liste des fonctions |
| `afll` | `afll` | liste détaillée |
| `afi` | `afi [@ cible]` | informations d'une fonction |
| `afb` | `afb [@ cible]` | blocs d'une fonction |
| `px` | `px [len] [@ cible]` | hexdump |
| `pxw` | `pxw [len] [@ cible]` | hexdump en mots de 32 bits |
| `pd` | `pd [n] [@ cible]` | désassemble n instructions |
| `pdf` | `pdf [@ cible]` | désassemble une fonction |
| `ps` | `ps [len] [@ cible]` | chaîne |
| `axt` / `axf` | `axt [cible]` | xrefs vers / depuis |
| `iz` / `izz` | | chaînes (données / binaire entier) |
| `ii` | | imports |
| `ie` | | points d'entrée |
| `is` | | symboles |
| `iS` | | sections |
| `i` | | informations du fichier |

Grammaire des arguments et de la cible `@` :

- un **nombre** : `0x401000`, `32`, `-4` ;
- ou un **nom de symbole** : `main`, `sym.main`, `fcn.00401000`, avec un décalage `+`/`-` facultatif
  (`main+4`) ;
- une longueur (`px`, `pxw`, `pd`, `ps`) est **bornée à 65536** ;
- ligne ≤ 200 caractères, ASCII imprimable seulement.

### Refus (`403 forbidden-command`, message en clair)

Tout ce qui n'est pas dans la table ci-dessus, et en particulier : écriture (`w`, `wx`, `wa`…),
shell (`!`), chargement/sortie de fichier (`o`, `.`, `to`, `Ps`, `>`, `<`), pipes (`|`),
redirections, chaînage (`;`), backticks et `$(…)`, variables `$$`, itérateurs `@@`, grep interne `~`,
configuration (`e`), analyse mutante (`af`, `afn`, `CC`), débogage (`d…`), nouvelle ligne et tout
caractère non ASCII imprimable. L'UI affiche le message **en rouge** dans le résultat du dock.

`422 unsupported-for-engine` si le projet n'est pas Rizin ; `409 no-active-project` sans projet.

`GET /api/uv/command/help` renvoie en plus `rizin: [{ name, usage, description, length? }]`
(la table ci-dessus), que le tiroir d'aide affiche en mode `rz>`.

### Smoke (conteneur jetable, projet Rizin)

Voir `docs/smoke-dock.md`.
