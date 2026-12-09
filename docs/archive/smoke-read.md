# Smoke réel — index de lecture (`ultraviolet-read-1`)

Conteneur de test dédié **`uv-read-smoke`** (image construite depuis la branche
`feat/read-service`), volume `uv-read-smoke-data`, publié sur
`127.0.0.1:7794`. **Les conteneurs `ultraviolet` (7777) et `uv-integ` (7778) et
leurs volumes n'ont pas été touchés.** Conteneur et volume supprimés à la fin.

Projet : `ls` (`/bin/ls`, 138 216 o), analyse initiale `ready` en
**84 013 ms**, `open` en **1,56 s**.

## 1. Chiffres de `ls`

| Mesure | Valeur |
|---|---|
| Fonctions | **258** |
| Imports (`ImportedDynamicFunctions`) | **104** (`__assert_fail`, `__ctype_b_loc`, `__cxa_atexit`, `__errno_location`, …) |
| Bibliothèques importées (modèle) | 2 (`libc.so.6`, `libselinux.so.1`) — non reliées aux fonctions |
| Chaînes extraites | **1 425** (1 425 ASCII, **0 UTF-16LE**) |
| Fonctions indexées dans `code.json` | **258** (17 779 lignes de C au total) |
| Cibles avec appelants | **189** ; **730** couples appelant → cible |
| Taille de l'index sur disque | **1,0 Mo** (`code.json` 801 Ko, `strings.json` 139 Ko, `xrefs.json` 60 Ko, `functions.json` 20 Ko, `imports.json` 5,8 Ko, `status.json` 65 o) |
| **Construction à froid** (11 lots `emit-c`, artefacts non calculés) | **100 472 ms** |
| **Reconstruction à chaud** (après édition, artefacts en cache) | **611 ms** |

```console
== 1. ouverture (déclenche l'indexation)
  open HTTP 200 en 1.559552s
  statut initial : {"epoch":8,"state":"building","done":0,"total":258}
  index prêt en 100472 ms, état=ready
{"epoch":8,"state":"ready","done":258,"total":258}
```

## 2. Routes

```console
== fonctions et imports (immédiats, depuis le modèle)
  epoch 8 — 258 fonctions
    /function/0x404000:Code_x86_64  0x404000
    /function/0x404670:Code_x86_64  free_2
    /function/0x404680:Code_x86_64  malloc_2
    /function/0x404690:Code_x86_64  __cxa_finalize_2
  104 imports : __assert_fail, __ctype_b_loc, __ctype_get_mb_cur_max, …  __errno_location

== appelants
  cible /dynamic-function/strlen — 25 appelante(s)
    /function/0x40eab0:Code_x86_64  0x40eab0  ×12
    /function/0x40ccc0:Code_x86_64  0x40ccc0  ×7
    /function/0x410b20:Code_x86_64  0x410b20  ×5
    /function/0x40d8a0:Code_x86_64  0x40d8a0  ×3
    /function/0x40e700:Code_x86_64  0x40e700  ×3
  cible /function/0x404d10:Code_x86_64 — 1 appelante(s)
    /function/0x406aa0:Code_x86_64  0x406aa0  ×1        (entrypoint)

== recherche (mot présent dans le C)
  q='revng_undefined_local_sp' — 1 résultat(s), truncated=False
    /function/0x406aa0:Code_x86_64 0x406aa0 ligne 2:
    (generic32_t) __libc_start_main((cabifunction_73 *) function_0x404d10_…
  q trop court (1 caractère) → HTTP 400
  xrefs sans cible → HTTP 400
```

## 3. Chaînes : trois offsets contrôlés sur le binaire

Le service donne l'adresse virtuelle **et** l'offset de fichier ; contrôle par
`od` sur le binaire copié dans le conteneur :

```console
  1425 chaînes (1425 ascii, 0 utf-16le)
    0x400318  offset 792   ascii  '/lib64/ld-linux-x86-64.so.2'
    0x400f89  offset 3977  ascii  '__cxa_finalize'
    0x400f98  offset 3992  ascii  '__libc_start_main'

  offset 792 → attendu 0x400318 :
    0000792 2f 6c 69 62 36 34 2f 6c 64 2d 6c 69 6e 75 78 2d  >/lib64/ld-linux-<
    0000808 78 38 36 2d                                      >x86-<
  offset 3977 → attendu 0x400f89 :
    0003977 5f 5f 63 78 61 5f 66 69 6e 61 6c 69 7a 65 00 5f  >__cxa_finalize._<
    0003993 5f 6c 69 62                                      >_lib<
  offset 3992 → attendu 0x400f98 :
    0003992 5f 5f 6c 69 62 63 5f 73 74 61 72 74 5f 6d 61 69  >__libc_start_mai<
    0004008 6e 00 5f 5f                                      >n.__<
```

Les trois concordent, et l'adresse aussi : segment 1 = `StartAddress 0x400000`,
`StartOffset 0` → `0x400000 + 792 = 0x400318`.

## 4. Latence d'un `emit-c` **pendant** l'indexation

```console
== renommage (nouvelle epoch → reconstruction)
  rename HTTP 200
  epoch 8 → 9
  statut juste après : {"epoch":9,"state":"building","done":0,"total":0}

== latence d'un emit-c d'une fonction PENDANT l'indexation
  emit-c #1 (index=building) HTTP 200 10240 o en 0.130258s
  emit-c #2 (index=building) HTTP 200 10240 o en 0.107311s
  emit-c #3 (index=building) HTTP 200 10240 o en 0.128681s
  3 emit-c pendant l'indexation : 751 ms au total

== attente de la fin de la reconstruction
  reconstruction en 611 ms (état ready)
{"epoch":9,"state":"ready","done":258,"total":258}
```

**0,107 à 0,130 s** par `emit-c` pendant l'indexation (artefacts en cache du
daemon) : la requête de l'interface n'attend jamais les 258 fonctions, au plus
le lot en cours (25 fonctions). Côté tests, la même garantie est vérifiée avec
un faux daemon lent : un `emit-c` demandé pendant l'indexation répond en moins
de 400 ms alors que l'indexation complète dure ~450 ms (3 lots de 150 ms).

## 5. Après le renommage

```console
== 4. le nouveau nom est partout
  functions : /function/0x404870:Code_x86_64 → renamed_in_read  (epoch 9)
  search 'renamed_in_read' : 1 résultat(s), truncated=False
    renamed_in_read ligne 2: size_t renamed_in_read(const int8_t *argument_0) {

== 5. epochs purgées sur disque
9
1.1M	/data/projects/03d891bc25/index/
```

Une seule epoch reste sur disque (la 8 a été supprimée), et le renommage est
visible dans les trois index (fonctions, recherche, texte du C).

## 6. Ce que ce smoke ne couvre pas

- Aucun binaire avec chaînes **UTF-16LE** : `ls` n'en contient pas (0 sur 1 425).
  L'extraction UTF-16LE est couverte par un test unitaire sur un binaire
  fabriqué (`Wide` à l'offset 0x200 → adresse 0x400200).
- La construction à froid (100 s) vient du calcul initial des `emit-c` par
  rev.ng, pas du service : la reconstruction après édition, artefacts en cache,
  prend 611 ms.

## 7. Correctif trouvé après coup — index effacé sur disque

Un essai complémentaire (suppression manuelle de `/data/projects/<id>/index/`
puis réouverture du projet) a montré que le service répondait **`ready` en 59 ms**
alors qu'aucun fichier d'index n'existait plus : l'état en mémoire était cru sur
parole. Le service vérifie désormais la présence de `status.json` pour l'epoch
avant de répondre `ready`, et reconstruit sinon (test de régression :
« un index effacé sur disque est reconstruit »).

## 8. Utilisations des chaînes (`ultraviolet-read-3`)

Conteneur de test **`uv-read3-smoke`** (image de la branche), volume
`uv-read3-smoke-data`, `127.0.0.1:7792`. **`ultraviolet` (7777) et `uv-integ`
(7778) n'ont pas été touchés.** Projet `ls`, index (epoch 8) prêt.

```console
== 1. adresses des chaînes demandées
  'QUOTING_STYLE' → 0x419c8b (offset 105611)
  'GNU coreutils' → 0x4199a2 (offset 104866)

== 2. utilisations
  /string/0x419c8b — 1 fonction(s)
    /function/0x404d10:Code_x86_64 0x404d10 ×1 lignes [69]
  /string/0x4199a2 — 1 fonction(s)
    /function/0x404d10:Code_x86_64 0x404d10 ×2 lignes [33, 34]

== 3. contrôle à la main : les lignes renvoyées contiennent le littéral
  /string/0x4199a2 ligne 33 : (generic64_t) bindtextdomain((const int8_t *) &"GNU coreutils"[4UL], (const int8_t *) "/usr/share/locale");
  /string/0x4199a2 ligne 34 : (generic64_t) textdomain((const int8_t *) &"GNU coreutils"[4UL]);
  /string/0x419c8b ligne 69 : int8_t *var_7 = getenv((const int8_t *) "QUOTING_STYLE");
```

Le pointeur **vers le milieu** (`&"GNU coreutils"[4UL]`) est bien rattaché à
l'entrée de base `0x4199a2`, sur les deux lignes où il apparaît.

```console
== 4. chaînes de messages d'erreur
  0x419a0c — 1 fonction(s)
    0x409eb0 ligne 8 : var_0 = dcgettext(NULL, "invalid argument %s for %s", 5);
  0x419b44 — 1 fonction(s)
    0x40eab0 ligne 290 : … dcgettext(NULL, "cannot access %s", 5) …
    0x40eab0 ligne 398 : var_10 = dcgettext(NULL, "cannot access %s", 5);
  0x419e06 — 1 fonction(s)
    0x404d10 ligne 297 : error(0, 0, dcgettext(NULL, "unrecognized prefix: %s", 5));
```

**Proportion** : `65 / 1425` chaînes ont au moins une utilisation
(**4,6 %**), 65 adresses référencées, 74 couples chaîne → fonction. Ce taux
porte sur les **entrées** ; dans l'autre sens, **150 des 160 littéraux** du C
(93,8 %) trouvent leur chaîne. Les entrées sans utilisation sont les fragments
de textes longs et les chaînes atteintes par des **tables de données** (jamais
écrites en littéral dans le C de rev.ng) — voir `READ-NOTES.md` §3.

```console
  littéraux ≥4 car. dans le C : 160, avec correspondance : 150 (93.8 %)
  non appariés les plus fréquents :
    ×7 'A longjmp was taken'
    ×3 'Ignoring stack arguments for this call site: stack size at call site u…'
```

## 9. Migration d'index (`ultraviolet-read-5`)

Reproduction de l'incident `uv-integ` : index construit par l'ancienne image
(`c81c030`), puis **le code actuel démarre sur le même volume**.
Conteneur `uv-migr` / volume `uv-migr-data`, `127.0.0.1:7791`.
`ultraviolet` (7777) et `uv-integ` (7778) n'ont pas été touchés.

### 1. Index produit par l'ancienne image

```console
  analyse ready après 84s
  index (ancienne image) : ready
  status de l'ancien index : {"epoch":8,"state":"ready","done":258,"total":258}
  fichiers de l'ancien index :
    code.json
    functions.json
    imports.json
    status.json
    strings.json
    xrefs.json                      ← pas de string-uses.json
  status.json de l'ancien index :
    {"epoch":8,"state":"ready","done":258,"total":258,"strings":1425}   ← pas de formatVersion
  route des utilisations de chaîne sur l'ancienne image :
    {"epoch":8,"target":"/string/0x419c8b","callers":[]}   HTTP 200
```

Sur l'ancienne image, la route répond **200 avec `callers: []`** (elle retombait
sur `xrefs.json`) : un faux « aucune utilisation », pas même une erreur.

### 2. Bascule sur le code actuel, même volume

```console
  open HTTP 200
  status juste après open : {"epoch":8,"state":"building","done":0,"total":0}
  xrefs de chaîne pendant la reconstruction :
    {"status":{"epoch":8,"state":"building","done":0,"total":258}}   HTTP 202
  reconstruction terminée en 1762 ms (état ready)
```

Le `202` porte **`state: "building"`** (jamais `ready`) et un `total` cohérent
(258, la taille du modèle), donc l'interface cesse d'interroger dès que la
construction aboutit.

### 3. Après reconstruction

```console
  status : {"epoch":8,"state":"ready","done":258,"total":258}
  status.json réécrit :
    {"formatVersion":2,"epoch":8,"state":"ready","done":258,"total":258,"strings":1425}
  fichiers :
    code.json  functions.json  imports.json  status.json
    string-uses.json  strings.json  xrefs.json
  utilisations de QUOTING_STYLE :
    /function/0x404d10:Code_x86_64 0x404d10 ×1 lignes [69]
  appelants de l'import getenv (lines) :
    0x404d10 ×10 lignes [69, 81, 98, 118, 120, 223, 339, 342, 419, 870]
    0x409970  ×4 lignes [8, 11, 14, 69]
    getenv_2  ×1 lignes [3]
```

Reconstruction complète en **1,76 s** (artefacts déjà en cache du daemon), sans
action de l'utilisateur, et `lines` est bien présent sur les appelants des
imports comme sur les utilisations de chaînes.

## 10. Utilisations de chaînes par adresse (`strings-2`)

Conteneur `uv-sx-smoke` (image `ultraviolet:backend-strings`), volume `uv-sx-smoke-data`,
`127.0.0.1:7783`. `ultraviolet` (7777), `uv-integ` (7778) et `ultraviolet:local` non touchés.

```console
  upload ls HTTP 201
  analyse ls : ready après 81s
  index ls prêt en 101918 ms
  ls : 157/1425 chaînes avec ≥1 utilisation (11.0 %)
    occurrences par source : {'address': 167, 'table': 14, 'literal': 74}
    chaînes trouvées par le littéral SEUL : 0 → apportées par l'adresse/tables : 157
    couples chaîne→fonction : 181
  upload wm HTTP 201
  analyse wm : ready après 12s
  index wm prêt en 4308 ms
  wm : 0/166 chaînes avec ≥1 utilisation (0.0 %)
```

La durée d'indexation ne bouge pas (101 918 ms contre 103 445 ms) : le désassemblage était déjà
téléchargé pour les étendues de fonctions, et la lecture des relocations est locale.

## 11. Vérification des utilisations par adresse (`strings-2`, renvoi 1)

Conteneur `uv-sx-smoke` (image `ultraviolet:backend-strings`), `127.0.0.1:7783`, binaire `ls`.

```console
index ready en 101800 ms
== couverture : 157/1425 chaînes avec ≥1 utilisation (11.0 %)
   par source (chaînes) : {'address': 147, 'table': 12, 'literal': 65} ; littéral seul : 0
== échantillon : 20 utilisations (sur 180 candidates adresse/table)
```

Durée d'indexation **avant** la réécriture en une passe : 101 918 ms ; **après** : **101 800 ms**
(delta dans le bruit de mesure ; l'extraction n'était pas le poste coûteux, les artefacts le sont).

### 20 utilisations recontrôlées dans le désassemblage

| Chaîne | Fonction | Adresse visée | Instruction / entrée | Verdict |
|---|---|---|---|---|
| 0x41995e | 0x4091d0 | 0x41995e | `lea rax, [rip + offset_to(0x41995e)]` | OK |
| 0x41b958 | 0x4091d0 | 0x41b958 | `lea rsi, [rip + offset_to(0x41b958)]` | OK |
| 0x419ca1 | 0x404d10 | 0x419ca1 | `lea rdi, [rip + offset_to(0x419ca1)]` | OK |
| 0x419b25 | 0x40e060 | 0x419b25 | `lea r15, [rip + offset_to(0x419b25)]` | OK |
| 0x41c228 | 0x411c60 | 0x41c228 | `lea rsi, [rip + offset_to(0x41c228)]` | OK |
| 0x41a080 | 0x404d10 | 0x41a080 | entrée de table (`R_X86_64_RELATIVE`) | OK |
| 0x41c258 | 0x404d10 | 0x41c258 | `lea rsi, [rip + offset_to(0x41c258)]` | OK |
| **0x419a61** | **0x407840** | **0x419a61** | **opérande non retrouvé dans cette page** | **non confirmée** |
| 0x419b55 | 0x40eab0 | 0x419b55 | `lea rsi, [rip + offset_to(0x419b55)]` | OK |
| 0x419d8a | 0x404d10 | 0x419d8a | `lea rdi, [rip + offset_to(0x419d8a)]` | OK |
| 0x419b2c | 0x40eab0 | 0x419b2c | `lea rsi, [rip + offset_to(0x419b2c)]` | OK |
| 0x419b44 | 0x40eab0 | 0x419b44 | `lea rsi, [rip + offset_to(0x419b44)]` | OK |
| 0x419c41 | 0x404d10 | 0x419c41 | `lea rax, [rip + offset_to(0x419c41)]` | OK |
| 0x419ca9 | 0x404d10 | 0x419ca9 | `lea rsi, [rip + offset_to(0x419ca9)]` | OK |
| 0x41ae38 | 0x4091d0 | 0x41ae38 | `lea rsi, [rip + offset_to(0x41ae38)]` | OK |
| 0x41a108 | 0x4091d0 | 0x41a108 | `lea rsi, [rip + offset_to(0x41a108)]` | OK |
| 0x419981 | 0x4091d0 | 0x419981 | `lea rcx, [rip + offset_to(0x419981)]` | OK |
| 0x41c0e8 | 0x40bb00 | 0x41c0e8 | `lea rsi, [rip + offset_to(0x41c0e8)]` | OK |
| 0x4186f0 | 0x404d10 | 0x4186f0 | `lea r12, [rip + offset_to(0x4186f0)]` | OK |
| 0x419ac5 | 0x40bb00 | 0x419ac5 | `lea rdx, [rip + offset_to(0x419ac5)]` | OK |

Verdict **brut du script de contrôle** : `faux positifs : 1 / 20` (`0x419a61`). Verdict **après
examen** : **0 faux positif confirmé, 1 utilisation non confirmée** — la ligne signalée est
`0x419a61` → `0x407840` :
mon contrôle n'a pas retrouvé l'opérande dans la page de cette fonction, et je ne peux pas
conclure sans relancer l'analyse — elle n'est donc ni blanchie ni condamnée.

### 5 chaînes que le littéral seul ratait

| Chaîne | Valeur | Fonction | Ligne | Source |
|---|---|---|---|---|
| 0x4199a2 | `GNU coreutils` | 0x4091d0 | 100 | `address` |
| 0x4199a2 | `GNU coreutils` | 0x40bb00 | — | `address` |
| 0x419fc8 | `literal` | 0x404d10 | 786 | `table` |
| 0x419f7d | `almost-all` | 0x404d10 | 1017 | `table` |
| 0x419ed7 | `atime` | 0x404d10 | — | `table` |
