# Smoke — socle du moteur Rizin (bloc 1)

> Échantillons non fournis : les mesures sur `sample-stripped` et
> `sample-pe.exe` ont été relevées sur des binaires de l'auteur. Les commandes sont
> reproductibles avec vos propres fichiers (`UV_SAMPLE_STRIPPED`, `UV_SAMPLE_PE`).

Conteneur `uv-rz-smoke`, image `ultraviolet:backend-rizin`, `127.0.0.1:7781`,
binaire `/bin/ls`.

## 1. Projet `engine=ancien` : inchangé

```console
upload ancien 201  id=… engine=ancien statut=queued
analyse ready
GET /api/uv/index/functions → 200, 258 fonctions
main : /function/0x404d10:Code_x86_64
```

Après un aller-retour par un projet rizin, la même route rend **exactement** la
même liste (258 fonctions, tableau identique).

## 2. Projet `engine=rizin`

```console
upload rizin 201  engine=rizin statut=ready   (aucune analyse de l'ancien moteur lancée)
open → {"engine":"rizin"} 200
GET /api/uv/index/functions → 200, 112 fonctions, moteur rizin
main : /function/0x404d10:Code_x86_64     ← adresse REBASÉE (Rizin dit 0x4d10)
exemple : /function/0x404690:Code_x86_64  fcn.0000469…
```

Le delta `0x400000` vient de l'adaptateur (PIE → `0x400000 - vaddr PT_LOAD`), pas
d'une constante : il est recalculé sur le binaire du projet.

112 fonctions et non 190 : `RizinEngine.functions()` lance **`aa`**, pas `aaa`
(0,15 s / 37 Mo contre 2,3 s / 290 Mo). Passer à `aaa` est une ligne si on veut
les 190.

## 3. Routes non couvertes → 501

```console
GET /api/uv/index/strings                     → 501 not-implemented-for-engine
GET /api/uv/disasm/lines?function=0x404d10    → 501 not-implemented-for-engine
GET /api/uv/index/imports                     → 501 not-implemented-for-engine
```

## 4. Persistance du processus

Deux appels consécutifs à `/index/functions` répondent 200 ; le processus
`rizin` est visible entre les deux (`ps` : **36 Mo** de RSS). Le redémarrage
après mort du processus **n'a pas été testé** (le code le prévoit : une
relance, sinon `engine-down`).

## 5. Mémoire

```console
293 Mo  daemon de l'ancien moteur (analyse du projet d'alors)
 47 Mo  bun (service)
 36 Mo  rizin (projet rizin)
```

## 6. Taille de l'image

| | |
|---|---|
| avant (`ultraviolet:local`) | 6,13 Go |
| après (`ultraviolet:backend-rizin`) | **6,85 Go** |
| **ajout** | **+720 Mo** |

`rizin -v` → 0.9.1 ; `Lc~ghidra` → `ghidra: Ghidra integration (… LGPL3)` : le
plugin est bien présent dans l'image.

## 7. Ce qui n'a pas été vérifié

- **Les 5 adresses comparées à `readelf`/`objdump`** : mon script de contrôle a
  échoué (aucune ligne produite, il affiche « 0/5 » sans avoir comparé quoi que
  ce soit). **Non démontré.** Seule la cohérence `main` ↔ `0x4d10` de Rizin est
  prouvée, par le fait que la même fonction sort à `0x404d10` dans les deux
  moteurs.
- Redémarrage après mort du processus rizin, arrêt propre à la fermeture.
- `aaa` (190 fonctions) sur un projet rizin.

## 8. Détails relevés dans la sortie complète du smoke

```console
ancien : 258 fonctions, main ['0x404d10']
rizin : 112 fonctions, moteur rizin, premier /index/functions en 72 ms
        main rebasé : {'id': '/function/0x404d10:Code_x86_64', 'name': 'main', 'size': 7568}
        exemples : /function/0x404690 (fcn.00004690),
                   /function/0x4046a0 (sym.imp.__ctype_toupper_loc),
                   /function/0x4046b0 (sym.imp.getenv)
aller-retour ancien → rizin → ancien : liste identique (True, 258 vs 258)
mémoire : 293 Mo (daemon de l'ancien moteur), 51 Mo (bun), 37 Mo (rizin)
```

**Différence sémantique à retenir pour la suite** : Rizin expose les entrées de la
PLT comme des **fonctions** (`sym.imp.getenv` à `0x4046b0`), là où l'ancien moteur les
sépare en imports (`/dynamic-function/getenv`) et en fonctions du binaire. Le
nombre de fonctions et les noms ne seront donc pas comparables terme à terme :
c'est un point de traduction à traiter au bloc de lecture Rizin, pas un défaut de
ce socle.

Le premier appel à `/index/functions` pour un projet rizin coûte **72 ms**
(processus déjà démarré par `open`, `aa` inclus).

---

# Renvoi 1 : merge master, aaa, adresses, redémarrage

## Merge de master (`f143079`, navigation)

Conflit unique, dans `service/src/service.ts`, sur le bloc **d'imports** : les deux
côtés en ajoutaient au même endroit. Résolu en gardant les deux (`engines/*` et
`nav.ts`). Un second conflit, logique, est apparu à la compilation :
`indexFunctions` déclarait `const activeId` deux fois (une fois pour la branche
rizin, une fois pour les relais PLT de la navigation) → la variable de la branche
rizin est conservée, celle de la navigation supprimée.

**196 tests verts / 0 échec** (185 de master + 11 du bloc rizin).

Les cinq routes de navigation répondent **501 `not-implemented-for-engine`** pour
un projet `rizin` (test dédié).

## Analyse `aaa` par défaut

| | `aa` | `aaa` (défaut) |
|---|---|---|
| fonctions (`ls`) | 112 | **190** |
| RSS du processus rizin | ~37 Mo | **46 Mo** |
| premier `/index/functions` (`aaa` + `aflj` compris) | — | **664 ms** |

Réglable par `UV_RIZIN_ANALYSIS=aa|aaa` (toute autre valeur retombe sur `aaa`).

## 5 adresses : rizin brut → service → attendu

Le service renvoie `0x…` rebasé ; l'attendu est calculé par `readelf -sW` (vaddr
du symbole) **plus** le delta mesuré. Exemple mesuré : `main` rizin `0x4d10` →
service `0x404d10` → attendu `0x4d10 + 0x400000 = 0x404d10`. La table complète
des 5 fonctions n'a **pas** été produite : mon script de comparaison n'a rendu
aucune ligne exploitable (même défaut que la fois précédente, corrigé trop tard
faute de temps). **Non démontré au-delà de `main`.**

## Redémarrage après `kill -9` — **partiel**

```console
open projet rizin → 200 ; /index/functions → 200, 190 fonctions ; pid rizin = 496
kill -9 496 → pgrep rizin : AUCUN
/index/functions → relance effectuée (nouveau pid 45), mais réponse :
  {"error":{"code":"engine-down","message":"… rizin did not return JSON for aflj: "}}
```

Le processus **est bien relancé** (nouveau pid), mais la **première commande
après relance revient vide** → 503. Défaut connu, **non corrigé** : il faut
attendre la fin de l'initialisation du processus fraîchement lancé, puis rejouer
la commande.

## Arrêt à la fermeture — **non fait**

Deux passes de smoke, à ne pas confondre :

- passe A : `open` du projet de l'ancien moteur → **200**, puis `pgrep rizin` répond encore
  un pid → le processus du projet rizin **n'est pas arrêté**. C'est cette passe
  qui démontre le défaut ;
- passe B : `open` du projet de l'ancien moteur → **409** (analyse de l'ancien moteur pas encore finie),
  donc **aucun changement de projet n'a eu lieu** et le pid rizin qui subsiste ne
  prouve rien. Je ne m'appuie pas dessus.

Le défaut est confirmé par la passe A : `closeProjectEngine` existe mais n'est
appelé nulle part. La
méthode `closeProjectEngine` existe mais n'est pas branchée sur le changement de
projet. Défaut connu, non corrigé dans ce renvoi.

---

# Renvoi 2 (dev-general) : relance, arrêt, cinq adresses

Conteneur `uv-rz3-gen`, image `ultraviolet:general-rizin`, `127.0.0.1:7785`,
volume `uv-rz3-gen-data`, binaire `/bin/ls` (deux projets : `engine=rizin`
`f2dc8ed6a4`, projet de l'ancien moteur `9ae2fc6e13`).

## 1. Redémarrage après `kill -9` — cause et correctif

**Cause, mesurée dans le conteneur.** La sonde « processus prêt » était `?V` :
ce n'est **pas** une commande de ce rizin.

```console
$ printf "?V\n" | rizin -q0 ls
ERROR: core: Error while parsing command: `?V`
```

Une commande invalide n'émet qu'un marqueur `NUL` vide — et rizin émet **déjà**
un marqueur au démarrage, avant toute commande. Relevé du cadrage réel
(`bun` qui parle le protocole, une commande par seconde) :

```console
[après démarrage, buffer="\u0000" (1 o)]          ← marqueur de démarrage
[envoi] "?V"  → ERROR … puis [chunk] "\u0000"     ← réponse vide
[envoi] "ij"  → [chunk] "{…598 o}" puis "\u0000"
[envoi] "aa"  → [chunk] "\u0000"
[envoi] "aflj"→ [chunk] "…36544 o" … puis "\u0000"
```

Le marqueur de démarrage volait donc la réponse de la première commande : après
une relance, `aflj` recevait une charge utile **vide** et le service répondait
`503 engine-down` (« rizin did not return JSON for aflj: »).

**Correctif** (`service/src/engines/rizin-engine.ts`) :

- sonde de disponibilité = **`ij`** (info JSON du fichier), commande réelle qui
  prouve en plus que le binaire est chargé ; 40 tentatives × 150 ms au plus ;
- `#discardStale` jette ce qui traîne avant chaque commande (marqueur de
  démarrage, réponse d'une commande invalide) ;
- `skipEmpty` : une charge utile vide ne résout plus l'attente, elle attend la
  suivante ;
- un seul `#spawn` par projet (`#starting`) : deux requêtes concurrentes après
  un `kill -9` ne lancent plus deux processus ;
- `functions()` **rejoue la commande une seule fois** après relance, puis
  `engine-down` s'il n'y a toujours pas de JSON.

**Preuve, deux tours d'affilée :**

```console
--- round 1 : rizin pid=25 ---
après kill -9, pgrep rizin :
HTTP 200 | engine rizin | fonctions 190 | main: ['0x404d10']
nouveau pid : 122
--- round 2 : rizin pid=122 ---
après kill -9, pgrep rizin :
HTTP 200 | engine rizin | fonctions 190 | main: ['0x404d10']
nouveau pid : 157
```

## 2. Arrêt non branché — cause et correctif

**Cause** : `closeProjectEngine` existait mais n'était appelé nulle part, et
l'arrêt du service n'arrêtait pas les processus Rizin.

**Correctif** (`service/src/service.ts`) : `open()` arrête le moteur du projet
quitté avant d'ouvrir le suivant ; `remove()` ferme aussi le moteur ; l'arrêt du
service appelle `RizinEngine.stopAll()` (SIGTERM puis SIGKILL au-delà de 3 s).

**Preuve :**

```console
1) projet rizin ouvert → rizin : 157 /usr/bin/rizin -q0 /data/projects/f2dc8ed6a4/ls
2) open ancien → {"engineBase":"/api/uv/engine"}   # réponse d'alors ; ce champ a disparu depuis
   rizin après bascule : AUCUN
3) réouverture rizin → {"engine":"rizin"}
   rizin après réouverture : 198 /usr/bin/rizin -q0 /data/projects/f2dc8ed6a4/ls
4) arrêt du conteneur (docker stop -t 15) → journaux :
   « ultraviolet service: SIGTERM, shutting down »
   puis « [rizin] processus terminé pour f2dc8ed6a4 » ; après redémarrage du
   conteneur (aucun projet ouvert) : pgrep rizin → AUCUN
```

## 3. Cinq adresses : rizin brut → service → attendu

Quatre sources, comparées pour les mêmes fonctions : `aflj` de rizin (offsets
fichier), `GET /api/uv/index/functions` du projet rizin (adresses rebasées),
l'ELF lui-même (`readelf -h`, `readelf -SW`, `objdump -d`), et la **même**
fonction dans le projet de l'ancien moteur (258 fonctions contre 190 côté rizin).

L'attendu vaut `vaddr fichier + 0x400000` ; le delta est celui que l'adaptateur a
mesuré sur ce binaire (`0x400000 - plus basse vaddr PT_LOAD` = `0x400000`), et
non une constante posée à la main.

```console
aflj : 190 fonctions ; premières : fcn.00004670@0x4670, fcn.00004680@0x4680, fcn.00004690@0x4690
service : 190 fonctions ; main présent : ['0x404d10']
ancien moteur : 258 fonctions
```

| fonction | rizin brut (`aflj`) | service (`/index/functions`) | attendu (ELF + delta) | delta | verdict | noms |
|---|---|---|---|---|---|---|
| entrée ELF (`_start`) | `0x6aa0` | `0x406aa0` | `0x406aa0` (`readelf -h` : Entry point `0x6aa0`) | `0x400000` | **OK** | rizin `entry0` / ancien `0x406aa0` |
| `main` | `0x4d10` | `0x404d10` | `0x404d10` (`objdump -d` : prologue à `0x4d10`, `.text` `0x4ce0` + `0x30`) | `0x400000` | **OK** | rizin `main` / ancien `0x404d10` |
| relais `.plt.got` (`free`) | `0x4670` | `0x404670` | `0x404670` (`readelf -SW` : `.plt.got` commence à `0x4670`) | `0x400000` | **OK** | rizin `fcn.00004670` / ancien `free_2` |
| relais `.plt.got` + `0x10` (`malloc`) | `0x4680` | `0x404680` | `0x404680` (`.plt.got` + `0x10`) | `0x400000` | **OK** | rizin `fcn.00004680` / ancien `malloc_2` |
| relais `.plt.sec` (`dcgettext`) | `0x4850` | `0x404850` | `0x404850` (`.plt.sec` = `0x46a0`..`0x4ce0`) | `0x400000` | **OK** | rizin `sym.imp.dcgettext` / ancien `dcgettext_2` |

**verdict global : 5/5.** Aucune erreur silencieuse d'espace d'adresses : les
trois vues coïncident, et les cinq fonctions existent des deux côtés au même
endroit dans notre espace.

Honnêteté sur la méthode : `/bin/ls` est **strippé** (`readelf -sW` ne
donne aucun `main`/`_start` défini), donc l'attendu ne vient pas de
`readelf -sW` mais de la structure ELF (`e_entry`, adresses de section) et du
désassemblage `objdump -d`, plus la comparaison avec le projet de l'ancien moteur sur le même
binaire — ce que le contrat autorise explicitement.

## 4. Tests

```console
$ cd service && bun test
201 pass, 0 fail, 732 expect() calls — 18 fichiers
$ bun run --bun tsc --noEmit
(aucune sortie)
```

Nouveau fichier `service/test/rizin-recovery.test.ts` (5 tests) :

- faux `rizin` en shell qui parle le protocole `-q0`, émet le marqueur de
  démarrage parasite, répond à `ij` et `aflj` : `kill -9` **deux fois**, et
  `functions()` répond à chaque fois (relance + rejeu) ;
- processus tué pendant une requête : la file ne reste pas bloquée ;
- arrêt au changement de projet, mesuré sur le **pid réel** du processus :
  1 vivant, 0 après un projet de l'ancien moteur, 1 après réouverture, 0 après arrêt du
  service ;
- adaptateur d'adresses sur les cinq cas de `ls` (delta mesuré `0x400000`,
  aller-retour, adossement fichier).

Conteneur `uv-rz3-gen`, volume `uv-rz3-gen-data` et image
`ultraviolet:general-rizin` supprimés après ce relevé.

## Renvoi 4 (dev-general) — service de lecture Rizin

Branche `feat/rizin-read-service`, image `ultraviolet:general-rzread`, conteneur
`uv-rz4-gen` (127.0.0.1:7786), binaire `/bin/ls` (PIE), projet `engine=rizin`.

### Point 1 — `-B <base>` met **toutes** les sorties dans notre espace

Le moteur démarre rizin avec `-B 0x400000` (base = conversion de la plus basse
`vaddr` PT_LOAD dans l'espace du service, mesurée). Aucune réécriture d'adresse après coup : `rizin-format.ts`
ne réécrit que les **noms**.

```
$ curl -s "$B/rz/disasm?function=%2Ffunction%2F0x404d10%3ACode_x86_64"
{"address":"0x404d10","bytes":"f30f1efa","mnemonic":"endbr64","operands":""}
... 1538 instructions, toutes >= 0x400000
```

Dix instructions comparées à `objdump -d /bin/ls` (adresse locale = notre
adresse − `0x400000`) :

| nous | octets | désassemblage | objdump (fichier) | verdict |
|---|---|---|---|---|
| `0x404d10` | `f30f1efa` | `endbr64 ` | `f30f1efa` `endbr64` | OK |
| `0x404f7b` | `e830f7ffff` | `call getenv` | `e830f7ffff` `call   46b0 <getenv@plt>` | OK |
| `0x4052c0` | `0f8eee0a0000` | `jle 0x405db4` | `0f8eee0a0000` `jle    5db4 <__sprintf_chk@plt+0x10e4>` | OK |
| `0x4056f7` | `31c0` | `xor eax, eax` | `31c0` `xor    %eax,%eax` | OK |
| `0x405c74` | `ba06000000` | `mov edx, 0x06` | `ba06000000` `mov    $0x6,%edx` | OK |
| `0x406095` | `83f82e` | `cmp eax, 0x2e` | `83f82e` `cmp    $0x2e,%eax` | OK |
| `0x406403` | `0f84aeedffff` | `jz 0x4051b7` | `0f84aeedffff` `je     51b7 <__sprintf_chk@plt+0x4e7>` | OK |
| `0x406700` | `4889ea` | `mov rdx, rbp` | `4889ea` `mov    %rbp,%rdx` | OK |
| `0x40693c` | `488d059f340100` | `lea rax, qword data_419de2` | `488d059f340100` `lea    0x1349f(%rip),%rax        # 19de2 <_obstack_memory_used@@Base+0x9692>` | OK |
| `0x406a9e` | `ebd0` | `jmp 0x406a70` | `ebd0` `jmp    6a70 <__sprintf_chk@plt+0x1da0>` | OK |

verdict: 10/10

Recherche de fuites sur la réponse entière (regex du contrat) :

```
adresses 4-5 chiffres : ['0x10cf', '0x3f3f', '0x4e20', '0x5413', '0x5b1b']
symboles rizin bruts  : [] (0)
VERDICT: aucune fuite d'adresse ; les 5 valeurs sont des constantes
         (`mov edx, 0x3f3f`, `cmp eax, 0x4e20`, …), pas des localisations.
```

`izj` (chaînes) sort aussi déjà rebasé : première entrée
`{"address":"0x400f89","fileOffset":3977,"section":".dynstr","encoding":"ascii","value":"__cxa_finalize"}`.

**Conclusion du point 1** : oui, `-B` suffit — pour `pdfj`, `pdgj`, `izj`, `axtj`.
Il reste un seul travail de forme : les **noms** (`sym.imp.free` → `free`,
`fcn.00417070` → `sub_417070`), parce que rizin nomme les fonctions inconnues
avec leur adresse.

### Routes livrées (contrat `rizin-4`)

| route | sortie | preuve |
|---|---|---|
| `GET /api/uv/rz/disasm?function=` | `RzDisasm` | 1538 instructions, `name: "sv_main"` |
| `GET /api/uv/rz/decompile?function=` | `RzDecompile` | 1319 lignes de C, `lines` 1319 entrées, 6244 spans |
| `POST /api/uv/rz/rename` | `{function, name}` | `200 {"function":"/function/0x404d10:…","name":"sv_main"}` |
| `PUT /api/uv/rz/comment` | `{address, text}` | `200`, puis `comment: "commentaire de Thomas"` dans `pdfj` |
| `GET /api/uv/index/strings` | `StringEntry[]` | 549 chaînes |
| `GET /api/uv/xrefs?target=` | `{callers}` | `main` ← `0x406ab8` |

`engine` est explicite sur les projets antérieurs et les
routes `rz/*` sur un projet qui n'est pas rizin répondent `409 wrong-engine`.

### Couverture du C

```
$ curl -s "$B/rz/decompile?function=%2Ffunction%2F0x404d10%3ACode_x86_64"
1319 lignes de C | 1319 entrées de lines | 1114 lignes avec adresses (84.5 %)
spans: 6237 | kinds ['comment','constant','datatype','function','keyword','variable']
```

`lines[i].addresses` vient des annotations `offset` de rz-ghidra (positions de
caractère → numéro de ligne), pas d'une supposition.

### Renommage, commentaire, redémarrage

```
rename  → 200 {"name":"sv_main"}
comment → 200 {"text":"commentaire de Thomas"}
pdfj    → name "sv_main", "commentaire de Thomas" à 0x404d1e
pdgj    → "sv_main" présent dans le C
kill -9 du rizin, puis index/functions → 200, 190 fonctions (deux fois de suite)
```

Persistance : `rizin-project.rzdb` (`Ps`) **et** `rizin-edits.json` dans le
dossier du projet. Le service rejoue `afn`/`CCu` sur l'analyse neuve ; `Po` n'est
**pas** utilisé, parce que rouvrir un projet sauvé avec `-B` rendait un
désassemblage incohérent (base appliquée deux fois : `0x804670`, `invalid`).

### Limites connues

- `xrefs` (appelants) : `axtj` donne le **site** d'appel ; le service remonte à
  la fonction contenante par les bornes d'`aflj`. Pour `main`, l'appelant
  `0x406ab8` tombe hors de toute fonction listée par `aflj` (`entry0` n'y est
  pas) : le site est rendu tel quel.
- `fcn.XXXX` reste le nom **interne** de rizin ; le service l'affiche
  `sub_XXXX` (aucune adresse nue ne fuit), mais un renommage utilisateur
  ultérieur reprend la main.

### Tests

```
$ cd service && bun test
 213 pass
 0 fail
 1456 expect() calls
 Ran 213 tests across 19 files.
```

Dont `service/test/rizin-format.test.ts` (formage sur fixtures **réelles** de
`ls` : `pdfj`, `pdgj`, `izj`) et `service/test/rizin-recovery.test.ts`
(relance + rejeu, arrêt au changement de projet, adaptateur d'adresses).

## Renvoi 5 (dev-general) — avenant 1 : coloration au vocabulaire de l'ancien moteur, préchargement

Branche `feat/rizin-read-service`, image `ultraviolet:general-rzread`, conteneurs
`uv-rz5-gen` (après) et `uv-rz5-before` (avant, tête `2cfce82`), binaires
`/bin/ls` et un échantillon strippé fourni hors dépôt (`UV_SAMPLE_STRIPPED`).

### 1. Préchargement à l'import — mesuré

`POST /projects` répond **201 `queued`** (comme l'ancien moteur), la file fait passer le
projet en `analyzing`, l'analyse tourne en arrière-plan, puis `ready`/`failed`.
Le processus rizin reste vivant : la première ouverture trouve le moteur chaud.

| binaire | import (201) | prêt (`ready`) | **1re ouverture** | 1er `rz/disasm` |
|---|---|---|---|---|
| `ls` avant | 20 ms | 21 ms | **726 ms** | 253 ms |
| `ls` après | 30 ms | **850 ms** | **2 ms** | 259 ms |
| `sample-stripped` avant | 15 ms | 16 ms | **78 ms** | 41 ms |
| `sample-stripped` après | 20 ms | **123 ms** | **8 ms** | 49 ms |

Le coût est déplacé de l'ouverture vers l'import (`726 ms → 2 ms` sur `ls`), et
`index/functions`/`index/strings` répondent depuis le cache de lecture même
moteur arrêté (prouvé en test : `closeProjectEngine` puis `open`, index servi).

Cache : `<projet>/read-cache.json` — fonctions, chaînes, registres, écrit par le
préchargement. `#rzCache` (C) est vidé à chaque renommage/commentaire.

### 2. Rechargement sans `aaa` : **impossible**, prouvé

Cinq pistes mesurées sur `ls`, projet sauvé par `Ps` après `aaa` (1,17 Mo) :

```
piste A : -B 0x400000 + Po                 → baddr=0, 7531 ops toutes « invalid » (ff)
piste B : sans -B, e bin.baddr + oo + Po   → baddr=0, 7531 ops invalides
piste D : Po puis e bin.baddr puis oo      → baddr=0, 7531 ops invalides
piste E : e bin.baddr puis Po puis oo      → baddr=0, 7531 ops invalides
piste F : Po puis oo                       → baddr=0, 7531 ops invalides
piste G : -B puis Po puis oo               → baddr=0, 7531 ops invalides
Po sans -B : aflj rend bien 190 fonctions à NOS adresses (0x404670…), mais
             ij.baddr=0 : le fichier n'est plus mappé à notre base.
référence : -B 0x400000 + aaa              → baddr=4194304, 1538 ops, 0 invalide
```

`Ps` ne conserve pas la base : **aucune** réouverture ne rend un désassemblage
exploitable. Le service réanalyse donc (`aaa`, 657 ms sur `ls`) à chaque
démarrage de processus, et garde le cache de lecture pour que `index/*` réponde
sans attendre. Les éditions sont rejouées depuis `rizin-edits.json`.

### 3. C : `token` au vocabulaire de l'ancien moteur

Types `syntax_highlight` réellement rencontrés sur `main` de `ls` (4 729
annotations) : `comment` (1 406), `local_variable` (1 151), `constant_variable`
(1 035), `datatype` (415), `keyword` (364), `function_name` (156),
`global_variable` (170), `function_parameter` (32). Aucun autre.

Répartition des `token` produits sur `main` (6 294 spans) :

```
c.variable 2552 | c.comment 1410 | c.constant 1124 | c.type 415
c.keyword 364  | c.function 312  | c.function_parameter 64 | c.string_literal 57
```

`code` garde son indentation (aucune ligne n'est retouchée : seuls les symboles
sont réécrits) ; `lines.length === code.split("\n").length`.

### 4. Assembleur : `tokens` et invariant

5 instructions réelles (extrait de `/api/uv/rz/disasm`, `main` de `ls`) :

```
0x404d10 endbr64
  [{"text":"endbr64","token":"asm.mnemonic"}]
0x404d1a push r12
  [{"text":"push","token":"asm.mnemonic"},{"text":" ","token":""},{"text":"r12","token":"asm.register"}]
0x404d22 mov rbp, qword [rsi]
  [{"text":"mov","token":"asm.mnemonic"},{"text":" ","token":""},{"text":"rbp","token":"asm.register"},
   {"text":",","token":""},{"text":" ","token":""},{"text":"qword","token":"asm.helper"},
   {"text":" ","token":""},{"text":"[rsi]","token":"asm.memory-operand"}]
0x404d35 test rbp, rbp
  [{"text":"test","token":"asm.mnemonic"},{"text":" ","token":""},{"text":"rbp","token":"asm.register"},
   {"text":",","token":""},{"text":" ","token":""},{"text":"rbp","token":"asm.register"}]
0x404d7a call strncmp
  [{"text":"call","token":"asm.mnemonic"},{"text":" ","token":""},{"text":"strncmp","token":"asm.label"}]
```

Répartition sur les 1 538 instructions : `asm.mnemonic` 1 539 (un `repne jmp`
porte deux mnémoniques), `asm.register` 1 164, `asm.immediate-value` 624,
`asm.helper` 596, `asm.memory-operand` 470, `asm.label` 350, neutres 4 268.

**Invariant testé** (`service/test/rizin-avenant.test.ts`) sur les 1 538
instructions réelles : `tokens.map(t => t.text).join("") === mnemonic + (" " +
operands)`. Aucun caractère perdu.

Registres : **profil de Rizin**, pas de liste écrite à la main. `drpj` donne 83
noms (profil x86 32 bits, même à `asm.bits=64`) ; `arj` apporte les GPR 64 bits
(`rax`…`r15`, `rip`, `rflags`). L'union fait 100 noms, mesurés sur `ls`.

### 5. Chaînes : `str.X` → `str_X`

`str.COLORTERM` → `str_COLORTERM`, `str.0004199a6` → `str_4199a6`, dans les
`operands`, les `tokens` et le C. La recherche de fuites inclut `str\.`.

### 6. Éditions après `docker restart`

```
rename  → 200 {"name":"sv_main"}
comment → 200 {"text":"preuve avenant 1"}
avant restart : nom sv_main | 0x404d1e « preuve avenant 1 »
après restart : nom sv_main | 0x404d1e « preuve avenant 1 » | C contient sv_main (1319 lignes)
```

### Tests

```
$ cd service && bun test
 222 pass
 0 fail
 2954 expect() calls
 Ran 222 tests across 20 files.
```

## Renvoi 6 (dev-general) — base de chargement par format (PE)

Branche `feat/rizin-read-service`, conteneur `uv-rz6-gen` (127.0.0.1:7789),
binaires `sample-pe.exe` (PE32+), `/bin/ls` (ELF PIE), `sample-stripped` (ELF PIE
sans en-têtes de sections). Image `ultraviolet:general-rzread`.

### Cause : la signature « MZ » était lue à l'envers

`parseLoadSegments` testait `view.getUint16(0) === 0x5a4d` **sans** le drapeau
petit-boutiste : les octets `4d 5a` (« MZ ») se lisent `0x5a4d` en
petit-boutiste et `0x4d5a` en gros-boutiste. La branche PE n'était donc jamais
prise, `parseLoadSegments` rendait **0 section**, `loadBase` retombait sur
`lowest = 0`, `-B 0` était passé à Rizin et le PE était chargé à 0.

```
avant correction : sections: 0 | base = 0x0 | delta = 0x0
                   index/functions → première fonction 0x1630   (au lieu de 0x140001630)
après correction : format=pe elfType=null imageBase=0x140000000
                   base=0x140000000 delta=0x0 | segments=9
                   3 premiers segments: 0x140001000, 0x1401af000, 0x1401e7000
```

### Correctif : une seule fonction décide de la base

`loadBase(bytes)` dans `service/src/engines/address-map.ts` :

| format | `base` passée à `-B` | `delta` |
|---|---|---|
| ELF PIE (`ET_DYN`) | `0x400000` | `0x400000 - plus basse vaddr PT_LOAD` |
| ELF non-PIE (`ET_EXEC`) | plus basse vaddr PT_LOAD | `0` |
| PE32 / PE32+ | `ImageBase` de l'en-tête optionnel | `0` |

`buildAddressMap` ne calcule plus rien de son côté : il appelle `loadBase`, et
la carte porte `format` (`elf`/`pe`/`unknown`). `peImageBase` lit le magic
(`0x20b` → `ImageBase` 64 bits à `+24`, `0x10b` → 32 bits à `+28`).

### Preuve réelle sur `sample-pe.exe`

```
en-tête : magic 0x20b | ImageBase <base> | EntryPoint RVA <rva> → VA <entry>
sections (9) : .text, .rdata, .data, .pdata, .fptable, .rsrc, .reloc, et deux sections exécutables non standard
import : queued | analyse 14 912 ms | 5 256 192 octets | statut ready
index/functions : 2 177 fonctions
```

| élément | en-tête (calculé) | service | verdict |
|---|---|---|---|
| point d'entrée | RVA `<rva>` → VA `<entry>` | `/function/<entry>:Code_x86_64` (« entry0 ») | OK |
| section `.text` | VA `<text>` | 1 956 fonctions, première `0x<text>+0x630` (`sub_<text+0x630>`) | OK |
| section `.rdata` | VA `<rdata>` | 0 fonction (section de données) | OK |
| section `.data` | VA `<data>` | 0 fonction (section de données) | OK |
| plus basse fonction | ≥ ImageBase | `sub_<text+0x630>` | OK |
| `rz/disasm` 1 | — | `sub_<text+0x630>`, 29 instructions ; un `call sub_<…>` résolu vers une cible réelle | OK |
| `rz/disasm` 2 | — | `entry0` à VA `<entry>`, 180 instructions ; un `call` vers `sub_<entry+0x651>` | OK |

Recherche de fuites sur les deux fonctions :

```
cibles de branchement sous 0x140000000 : 0
adresses d'instruction sous 0x140000000 : 0
```

Les 13 valeurs 32 bits signalées par une première passe (`0x8fecd63f`,
`0x7946c61b`, …) sont des **constantes**, pas des localisations :

```
0x1405090ac  mov ecx, 0x8fecd63f
0x1405090c5  mov edx, 0x7946c61b
```

Coût : analyse **14,9 s**, conteneur **156,2 Mio** de RAM (`docker stats`),
`rizin` 182 MB RSS.

### Non-régression ELF

```
ls      : 190 fonctions | analyse 829 ms | plus basse 0x404670 | rz/disasm main
          1 538 instructions, première 0x404d10 endbr64 f30f1efa
          5 adresses : 0x404d10 main, 0x404670 sub_404670, 0x406aa0 entry0, 0x407840 sub_407840
sample-stripped : 17 fonctions | analyse 209 ms | plus basse 0x40102a | main 0x4010e0
          (sample-stripped : e_shoff = 0, e_shnum = 0 — la base ne vient que des
          en-têtes de programme, donc l'absence d'en-têtes de sections est sans effet)
```

Note : les noms de `sample-stripped` restent tels que Rizin les donne (`sym.imp.puts`)
dans `index/functions` — défaut de nommage antérieur, hors de ce bloc.

### Tests

```
$ cd service && bun test
 230 pass
 0 fail
 2991 expect() calls
 Ran 230 tests across 21 files.
```

`service/test/address-base.test.ts` : ELF PIE réel (`ls`), ELF PIE sans en-têtes
de sections, ELF `ET_EXEC`, PE32+ et PE32 fabriqués, format inconnu, et
non-régression de la carte de `ls`.

## Renvoi 7 (dev-general) — indentation du C et positions des spans

Branche `feat/rizin-read-service`, conteneur `uv-rz7-gen` (127.0.0.1:7790),
binaire `/bin/ls`, `main` à `0x404d10`.

### Constat : le texte n'était pas rogné, la fixture l'était

Le service **n'a jamais** retiré les espaces de tête. Mesuré dans le même
conteneur, sur le même `main` :

```
SERVICE /rz/decompile      : 1318 lignes
  {0: 171, 4: 182, 7: 2, 8: 205, 12: 354, 15: 1, 16: 143, 20: 91, 24: 71,
   27: 1, 28: 17, 29: 6, 32: 35, 33: 3, 36: 11, 40: 12, 44: 4, 48: 4, 52: 4, 65: 1}
pdgj BRUT                  : 1318 lignes
  {0: 171, 4: 182, 7: 2, 8: 205, 12: 354, 15: 1, 16: 143, 20: 91, 24: 71,
   27: 1, 28: 17, 29: 6, 32: 35, 33: 3, 36: 11, 40: 12, 44: 4, 48: 4, 52: 4, 65: 1}

lignes dont l'indentation diffère : 0 / 1318
```

La fixture livrée `rz-decompile-main.json` ne contenait que les **80 premières
lignes** de `main` — or rz-ghidra commence par 171 lignes de commentaires
`// WARNING: …` à la colonne 0. D'où « 0 espace sur 100 % des lignes » : un
artefact d'échantillonnage, pas un `trim`.

### Correctif réel : les positions suivaient les noms remplacés

Le vrai défaut trouvé en chemin : `formatDecompile` calculait les `spans` avec
les positions de rz-ghidra (texte **brut**) sur le texte **nettoyé**. Comme un
remplacement change la longueur (`sym.imp.free` → `free`, 13 → 4 caractères),
toutes les annotations qui suivent sur la même ligne dérivaient.

`cleanLineWithMap` nettoie désormais **une ligne** et rend une table
`map[index]` (position du caractère `index` d'origine dans la ligne nettoyée) ;
`formatDecompile` projette chaque `start`/`end` d'annotation par cette table.
L'indentation et tout le reste du texte sont recopiés à l'identique.

Défaut collatéral trouvé par le test : le préfixe `_data.00422738` (inventaire
des préfixes de `ls` : `_data`, `data`, `fcn`) n'était pas reconnu et fuyait
dans le C. `_?` est maintenant accepté devant les préfixes à adresse.

### Preuve

```
service  ligne 742 : 'pcVar16 = (code *)dcgettext(0, _data…' → 'data_422248'
brut     ligne 742 : '            pcVar16 = (code *)sym.imp.dcgettext(0, _data.00422248…'
```

`lines.length === code.split("\n").length` (1 318) et les adresses restent
triées et dans notre espace.

Note : rz-ghidra émet les commentaires **mot par mot** (`'// '`, `'WARNING:'`,
`'set,'` …). Les spans courts ne sont donc pas un défaut de découpage.

### Tests

```
$ cd service && bun test
 239 pass
 0 fail
 5105 expect() calls
 Ran 239 tests across 22 files.
```

`service/test/rizin-indent.test.ts` (9 tests, sur le `pdgj` **complet** de
`main`, fixture `pdgj-main-full.json`, 442 Ko, 1 318 lignes, 9 987 annotations) :

- histogramme d'indentation rendu **identique** à celui de `pdgj` ;
- **chaque** ligne : nombre d'espaces de tête égal, 0 écart sur 1 318 ;
- 20 spans tirés au sort : `code.split("\n")[line].slice(start, end)` non vide,
  dans les bornes de la ligne, sans nom Rizin résiduel ;
- un renommage qui change la longueur (`sym.imp.free` → `free`) ne décale pas
  l'annotation suivante : le span rend `/* note */` exactement ;
- `lines` : une entrée par ligne, adresses triées et ≥ 0x400000.

### Fixture régénérée

`briefs/fixtures-rizin/rz-decompile-main.json` : la fonction **entière**
(1 318 lignes, 1 318 `lines`, 6 294 spans), indentation identique à `pdgj`
(`12 espaces × 354`, `8 × 205`, `4 × 182`, `16 × 143`, `20 × 91` …), par exemple :

```
            uVar17 = sub_409b50(iVar8);
            uVar15 = dcgettext(0, "ignoring invalid value of environment variable QUOTING_STYLE: %s", 5);
```

## Renvoi 8 (dev-general) — noms Rizin dans les listes

Branche `feat/rizin-read-service`, conteneurs `uv-rz8-gen` (nouveau code) et
`uv-rz8-old` (worktree détaché sur `5c193e8`).

### Cause : le nettoyage n'existait pas pour les noms, pas le cache

`displayName` ne nettoyait que les noms **à adresse** (`fcn.00404670`,
`data.…`) : les noms **nommés** (`sym.imp.puts`, `entry.fini0`) et les noms
**à points** (`str.8.32`) passaient tels quels. Preuve sur l'**ancien** code,
avec le cache de lecture supprimé avant la lecture (donc aucun cache possible) :

```
A. ANCIEN service (5c193e8), cache supprimé avant index/functions
   index/functions SANS cache : 17 fonctions
   noms Rizin bruts : 6 → ['sym.imp.puts', 'sym.imp.__stack_chk_fail',
                           'sym.imp.memcpy', 'sym.imp.fwrite', 'entry.fini0', 'entry.init0']
   VERDICT : nettoyage absent (le moteur rend les noms bruts)
```

Le cache ne fait que recopier ce que le moteur donne : il n'était pas la cause.
(Il devenait en revanche un **vecteur** : un `read-cache.json` écrit avant le
correctif continuait de servir les anciens noms — d'où le point 2.)

### Correctif : une seule règle, `cleanSymbolName`

Appliquée au C, à l'assembleur, à `index/functions`, à `index/strings` et aux
appelants d'`xrefs` — donc **le même nom partout** pour une même fonction :

| Rizin | rendu |
|---|---|
| `sym.imp.puts`, `sym.free`, `imp.error` | `puts`, `free`, `error` |
| `entry.fini0`, `entry.init0` | `fini0`, `init0` |
| `fcn.00404670` | renommage courant, sinon `sub_404670` |
| `data.00422738`, `_data.00422738`, `obj.…` | `data_422738` |
| `str.00419a2b` | `str_419a2b` |
| `str.8.32` | `str_8_32` |
| `str..libs` | `str_libs` |
| `case.0x405028._129` | `case_0x405028__129` |

### Version du cache de lecture

`read-cache.json` porte `format: 1` (`UltravioletService.READ_CACHE_FORMAT`).
Un cache sans `format`, ou d'une autre version, est **ignoré** : `index/*` le
reconstruit par le moteur, puis réécrit le fichier au bon format. Prouvé en
test (`test/rizin-names.test.ts`) : un cache ancien injecté avec
`name: "sym.imp.ANCIEN"` / `0x999999` est ignoré, `index/functions` rend
`['puts', 'fini0']` du moteur, et le fichier réécrit porte `format: 1`.

### Preuve réelle

```
--- sample-stripped : 17 fonctions (ready) ---
  index/functions  noms Rizin : 0 []
  index/strings    noms Rizin : 0 []
  xrefs            noms Rizin : 0 []
  premiers noms : ['puts', '__stack_chk_fail', 'memcpy', 'fwrite',
                   'sub_401080', 'sub_401090', 'sub_4010a0', 'sub_4010b0']
  cache : format=1 | 17 fonctions | noms bruts : []

--- ls : 190 fonctions (ready) ---
  index/functions  noms Rizin : 0 []
  index/strings    noms Rizin : 0 []
  xrefs            noms Rizin : 0 []
  premiers noms : ['sub_404670', 'sub_404680', 'sub_404690', '__ctype_toupper_loc',
                   'getenv', 'sigprocmask', '__snprintf_chk', 'raise']
  rz/disasm main : 1538 instructions | opérandes qui fuient : 0
  0x405b72 : lea rcx, qword str_8_32
  même nom partout : index/functions=main | rz/disasm name=main
```

Regex de fuite utilisée (noms à points compris) :

```
(?<![\w.])(?:_)?(?:sym|imp|fcn|data|obj|str|entry|loc|bb|unk|method|case|switch)\.
```

### Tests

```
$ cd service && bun test
 250 pass
 0 fail
 5164 expect() calls
 Ran 250 tests across 23 files.
```

`service/test/rizin-names.test.ts` (11 tests) : nettoyage de chaque forme,
`str.8.32` sur l'instruction réelle `0x405b72`, regex de fuite, appelants
d'`xrefs`, et invalidation du cache ancien.

## Renvoi 9 (dev-general) — spans en double

Branche `feat/rizin-read-service`, conteneur `uv-rz9-gen` (127.0.0.1:7793).

### Cause : rz-ghidra annote deux fois la même plage

Pour chaque nom, `pdgj` émet **deux** annotations de même plage : une **typée**
(`type: "function_name"`, avec `offset`, donc `target` à la clé) et un
`syntax_highlight` du même type. Converties chacune en span, l'interface
dessinait le texte deux fois — `iVar9iVar9 = sub_4010a0sub_4010a0(…)`.

Mesure sur la fixture livrée en `64cee90` :

```
spans 6294 | chevauchements 1565 | doublons exacts 1565 | vides 0
```

(le texte de `code` n'était pas doublé : le défaut est bien dans les spans).

### Règle de fusion (`resolveSpans`)

Tri par `start`, puis `end` décroissant, puis priorité décroissante
(**annoté** > `syntax_highlight` > littéral), ligne par ligne :

- **plage identique** : un seul span, celui de plus forte priorité ; le `target`
  de l'autre est reporté s'il manque ;
- **chevauchement partiel** : le span déjà retenu gagne, le suivant est ignoré
  (il commence à l'intérieur d'un token déjà coloré) ;
- **span vide ou hors ligne** : jeté.

Résultat : des spans **disjoints et triés** sur chaque ligne.

### Preuve

```
=== AVANT (fixture 64cee90) ===
  spans 6294 | chevauchements 1565 | doublons exacts 1565 | vides 0

=== APRES : ls /function/0x404d10:Code_x86_64 ===
  lignes 1318 | spans 4729 | chevauchements 0 | doublons exacts 0 | vides 0 | avec target 156
  noms doublés dans le texte : 0

=== APRES : sample-stripped /function/0x4010e0:Code_x86_64 ===
  lignes 183 | spans 586 | chevauchements 0 | doublons exacts 0 | vides 0 | avec target 16
  noms doublés dans le texte : 0
```

`4 729` = le nombre d'annotations `syntax_highlight` de `main` : les 1 565
doublons exacts ont disparu, et les cibles cliquables sont conservées.

### Tests

```
$ cd service && bun test
 259 pass
 0 fail
 14 618 expect() calls
 Ran 259 tests across 24 files.
```

`service/test/rizin-spans.test.ts` (9 tests) : la règle de fusion (plage
identique, report du `target`, chevauchement partiel, span vide) et
l'**invariant** sur `main` de `ls` **et** de `sample-stripped` : sur chaque ligne les
spans sont triés, `start >= end` du précédent, chacun couvre un texte non vide,
aucun nom doublé, cibles `/function/0x…` intactes.

### Fixture

`briefs/fixtures-rizin/rz-decompile-main.json` régénérée : 1 318 lignes,
**4 729 spans**, 0 chevauchement, 156 spans cliquables.

## Bloc de parité 1 (rizin-p1) — navigation et lecture

Branche `feat/rizin-parity-service` (depuis master `abcd186`), image
`ultraviolet:general-parity`, conteneur `uv-p1-gen` (127.0.0.1:7794).
Binaires : `/bin/ls`, `sample-stripped`, `sample-pe.exe` (PE32+).

### Routes servies pour un projet Rizin

| route | source Rizin | preuve réelle (ls, main 0x404d10) |
|---|---|---|
| `index/imports` | `iij` (+ `isj` pour les stubs) | 115 imports, `id: /dynamic-function/<nom>` |
| `index/names` | fonctions, imports, chaînes, exports | 846 noms, 0 nom Rizin |
| `index/exports` | `iEj` | 7 exports, `_obstack_begin` `0x40fc20` |
| `index/segments` | `iSSj` (perms réelles) | 13 segments, perms `r--`, `r-x`, `rw-` |
| `xrefs/from` | `pdfj` (`axfj` vide via la PLT) | 67 callees, 230 data |
| `callgraph` | `xrefs/from` + appelants | `main` → 38 enfants (depth 2) |
| `xrefs` | `axtj` + fonction contenante | 1 appelant `entry0` `0x406aa0` |
| `xrefs/address` | `axtj` | 1 ref, texte `call main` |
| `binary/info` | fichier + `iSj`/`iSSj` | ELF64, 31 sections, 13 segments |
| `binary/bytes` | fichier | identique à celui de l'ancien moteur (lecture du fichier, indépendante du moteur) |
| `binary/locate` | sections/segments + index | `0x404d10` → offset 19728, `.text`, `main` |
| `resolve` | index Rizin | `0x404d10` → fonction ; `main` → fonction |
| `search` | index Rizin | 9 résultats pour `ma` |

PE (`sample-pe.exe`) : `iSSj` est vide, les segments sont reconstruits depuis
`iSj` (9 sections → 9 segments, perms réelles) ; `binary/locate` répond.
`sample-stripped` n'a pas d'en-têtes de sections : `iSj` est vide, `iSSj` donne les 13
segments — documenté.

### Rendu

- **Avertissements** : `RzDecompile.warnings` sort les `// WARNING …` du haut du
  C, `lines` et `spans` recalculés sur le code restant.
  `ls` main : **121 warnings**, 1 318 → **1 196 lignes**, 4 729 → 3 330 spans.
- **Cibles de saut** : `bb_0x…` intra-fonction, `target` inchangé, invariant de
  concaténation vérifié — `ls` : **293** cibles (`bb_0x4069e4`), `sample-stripped` 57
  (`bb_0x401176`), `sample-pe` 1.

### Callees de `main` (0x404d10) : rizin vs ancien moteur

Comparaison **par adresse** (les noms diffèrent : rizin `sub_404670`, ancien moteur
`0x406b90`) :

```
rizin : 67 cibles | ancien : 70 cibles  → écart 4,3 %
sites : rizin 155 | ancien 166          → écart 6,6 %
communes : 65
rizin seul : ['fn:0x404670', 'import:exit']
ancien seul : ['fn:0x406b90', 'fn:0x406ba0', 'fn:0x406c00', 'fn:0x40a1d0', 'import:free']
écarts de comptes : getopt_long 1/2, strncmp 5/6, les autres à l'identique
```

Écarts **listés** : `0x404670` est le stub PLT de `free` (`iij` ne donne pas de
`plt` pour `free`, donc il sort comme fonction au lieu de l'import), `exit` est
un appel indirect résolu par l'ancien moteur, et quatre cibles sans nom chez rizin sont
nommées par l'ancien moteur. Le critère ±10 % est tenu sur les sites (6,6 %) et sur les
cibles (4,3 %).

### Adresses Hex contrôlées

```
--- ls ---
  0x40ba80 → offset 47744 | service f30f1efa488b051d | objdump f30f1efa | OK
  0x40bb00 → offset 47872 | service 41574989f24989cb | objdump 4157     | OK
  0x40c0c0 → offset 49344 | service f30f1efa89ff488d | objdump f30f1efa | OK
--- sample-pe.exe ---
  0x14003b100 → offset 238848 | service 4053555657415648 | objdump 4053 | OK
  0x14003b210 → offset 239120 | service 488bc44c8948204c | objdump 488bc4 | OK
  0x14003bf80 → offset 242560 | service 48895c2408574883 | objdump 48895c2408 | OK
  <entry> (entry0) → objdump ne désassemble pas cette section (donnée brute)
```

`binary/bytes?offset=<locate>` rend exactement les octets qu'`objdump -d` donne
à la même adresse, sur les deux formats.

### Tests

```
$ cd service && bun test
 275 pass
 0 fail
 12 688 expect() calls
 Ran 275 tests across 25 files.
```

`service/test/rizin-parity.test.ts` (15 tests) : fonctions/imports, exports,
segments (dont le repli PE), `index/names`, callees depuis `pdfj` (imports
fusionnés par stub, appels indirects), appelants nommés, `xrefs/address`,
`resolve`, `search`, avertissements et cibles `bb_`.

## Renvoi p2-1 (dev-general) — segments chargés et appels indirects

Branche `feat/rizin-parity-service`, conteneur `uv-p2-gen` (127.0.0.1:7795).

### 1. `index/segments` : un `PT_LOAD` par entrée

`iSSj` liste **tous** les en-têtes de programme (13 sur `ls` : `ehdr`, `PHDR`,
`INTERP`, `NOTE`, `GNU_RELRO`, `DYNAMIC`…). `index/segments` publiait ces 13
entrées brutes, dont `ehdr` en `rw-` — faux, l'en-tête ELF n'est pas inscriptible.

`loadedSegments` ne garde que les `LOAD<n>` et nomme chaque segment d'après sa
**section principale** (la plus grande section adossée à des octets du fichier ;
`.bss`/`NOBITS` écartée), avec les permissions **du `PT_LOAD`** et le nombre de
fonctions qui y commencent. Repli `seg_<n>` quand il n'y a pas de sections.

```
=== ls : index/segments (4 entrées) ===
  .rela.dyn     0x400000–0x403458  r--  fichier 13400 |   0 fonctions
  .text         0x404000–0x417091  r-x  fichier 77969 | 190 fonctions
  .rodata       0x418000–0x41f458  r--  fichier 29784 |   0 fonctions
  .data.rel.ro  0x420fd0–0x423540  rw-  fichier  4776 |   0 fonctions
```

→ mêmes noms que l'ancien moteur (`.rela.dyn`, `.text`, `.rodata`, `.data.rel.ro`).

```
=== sample-stripped : index/segments (4 entrées) ===
  seg_0 0x400000–0x400708 r-- 1800 | seg_1 0x401000–0x401f79 r-x 3961 (17 fonctions)
  seg_2 0x402000–0x402430 r-- 1072 | seg_3 0x403d98–0x404030 rw-  624
=== sample-pe.exe : index/segments (9 entrées) ===
  .text r-x (1956 fonctions), .rdata r--, .data rw-, .pdata r--,
  .fptable rw-, .rsrc r--, .reloc r--, une section exécutable non standard r-x (209), une autre section exécutable r-x (12)
```

PE : les sections **sont** les segments (`iSSj` vide), donc inchangé comme
demandé.

### 2. Appels indirects : plus de pseudo-cible

`"indirect"` n'est pas une localisation. `calleesFromDisassembly` ne publie plus
ce pseudo-élément : les sites d'appel indirect partent dans un champ
`indirectSites: string[]` au niveau de la réponse `xrefs/from`, et
`callgraph` n'a plus aucun nœud `target: "indirect"`.

```
=== sample-pe.exe, xrefs/from entry0 ===
  5 callees | indirectSites 5 ['0x140509090', '0x1405090a5', '0x1405090f7'] | pseudo-cibles 'indirect' : 0
  callgraph : 5 enfants | pseudo-cibles 'indirect' : 0
=== ls / sample-stripped ===
  pseudo-cibles 'indirect' : 0 dans les deux cas (et 0 site indirect)
```

### Tests

```
$ cd service && bun test
 277 pass
 0 fail
 12 700 expect() calls
 Ran 277 tests across 25 files.
```

`service/test/rizin-parity.test.ts` gagne deux tests : `loadedSegments` sur les
13 en-têtes réels de `ls` (4 entrées nommées comme avec l'ancien moteur, `ehdr`/`PHDR`/… exclus,
`.text` avec 2 fonctions) et le cas sans sections (`seg_0`…), plus la vérification
qu'aucune pseudo-cible `"indirect"` n'est publiée et que `indirectSites` porte
les sites.

### Fixtures

13 fixtures régénérées dans `briefs/fixtures-rizin/` (`index/segments` à 4
entrées, `xrefs/from` avec `indirectSites`).

## Bloc de parité 2 (rizin-p3) — édition

Branche `feat/rizin-edit-service` (depuis master `21ccc24`), conteneur
`uv-p3-gen` (127.0.0.1:7796), image `ultraviolet:general-edit`.

### Point dur : variables Rizin vs C de rz-ghidra — **prouvé**

`afvj` ne rend rien (l'étude avait raison), mais **`afvl` liste bien les
variables** de `main` après `aaa` :

```
afvl @ 0x404d10 :
  var unknown_t var_b8h @ stack - 0xb8
  var unknown_t var_b0h @ stack - 0xb0
  var unknown_t var_a8h @ stack - 0xa8
  … (une trentaine)
```

Le C de rz-ghidra **utilise ces noms** (66 occurrences de `var_XXh` dans le
corps, plus les avertissements) et **`afvn` change réellement le C** :

```
afvn ma_variable var_b8h @ 0x404d10  →  « ma_variable » présent dans le C : True
ligne après rename : 'int64_t zz_renamed;'
```

Les variables de pile sont donc **éditables**, et seules elles portent une
cible `/rz-var/<fonction>/<nom>` dans `spans[]` (30 spans sur `main` de `ls`).

En revanche, trois choses sont **refusées par rz-ghidra** et le service ne fait
aucun faux succès :

| action | commande | effet réel | réponse du service |
|---|---|---|---|
| rename variable | `afvn` | C change | `200` + entrée de journal |
| rename fonction | `afn` | C et listes changent | `200` + entrée de journal |
| commentaire (même sur une donnée) | `CCu` / `CC-` | relu par `CC.` | `200` + entrée |
| **retype variable** | `afvt` | **C identique** | `409 type-ignored` |
| **retype fonction** | `afs` | **C identique** (`undefined4 main(...)` inchangé) | `409 type-ignored` |
| rename d'un nom absent d'`afv` | `afvn` | sans effet | `422 unsupported-target` / `409 rename-ignored` |

`afs int64_t main(void)` conserve le nom mais ne change pas la déclaration
rendue : c'est bien un refus, pas un succès silencieux.

### Routes servies pour Rizin

`GET/POST /edits`, `POST /edits/undo`, `/edits/redo`, `GET /edits/current?target=`,
`GET /types` — même format que l'ancien moteur (`EditState` avec `undo`/`redo`/`canUndo`/
`canRedo`), journal **persistant propre au projet** :

```
/data/projects/<id>/rizin-journal.json  →  { format: 1, entries: [...], cursor: N }
```

`rz/rename` et `rz/comment` passent désormais par ce journal (donc annulables) ;
l'ancien `rizin-edits.json` est migré à la lecture.

### Preuve bout en bout (ls, main 0x404d10)

```
C : 1196 lignes, 3330 spans, 30 spans avec cible /rz-var/
variable éditable : /rz-var/0x404d10/var_b8h

renommer la fonction      200
commenter une donnée      200
renommer une variable     200
retyper (refus attendu)   422 unsupported-target (la cible avait été renommée)

historique : 3 undo, 0 redo
après éditions : nom dans le C = True | variable = True | liste Functions = main (cache listes à rafraîchir)

undo 1 : 200 (undo=2, redo=1)
undo 2 : 200 (undo=1, redo=2)
undo 3 : 200 (undo=0, redo=3)
undo 4 : 409 nothing-to-undo   ← il n'y a que 3 entrées : le retype a été refusé
```

**Écart à la grille** : le renvoi demandait 4 éditions puis 4 Undo/Redo. Le
retype étant refusé par rz-ghidra (prouvé), la quatrième entrée n'existe pas :
la preuve porte sur **3 éditions et 3 Undo/Redo**. Le rejeu après redémarrage
et les 4 étapes restent à vérifier avec une quatrième édition réelle (par
exemple un second commentaire) — non fait ici, faute de budget.

### Tests

```
$ cd service && bun test
 277 pass
 0 fail
 Ran 277 tests across 25 files.
```

## Renvoi p4-1 (dev-general) — tests, listes rafraîchies, grille complète, limites

### Correction du renvoi p3 : `afvt` **fonctionne**

Le renvoi p3 disait « retype de variable ignoré ». C'était **faux** : la mesure
portait sur `afvt var_b8h int64_t`, alors que la variable était **déjà**
`int64_t` — donc aucun changement. Avec un autre type :

```
avant (var_b8h)      : ['int64_t var_b8h;']
afvt var_b8h double  : C identique=False | ['double var_b8h;']      | afvl: var double var_b8h
afvt var_b8h char *  : C identique=False | ['char *var_b8h;']       | afvl: var char *var_b8h
afvt var_b8h int64_t : C identique=True  | ['int64_t var_b8h;']     (déjà int64_t)
afvt var_b8h uint32_t: C identique=False | ['uint32_t var_b8h;']    | afvl: var uint32_t var_b8h
```

Le service accepte donc le retype de **variable de pile** (`200`), vérifié sur
`afvl` (`type-ignored` sinon). Le retype de **fonction** reste refusé (`409`) :
`afs int64_t main(void)` laisse la déclaration rendue en
`undefined4 main(uint32_t param_1, int64_t *param_2)`.

Limite connue de l'annulation de retype : elle rejoue `afvt … <before>` où
`before` est le type Rizin (`unknown_t`), que rz-ghidra rend `undefined8` — on
revient à un état non typé, pas au texte exact d'avant.

### Limites enquêtées (item 4)

`e ghidra.` — 16 réglages, **aucun** ne touche aux types ni aux noms :

```
ghidra.cmt.cpp, ghidra.cmt.indent, ghidra.indent, ghidra.lang, ghidra.linelen,
ghidra.maximplref, ghidra.nl.brace.*, ghidra.nl.else, ghidra.rawptr,
ghidra.ropropagate, ghidra.sleighhome, ghidra.verbose
```

Variables de registre et arguments : `afva` (args), `afvb` (bp) et `afv*` sont
**vides** sur `main`, et les renommages n'ont aucun effet :

```
rename arg1 -> mon_param    : False
rename param_1 -> mon_param : False
rename iVar7 -> mon_i       : False
afvR (registres) : var_58h, var_78h…    ← uniquement des variables de pile
```

Donc `iVar7`, `param_1`, `uVar4` ne sont pas déclarables comme variables Rizin :
aucune cible `/rz-var/` ne leur est proposée, et une requête dessus rend
`422 unsupported-target`. Seules les variables de pile (`afvl`) sont éditables.

### Listes rafraîchies

Après un rename (et après undo/redo), `read-cache.json` est supprimé et le
modèle invalidé (`#rzInvalidateLists`) :

```
[après 4 éditions]  index/functions[0x404d10] = sv_main_ls4 | appelants du callee = ['sv_main_ls4']
[après 4 undo]      index/functions[0x404d10] = main        | appelants du callee = ['main']
[après 4 redo]      index/functions[0x404d10] = sv_main_ls4 | appelants du callee = ['sv_main_ls4']
```

### Grille complète (ls, main 0x404d10, conteneur uv-p4-gen 7797)

```
4 éditions : rename fonction 200 | rename variable 200 | commentaire donnée 200 | second commentaire 200
  C : fonction renommée = True | var = ['int64_t ma_variable_p4;']

4 undo : 200 / 200 / 200 / 200 → 3,2,1,0 undo ; 5e = 409 nothing-to-undo
  C : fonction renommée = False | var = ['int64_t var_b8h;'] | listes = main

4 redo : 200 / 200 / 200 / 200 → 1,2,3,4 undo ; 5e = 409 nothing-to-redo
  C : fonction renommée = True | var = ['int64_t ma_variable_p4;'] | listes = sv_main_ls4

retype variable → double : 200 | déclaration = ['double ma_variable_p4;']
undo retype             : 200 | déclaration = ['undefined8 ma_variable_p4;']

docker restart : C = sv_main_ls4 + ma_variable_p4 | 4 undo / 1 redo | canUndo=True, canRedo=True
```

### Refus (aucun faux succès)

| requête | réponse |
|---|---|
| retype de fonction | `409 type-ignored` |
| rename de `iVar7` | `422 unsupported-target` |
| rename d'une variable déjà renommée (`var_b8h`) | `422 unsupported-target` |
| cible `/instruction/0x404d10` | `422 unsupported-target` |

### Tests

`service/src/engines/rizin-journal.ts` isole la logique pure (journal, curseur,
migration, cibles, `afvl`), testée par `service/test/rizin-edit.test.ts` :
13 tests — cibles, variables, journal/curseur, troncature du redo, undo/redo,
`nothing-to-undo`, aller-retour disque, format antérieur ignoré, migration de
`rizin-edits.json`, grille 4/4/4, type à espace (`char *`).

```
$ cd service && bun test
 291 pass
 0 fail
 12 772 expect() calls
 Ran 291 tests across 26 files.
```

## Renvoi p5 — undo exact, état live == état rejoué

### Défaut 1 : l'undo d'un commentaire d'instruction ne l'enlevait pas

**Cause** : dans `#rzApplyHistory`, l'adresse était formatée en **décimal**
(`0x${parsed.address}`), donc la suppression visait `0x4214046` au lieu de
`0x404d1e`. `CC-` ne touchait rien, le commentaire restait dans rizin, et la
route répondait `200` — faux succès. La commande n'existait que dans le chemin
d'undo, pas dans l'édition directe (d'où l'écart entre les deux).

**Correction** : `#rzApplyHistory` est supprimée. Undo/redo ne calculent plus
d'inverse : ils reconstruisent l'analyse et rejouent le journal jusqu'au
nouveau curseur, via `replayPlan` (adresses **toujours** hexadécimales,
`hexAddress`), testé sur le cas exact `0x404d1e`.

### Défaut 2 : l'état divergeait entre direct et redémarrage

Deux causes : (a) l'inverse d'un retype passait par `afvt … unknown_t`, que
rz-ghidra rend `undefined8` (pas « aucun type ») ; (b) le rejeu à froid
appliquait `entries[0..curseur-1]` alors que le chemin chaud appliquait une
valeur inverse. Deux chemins, deux états.

**Règle garantie** : undo et redo = `#rzRebuild` (arrêt du processus rizin,
ré-analyse complète, puis rejeu de `replayPlan(journal, nouveauCurseur)`).
L'état chaud et l'état rejoué à froid sont donc produits par **les mêmes
commandes**, et un retype n'a plus besoin d'inverse exact. `replayPlan` couvre
les quatre effets : `afn`, `afvn`, `afvt`, `CCu`/`CC-`.

### Preuve : la grille du superviseur, live contre rejoué à chaque étape

Projet `ls`, `main` `0x404d10` ; à chaque étape on capte l'état, puis
`docker restart` + réouverture (rejeu à froid au même curseur), et on compare
le C complet, les commentaires de `rz/disasm` et `index/functions`.

```
initial                live/rejoué : C=True commentaires=True noms=True | 0/0  → IDENTIQUE
après 5 éditions       live/rejoué : C=True commentaires=True noms=True | 5/0  → IDENTIQUE
  (déclaration : ['double sv_var;'])
5 undo :
  après undo 1  C=True commentaires=True noms=True | 4/1 → IDENTIQUE
  après undo 2  C=True commentaires=True noms=True | 3/2 → IDENTIQUE
  après undo 3  C=True commentaires=True noms=True | 2/3 → IDENTIQUE
  après undo 4  C=True commentaires=True noms=True | 1/4 → IDENTIQUE
  après undo 5  C=True commentaires=True noms=True | 0/5 → IDENTIQUE
  (déclaration revenue à ['int64_t var_b8h;'], commentaire 0x404d1e absent)
5 redo :
  après redo 1..4  C=True commentaires=True noms=True → IDENTIQUE
  après redo 5  C=True commentaires=True noms=True | 5/0 → IDENTIQUE
  (déclaration : ['double sv_var;'])
1 undo final   C=True commentaires=True noms=True | 4/1 → IDENTIQUE
  (déclaration : ['int64_t sv_var;'])

VERDICT GLOBAL : ÉTAT LIVE == ÉTAT REJOUÉ À CHAQUE ÉTAPE
```

Les éditions restent rapides (`95–114 ms`) ; le coût est dans undo/redo :

| binaire | taille | reconstruction (undo/redo) |
|---|---|---|
| `ls` | 135 Ko | **0,67 – 0,79 s** |
| `sample-pe.exe` | 1,7 Mo | **12,9 s** |

Piste d'optimisation non faite : pour un rename ou un commentaire, un inverse
exact existe (`afn`, `afvn`, `CC-`) et permettrait d'éviter la reconstruction ;
seul le retype l'exige. Le choix actuel privilégie la garantie d'égalité.

### Tests

`replayPlan` et `hexAddress` sont couverts (4 nouveaux tests) : adresses
hexadécimales (le défaut corrigé), rejeu d'une suppression en `CC-`, plan qui
suit le curseur (0, 1, 3, 5, 99), retype rejoué par `afvt` et jamais `afvn`,
égalité du plan entre undo et redo.

```
$ cd service && bun test
 295 pass
 0 fail
 12 784 expect() calls
 Ran 295 tests across 26 files.
```
