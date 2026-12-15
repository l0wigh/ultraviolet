# Contrat — Émulation

Émulateur : **Qiling 1.4.6 / Unicorn 2.1.4**, dans un venv isolé (`/opt/uv-emu`), jamais le Python
embarqué par les moteurs. Les mesures qui fondent ce contrat sont dans `docs/EMU-SPIKES.md` (bloc E0) ; les points
« Ajustements après E0 » du plan priment sur le plan initial et sont repris ici.

## Protocole démon (stdin/stdout, JSON lines, une commande en vol)

```
Requête  : {"id": 7, "cmd": "<nom>", ...args}
Réponse  : {"id": 7, "ok": true,  "state": EmuState, ...}
         | {"id": 7, "ok": false, "error": "<code>", "message": "..."}
```

Une ligne = un objet JSON. Une seule commande en vol : le service attend la réponse de `id` avant
d'envoyer la suivante. Le démon ne meurt jamais sur une commande invalide ou une faute d'émulation :
il répond `ok:false` et reste vivant (`quit` mis à part).

## EmuState

```json
{
  "seq": 42,
  "status": "idle" | "paused" | "running" | "exited" | "faulted",
  "reason": "breakpoint" | "step" | "watch" | "fault" | "exit" | "user" | "limit" | null,
  "pc": "0x1001846",
  "regs": {"rax": "0x0", "rip": "0x1001846", "...": "..."},
  "flags": {"CF":0,"PF":1,"AF":0,"ZF":1,"SF":0,"TF":0,"IF":1,"DF":0,"OF":0},
  "changed": ["rax", "rip"],
  "exitCode": null,
  "fault": null,
  "steps": 1234,
  "historyDepth": 37
}
```

- `seq` est incrémenté à **chaque** changement d'état (c'est la clé du long-poll `GET /state?after=`).
- `regs` : jeu complet de l'architecture (x86-64 ou x86), valeurs hexadécimales minuscules.
- `flags` : vue décomposée de `eflags`, toujours les neuf mêmes clés.
- `changed` : registres modifiés par la **dernière** commande (drapeaux repliés sur `eflags`).
- `fault` : `{"kind": "unmapped_read"|"unmapped_write"|"unmapped_fetch"|"syscall"|"other", "address": "0x…", "pc": "0x…"}`.
- `steps` : instructions exécutées depuis le `load`, **comptées par un hook de code** (donc exact
  pour `step` comme pour `cont` ; coût mesuré ×4,3 en E0.5 — c'est le prix de la couverture).
- `historyDepth` : nombre de pas disponibles pour `stepBack` (profondeur du journal de deltas).

## Commandes démon

```
load {binary, rootfs, base, argv[], env{}, stdin_b64, stdinMode:"tty"|"pipe",
      mode:"process"|"function", entry?, args?[], convention:"sysv"|"ms"}
loadFunction {entry, args:[{type:"int"|"string"|"ptr"|"bytes", value}], convention?}
step {count=1}          stepOver {}         stepOut {}         runTo {address}
cont {limit?}           pause {}            stepBack {count=1}
bpSet {address, condition?, action?, autoContinue?}   bpDel {address}   bpList {}
watchSet {address, size, access:"r"|"w"|"rw"}          watchDel {address}
regSet {name, value}    memRead {address, size<=65536}  memWrite {address, hex}
stdinWrite {b64}        output {after}  -> {chunks:[{fd, b64, seq}]}
events {after}          -> {events:[{seq, kind:"syscall"|"import"|"bp"|"fault", pc, text}]}
stack {count=32}        -> {sp, entries:[{address, value}]}
maps {}                 -> {regions:[{start, end, perms, label}]}
snapshot {name}  restore {name}   coverage {} -> {addresses:[...], limit: 200000}
trace {on:true|false} -> {lines, limit: 1000000}
quit {}
```

### Points d'arrêt : `condition`, `action`, `autoContinue`

```json
{"cmd":"bpSet","address":"0x1001922","action":{"set":{"ZF":1}},"autoContinue":true}
```

- **`action.set`** : dictionnaire `{"<registre ou drapeau>": <valeur>}` appliqué **à chaque passage**
  du point d'arrêt, dans la **boucle de pilotage** (jamais dans la callback du hook — voir la règle
  ci-dessous). Les drapeaux acceptés sont `CF PF AF ZF SF TF IF DF OF`, appliqués à `eflags`.
- **`autoContinue: true`** : le point d'arrêt ne rend pas la main au service ; l'action est appliquée
  puis l'exécution reprend. C'est ce qui permet de forcer les **12 itérations** du `jnz` de boucle
  de `0x1001922` en une seule commande `cont`.
- **`condition`** : expression textuelle comparant registre/drapeau/mémoire à une constante, par
  exemple `"rcx==0"`, `"ZF==1"`, `"[rsp]==0x10"`. Tant qu'elle est fausse, le point d'arrêt ne
  déclenche pas. Une condition illisible est refusée à `bpSet` (`emu_bad_address` n'est pas utilisée
  ici : le code d'erreur est `emu_bad_condition`).
- Sans `autoContinue`, un passage avec action **s'arrête** (`status: paused`, `reason: breakpoint`)
  après avoir appliqué l'action.

### Reprise : enjamber le point d'arrêt

**Reprendre avec `emu_start(begin=pc)` alors qu'un hook d'adresse est posé sur `pc` redéclenche
aussitôt le point d'arrêt** : c'est la boucle infinie constatée en E0 (et reproduite par le
superviseur). Règle du démon, identique à celle de tout débogueur :

1. au moment de reprendre (`cont`, `step`, `stepOver`, `stepOut`, `runTo`), si `pc` porte un point
   d'arrêt, le démon exécute **un pas** avec ce point neutralisé (drapeau `skip_once`), puis
   seulement ensuite continue ;
2. un point d'arrêt ne se déclenche donc jamais « sur place » : `cont` depuis un arrêt avance
   toujours d'au moins une instruction (test `test_resume_from_breakpoint_does_not_retrigger`).

### Écritures de registre : hors des hooks

Un registre écrit **dans** une callback de hook juste avant `emu_stop()` est **perdu** (unicorn
réapplique son contexte au retour) — mesuré en E0.4. Toute écriture (`regSet`, `action.set`,
restauration d'historique) se fait donc **dans la boucle de pilotage**, après l'arrêt.

## Base de chargement

L'émulateur charge le binaire à **la base du service** (`AddressMap.base`, lue par le service et
passée dans `load.base`), pour que toutes ses adresses soient celles de l'UI.

- **ET_EXEC** (non-PIE) : Qiling force `load_address = 0` (`qiling/loader/elf.py`) ; les adresses du
  fichier sont déjà celles du service. **Rien à faire**, la base passée sert de contrôle
  (`pc` d'entrée doit tomber dedans).
- **ET_DYN** (PIE) : Qiling lit la base dans le **profil**, `[OS64] load_address`. Le démon écrit un
  profil dérivé de `linux.ql` avec `load_address = base - (plus basse vaddr PT_LOAD)`.
  `ql.loader.load_address` assigné après construction **est sans effet**.

## Routes HTTP (service, préfixe `/api/uv/emu`, projet courant)

**Convention de forme, sans exception** : l'état est **toujours imbriqué** sous la clé `state`,
**jamais** à la racine de la réponse. `-> {state: EmuState}` se lit donc `{"state": {...}}`, et
`{"status": "paused", ...}` à la racine n'existe nulle part. Les autres clés (`ok`, `breakpoints`,
`chunks`, …) sont **à côté** de `state`, jamais à sa place.

```
POST /start      {argv?, env?, stdin?, stdinMode?, mode?, entry?, args?}  -> {state}
POST /stop                                                         -> {ok: true, stopped: bool}
POST /step {count?} | /step-back {count?} | /step-over | /step-out | /pause
                                                                   -> {state}
POST /continue {limit?}                                            -> {state}   (status "running")
POST /run-to {address}                                             -> {state}
GET  /state?after=<seq>      (long-poll 25 s)                      -> {state}
POST /registers {name, value}                                      -> {state}
GET  /breakpoints  -> {breakpoints: ["0x…"]}
POST /breakpoints {address, condition?, action?, autoContinue?}    -> {breakpoints, state}
DELETE /breakpoints/<address>                                      -> {breakpoints, state?}
GET  /watchpoints                                                  -> {watchpoints}
POST /watchpoints {address, size, access}                          -> {watchpoints, state}
DELETE /watchpoints/<address>                                      -> {watchpoints, state?}
GET  /memory?address=&size=                                        -> {address, bytes: <base64>, hex}
POST /memory {address, hex}                                        -> {state}
POST /stdin {text}                                                 -> {written, state}
GET  /output?after=   -> {chunks: [{fd, b64, seq}]}
GET  /events?after=   -> {events: [EmuEvent]}
GET  /stack?count=    -> {sp, entries: [{address, value, symbol}]}
GET  /maps            -> {regions: [{start, end, perms, label}]}
GET  /coverage        -> {addresses: ["0x…"], limit, truncated}
POST /snapshots {name}                                             -> {ok: true, snapshot}
POST /snapshots/<name>/restore                                     -> {ok: true, state}
POST /to-patch {address, size}                                     -> {patch, patches}
POST /trace {on}      -> {on, lines, limit}                        (E5)
GET  /trace.csv       -> text/csv  address,instruction,changed     (E5)
```

**Valeurs de `regSet` / `POST /registers`** — un drapeau (`CF PF AF ZF SF TF IF DF OF`)
n'accepte que **0 ou 1**, sous toutes ses écritures : `0`, `1`, `0x0`, `0x1`, `true`, `false`
(chaînes ou booléens JSON). Un registre accepte un entier, **décimal ou hexadécimal** (`16`,
`"0x10"`). Toute autre valeur — `"0x2"` sur un drapeau, `"abc"` sur un registre, un objet — renvoie
`emu_bad_value` (**400**) et **ne change rien** : le service valide avant d'appeler le démon, qui
valide à nouveau. Un échec silencieux est un bug : c'est ce qui se passait avec `"0x1"` sur `ZF`
(valeur ignorée, aucune erreur).

**Élément d'un watchpoint** — toujours un **objet**, dans toutes les réponses (démon `watchSet`,
`watchDel`, `watchList`, et les routes `GET`/`POST`/`DELETE`) :

```json
{"address": "0x1001846", "size": 1, "access": "w"}
```

- `address` : adresse du service, `0x…` minuscule ;
- `size` : taille surveillée en **octets** (entier > 0 ; défaut 8) ;
- `access` : `"r"`, `"w"` ou `"rw"` (défaut `"w"`) ; une autre valeur est `emu_bad_value` (400), une
  taille nulle ou négative `emu_bad_address` (400).

Des chaînes seules (`["0x1001846"]`) ne portent ni la taille ni l'accès : c'est le défaut corrigé,
l'interface affichait « byte(s) » sans adresse. `GET /watchpoints` existe comme `GET /breakpoints`.

Routes renvoyant **`{ok: true}`** seul (plus un champ propre) : `POST /stop` (`+ stopped`),
`POST /snapshots` (`+ snapshot`). `POST /snapshots/<name>/restore` renvoie `{ok: true, state}`.
Toutes les routes marquées `-> {state}` renvoient **exactement une clé `state`** et rien d'autre
(`/breakpoints` et `/watchpoints` ajoutent leur liste quand il y en a une).

**Les routes E4/E5 suivent la même convention** : `coverage`, `trace`, `trace.csv`, `to-patch` ne
mettent jamais `state` à la racine ; celles qui pourraient en renvoyer un l'imbriquent.

`POST /to-patch` passe par la couche de patchs existante (`mergePatch`, `kind: "manual"`,
`source: "emu"`) : le patch apparaît dans `/api/uv/patches` comme les autres.

## Entrée standard : `tty` (défaut) ou `pipe` (E4/E5)

`start` et `load` prennent `stdinMode`. Toute autre valeur est `emu_bad_value` (400).

- **`tty`** (défaut) : l'entrée se comporte comme un **terminal**. Un `read` sur le fd 0 rend **au
  plus une ligne**, `\n` **inclus**, et **au plus `count` octets** ; ce qui reste après le `\n` est
  conservé pour la lecture suivante. Un `read` plus court que la ligne rend exactement `count`
  octets, et le reliquat reste en attente.
- **`pipe`** : comportement d'un tube — un `read` rend tout ce qui est disponible, jusqu'à `count`.
  C'est l'ancien comportement ; il reste offert, mais ce n'est pas ce qu'un débogueur fait.

Les **deux chemins de lecture** suivent le même mode : le syscall `read` brut (Qiling lit
`ql.os.stdin`) et les fonctions libc émulées (`fgets`, `scanf`, `getchar`, …), qui finissent sur le
même flux — et, en mode fonction, les **bouchons** `fgets`/`scanf`/`getchar` lisent le même flux.
`stdinWrite` (console) écrit dans ce même flux et suit donc le mode de la session.

Cas réel qui a motivé le réglage (`emu/test/fixtures/crackme-read`) : le binaire lit le nom par
`read(0, buf, 15)` puis un `scanf("%d")`. Avec `hello\n26556\n` :

| mode | `rax` à `0x4010e7` | sortie |
|---|---|---|
| `tty` | `0x67bc` (nom = `hello`) | `Good Job !` |
| `pipe` | `0xd06c` (nom = `hello\n26556\n`) | `This is not the good password !` |

## Fonction isolée (`mode:"function"`, E4)

`load` avec `mode:"function"` **n'exécute pas** le processus : le démon prépare un bac à sable, saute à
`entry` et rend la main quand la fonction revient.

```json
{"cmd":"load","mode":"function","binary":"…","rootfs":"…","base":"0x1000000",
 "entry":"0x10017c0","convention":"sysv",
 "args":[{"type":"string","value":"AAAA"},{"type":"int","value":42}]}
```

- **Conventions** (`convention`, défaut : `sysv` pour ELF, `ms` pour PE) :
  - **SysV x86-64** : `rdi, rsi, rdx, rcx, r8, r9` (6 entiers), le reste sur la pile ;
  - **Microsoft x64** : `rcx, rdx, r8, r9`, les 4 suivants sur la pile, avec **32 octets d'espace
    fantôme** réservés par l'appelant.
- **Types d'argument** : `int` (entier 64 bits), `ptr` (adresse brute, hexadécimale),
  `string` (chaîne UTF-8 terminée par NUL, allouée dans le **tas émulé**), `bytes` (hexadécimal,
  alloué de la même façon). Le `load` rend, pour chaque argument, l'adresse allouée dans
  `state.args[i].address`, pour que l'UI montre les tampons dans la vue Mémoire.
- **Tas émulé** : région `0x70000000`–`0x70010000` (64 Kio), un par session de fonction ; les chaînes
  y sont écrites à la suite. La **pile** est `0x80000000d000`–`0x800000010000`, `rsp` aligné sur 16.
- **Adresse de retour sentinelle** : `0xdead0000`, mappée et **piégée**. Quand `rip` y arrive, la
  fonction est considérée revenue : `status: "exited"`, `reason: "exit"`, `exitCode: 0`,
  **`returnValue`: `rax`** (hexadécimal).
- **Bouchons d'imports** : chaque import a une entrée de PLT/GOT (ELF) ou d'IAT (PE) ; le démon
  remplace la cible par une adresse de **bouchon** dans la région `0x50000000`, et pose un hook
  dessus. Chaque appel produit un `event` (`kind: "import"`) avec ses arguments décodés.

| import | comportement du bouchon |
|---|---|
| `strlen` | `rax` = longueur de la chaîne argument |
| `strcmp`, `strncmp` | `rax` = comparaison lexicographique (-1/0/1) |
| `memcmp` | `rax` = comparaison sur `n` octets |
| `memcpy`, `memmove` | copie, `rax` = destination |
| `memset` | remplissage, `rax` = destination |
| `puts`, `printf`, `putchar`, `fputs` | **sortie seulement** (écrite dans `output`), `rax` = nombre d'octets ou 0 |
| tout autre import | `rax = 0` |

- Si le démon ne sait pas énumérer les imports d'un binaire (format non géré), il le dit :
  `emu_unsupported_format` avec un message explicite, jamais un succès silencieux.

## PE (E4, D2a)

**Un PE s'utilise en mode `function` seulement**, et **sans environnement Windows** : le chargeur PE
de Qiling 1.4.6 est contourné volontairement, parce qu'il exige une ruche de registre et les DLL de
l'image —

```console
$ Qiling(["check-pe.exe"], "<rootfs Linux>")
QlErrorFileNotFound: Windows registry directory not found: "<rootfs>/Windows/registry"!
$ # avec un dossier `Windows/registry` vide :
QlErrorFileNotFound: Windows registry hive not found
```

Le démon fait donc lui-même ce que le chargeur aurait fait :

1. `pefile` lit le PE, ses sections et sa table d'imports ;
2. les sections sont écrites à **`ImageBase + VirtualAddress`** dans un **Unicorn nu** (`QL`-less),
   avec les droits `r/w/x` de l'image ; la pile, le tas (`0x70000000`), les bouchons (`0x50000000`)
   et la sentinelle (`0xdead0000`) sont mappés de la même façon ;
3. chaque entrée d'**IAT** est remplacée par l'adresse d'un bouchon Python : mêmes bouchons que pour
   un ELF (`strlen`, `strcmp`, `strncmp`, `memcmp`, `memcpy`, `memmove`, `memset`, `puts`, `printf`,
   `putchar`, `fputs`, plus les alias Windows `lstrlenA`, `lstrcmpA`) ; **tout autre import renvoie
   `rax = 0`** et chaque appel est tracé dans `events` ;
4. convention **Microsoft x64** par défaut : `rcx, rdx, r8, r9`, puis la pile, avec **32 octets
   d'espace fantôme** réservés par l'appelant (`[rsp]` = adresse de retour, `[rsp+8 … +40]` = fantôme,
   arguments de pile à partir de `[rsp+0x28]`) ;
5. à la sentinelle : `status: "exited"`, `returnValue` = `rax`, `pc` = `0xdead0000`.

Fixture committée : `emu/test/fixtures/check-pe.exe` (PE64 x64, `x86_64-w64-mingw32-gcc` dans un
conteneur jetable, `check(char*)` exportée à `0x140001530`). Mesure : `check("AAAA")` → `exited`,
`returnValue 0x0`, `events` = `strlen("AAAA") = 0x4`, `strcmp("AAAA", "AAAA") = 0x0`,
`puts("ok") = 0x3`, sortie `ok\n`.

- `mode: "process"` sur un PE reste **refusé** : `emu_unsupported_format` (409), message
  « A PE image needs its Windows DLLs; use mode "function" ». Aucune DLL n'est fournie.
- Pas de bouchon Windows au-delà de ceux listés : un import inconnu renvoie 0 **et le dit** dans
  `events` ; ce n'est pas une émulation de l'API Windows.
- `snapshot`/`restore` ne sont pas disponibles pour un PE (pas de `Qiling` derrière) :
  `emu_unsupported_format` explicite.
- Un PE 32 bits (PE32) n'est pas géré (aucune fixture, `emu_unsupported_arch`).

## Écriture dans le code (`memWrite`, E4)

`memWrite` est autorisé **partout**, `.text` compris. Mesure : l'écriture est prise en compte
**immédiatement** (`90 90` sur le `jnz` de `0x1001846` → le pas suivant donne `0x1001847`, puis
`0x1001848`), y compris dans un bloc déjà exécuté. Le `faulted` observé en E2 venait d'ailleurs : les
**quatre autres octets** de l'instruction écrasée (`23 01 00 00`, un `and`) s'exécutaient ensuite et
faisaient dériver le flot. Écrire dans le code est donc permis, mais **une instruction patchée doit
être écrasée en entier** (ou complétée par des `nop`), sinon l'exécution casse — c'est la sémantique,
pas un bug.
Par sécurité, le démon appelle `uc.ctl_flush_tb()` après chaque écriture (aucun coût mesurable).

## `events` décodés (E4)

Chaque entrée porte `name`, `args` (liste de valeurs lisibles) et `result` :

```json
{"seq":12,"kind":"import","pc":"0x100183d","name":"fgets",
 "args":["0x80000000dd00","64","stdin"],"result":"0x80000000dd00",
 "text":"fgets(0x80000000dd00, 64, stdin) = 0x80000000dd00"}
{"seq":13,"kind":"import","pc":"0x10017df","name":"puts",
 "args":["\"password: \""],"result":"0xa","text":"puts(\"password: \") = 0xa"}
```

- les **chaînes** sont lues en mémoire et **bornées à 64 octets**, affichées entre guillemets ;
- les **entiers** sont en hexadécimal `0x…` ;
- les descripteurs connus sont nommés (`stdin`, `stdout`, `stderr`) ;
- `GET /api/uv/emu/events?after=` expose exactement ces entrées.

## Retour arrière pendant `cont` (E4)

Le journal de deltas est **actif pendant `cont`**, en **fenêtre glissante de 10 000 entrées** (les
plus anciennes sont oubliées : `historyDepth` plafonne à 10 000).

**Granularité** (mesurée, c'est le point qui compte) :

| commande | granularité du journal | coût sur la recette `revchall` |
|---|---|---|
| `step`, `stepOver`, `stepOut` | **une entrée par instruction** | négligeable (quelques pas) |
| `cont`, `runTo` | **une entrée par bloc de base** | **×1,03** (0,755 s contre 0,736 s sans journal) |

Le journal par instruction pendant `cont` a été implémenté puis **rejeté** : **×12,5** sur la phase
de `cont` (0,213 s contre 0,017 s) et **×3,04** sur la recette complète — au-delà de la limite de ×2.
Un `stepBack` après un `cont` recule donc **jusqu'au début du dernier bloc de base**, pas d'une
instruction : c'est le compromis retenu, et `historyDepth` le dit (une entrée = un bloc pour un
`cont`). Le démarrage du *loader* n'est jamais enregistré (98 000 instructions de bruit).

## Couverture (E5)

- hook de **bloc** (`hook_block`), pas d'instruction : une adresse par **bloc de base** exécuté ;
- `GET /api/uv/emu/coverage` → `{addresses: ["0x…"], limit: 200000}` ;
- adresses dans l'**espace du service** ; au-delà de la borne, les nouvelles adresses sont ignorées
  (le drapeau `truncated: true` le signale).

## Trace (E5)

- `POST /api/uv/emu/trace {on: true|false}` active un **hook de code** (coût mesuré ×4,3 en E0.5) ;
- `GET /api/uv/emu/trace.csv` → `text/csv` (guillemets, virgules échappées), en-tête
  `address,instruction,changed`, une ligne par instruction exécutée depuis l'activation, bornée à
  **1 000 000 de lignes** ;
- la colonne `instruction` est remplie par **capstone**, sur les octets lus dans la mémoire émulée
  (`Cs(CS_ARCH_X86, CS_MODE_64|32)` selon le binaire) : `jne 0x1001895`, `push rbp`, … — jamais
  laissée vide quand la page est lisible ;
- `changed` = registres modifiés par l'instruction, séparés par `;` (drapeaux repliés sur `eflags`) ;
- `POST /api/uv/emu/trace {on:false}` désactive et **purge** le tampon ; la trace survit à un `cont`.

## Commandes `uv emu` (E5)

Dans la barre, mode `uv` :

```
emu start [stdin]        emu step [n]        emu cont        emu bp <addr> [cond]
emu bc <addr>            emu regs            emu set <reg> <val>            emu x <addr> [n]
emu stop
```

- `emu start [stdin]` démarre (ou redémarre) la session ; `stdin` est envoyé au programme ;
- `emu bp` accepte une condition du contrat (`rcx==0`, `ZF==1`, `[rsp]==0x10`) ;
- `emu x <addr> [n]` affiche `n` qwords (8 par défaut) sous la forme `adresse  valeur` ;
- `emu regs` affiche `nom  valeur` pour tous les registres et les drapeaux ;
- ces commandes passent par les routes `/api/uv/emu/*` : rien n'est exécuté en dehors du démon.

## `pcSymbol` de repli (E5)

Quand **aucune** fonction de l'index ne contient `pc` (cas d'un binaire sans `main`), le service renvoie
le symbole connu **le plus proche en dessous**, sous la forme `entry0+0x146`, **seulement s'il est à
moins de 4 Kio** (`pc - start <= 0x1000`) ; sinon `null`. Le champ reste `null` si l'index est vide.

## Erreurs (codes)

```
emu_not_running       aucune session chargée (ou terminée)
emu_busy              une commande est déjà en vol
emu_unsupported_format  format non géré (ni ELF x86-64, ni ELF x86, ni PE)
emu_unsupported_arch  architecture non gérée
emu_bad_address       adresse invalide, non mappée, ou taille hors bornes
emu_bad_value         valeur de registre/drapeau illisible, ou hors 0/1 pour un drapeau
emu_bad_condition     condition de point d'arrêt illisible
emu_limit             limite d'instructions ou de temps atteinte
emu_fault             faute d'émulation (mémoire, appel système) ou exception interne
emu_daemon_died       le processus démon a disparu (côté service)
emu_no_history        plus assez d'historique pour `stepBack`
```

## Règles

- Toutes les adresses sont dans l'espace du service (celui de l'UI), en `0x…` minuscule.
- L'émulateur charge le binaire **avec la surcouche `patches.json`** au moment du `start`.
- Le binaire d'origine n'est **jamais** modifié ; `memWrite` ne touche que la mémoire émulée.
- **Bac à sable (D5)** : réseau désactivé (`socket`/`connect` renvoient `-ENETUNREACH`), rootfs copié
  dans un dossier temporaire **par session** et supprimé à la fin, limite d'instructions par commande
  (défaut 50 000 000), timeout de commande à **30 s**.
- **`RLIMIT_AS` = 3 Gio, et non 1 Gio comme prévu par D5.** Mesure : à 1 Gio, la première émulation
  échoue sur `Could not allocate dynamic translator buffer` (unicorn réserve un large espace virtuel
  pour son traducteur) ; 2 Gio passe parfois puis échoue ; **3, 4 et 6 Gio sont stables** (20/20
  tests). La limite qui borne réellement la mémoire **résidente** reste celle du conteneur
  (`docker run --memory`), `RLIMIT_AS` bornant l'espace virtuel.
- `exit_code` de Qiling vaut **0 par défaut** : le démon le met à `None` après le chargement, sinon
  « pas encore sorti » et « sorti avec 0 » seraient indistinguables.
- **Pas à pas** : `step` vaut `emu_start(begin=pc, end=0, count=1)` ; `cont` vaut `count=0` ; un pas
  coûte 0,008 ms (E0.5), un `cont` avec hook de code ~424 000 instructions/s.
- **Retour arrière** : journal de **deltas** (registres modifiés + écritures mémoire attrapées avant
  écriture), profondeur **10 000 pas**. `ql.save` n'est pas utilisé (9,4 Mo par état, E0.6) ; il ne
  sert qu'à `snapshot`/`restore` nommés, à la demande explicite.
- Le journal est alimenté **par instruction** pendant `step`, `stepOver`, `stepOut` et au point
  d'arrêt d'un `cont` : `stepBack` remonte donc les pas d'une commande `step` et les arrêts, pas
  chaque instruction d'un `cont` long (ce serait 100 % de surcoût pour un usage marginal).
