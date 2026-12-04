# Contrat — Émulation

Émulateur : **Qiling 1.4.6 / Unicorn 2.1.4**, dans un venv isolé (`/opt/uv-emu`), jamais le Python
de rev.ng. Les mesures qui fondent ce contrat sont dans `docs/EMU-SPIKES.md` (bloc E0) ; les points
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
load {binary, rootfs, base, argv[], env{}, stdin_b64, mode:"process"|"function", entry?, args?[]}
step {count=1}          stepOver {}         stepOut {}         runTo {address}
cont {limit?}           pause {}            stepBack {count=1}
bpSet {address, condition?, action?, autoContinue?}   bpDel {address}   bpList {}
watchSet {address, size, access:"r"|"w"|"rw"}          watchDel {address}
regSet {name, value}    memRead {address, size<=65536}  memWrite {address, hex}
stdinWrite {b64}        output {after}  -> {chunks:[{fd, b64, seq}]}
events {after}          -> {events:[{seq, kind:"syscall"|"import"|"bp"|"fault", pc, text}]}
stack {count=32}        -> {sp, entries:[{address, value}]}
maps {}                 -> {regions:[{start, end, perms, label}]}
snapshot {name}  restore {name}   coverage {} -> {addresses:[...]}   quit {}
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

```
POST /start      {argv?, env?, stdin?, mode?, entry?, args?}  -> EmuState
POST /stop                                                     -> {ok:true}
POST /step | /step-over | /step-out | /step-back | /continue | /pause | /run-to {address}
GET  /state?after=<seq>      (long-poll 25 s)                  -> EmuState
POST /breakpoints {address, condition?, action?, autoContinue?}  DELETE /breakpoints/<address>
GET  /breakpoints
POST /watchpoints {...}  DELETE /watchpoints/<address>
POST /registers {name, value}
GET  /memory?address=&size=   POST /memory {address, hex}
     → GET répond {address, bytes: <base64>, hex: <hexadécimal>}
POST /stdin {text}           GET /output?after=   GET /events?after=
GET  /stack   GET  /maps   GET  /coverage
POST /snapshots {name}  POST /snapshots/<name>/restore
POST /to-patch {address, size}   // copie la mémoire émulée en patch (contrat patch,
                                 // kind "manual", source "emu", via mergePatch)
```

## Erreurs (codes)

```
emu_not_running       aucune session chargée (ou terminée)
emu_busy              une commande est déjà en vol
emu_unsupported_format  format non géré (ni ELF x86-64, ni ELF x86, ni PE)
emu_unsupported_arch  architecture non gérée
emu_bad_address       adresse invalide, non mappée, ou taille hors bornes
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
