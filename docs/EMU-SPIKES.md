# Spikes d'émulation (E0) — mesures et conclusions

Branche `spike/emu`, base master `2665d90`. **Aucun code produit** : ce document est le seul
livrable. Toutes les mesures ont été faites dans un conteneur jetable construit depuis
`ultraviolet:integ`, sur une **copie** de `revchall` dans `/tmp/rootfs/tmp/`.

- Fixture : `/home/debian/workspace/briefs/fixtures/revchall`
- sha256 avant : `163cfbad3f23385359bf69f6f657edd55a881c5eacc59d98097745d47f32cad9`
- sha256 après : **identique** (vérifié en fin de document)

## Tableau récapitulatif

| point | verdict | chiffre clé |
|---|---|---|
| E0.1 distribution et Python | OK | Ubuntu 26.04, **pas de Python système** (seul le Python embarqué du moteur d'alors, 3.14.6) |
| E0.2 installation Qiling | OK **avec réserve** | qiling **1.4.6**, unicorn **2.1.4**, capstone 5.0.7 ; `/opt/uv-emu` = **138 Mo** ; `pillow` ne s'installe pas sur Python 3.14 |
| E0.3 exécution complète | OK | base **0x1000000** (= `AddressMap.base`), `Wrong.` en **0,057 s** |
| E0.4 arrêt, ZF, reprise | **OK** | `Correct! flag{jump_table_in_the_ghost}`, exit 0 |
| E0.5 coût d'un pas | OK | **0,008 ms** par pas (`count=1`) ; **424 000 instr/s** avec hook de code |
| E0.6 retour arrière | OK, conclusion ferme | `save` **4,4–5,0 ms** mais **9,4 Mo** par snapshot → journal de deltas |
| E0.7 fonction isolée | OK | appel isolé OK (rax=0x20000100) ; import **KO** (`UC_ERR_FETCH_UNMAPPED`) |
| E0.8 PE | **KO (pas de fixture)** | aucun PE dans `briefs/fixtures`, rien téléchargé |
| E0.9 ESIL en comparaison | **KO** | jamais 0x1001846 : `aes 200` échoue à 0x10019f2, `aesu` boucle (timeout 20 s) |

---

## E0.1 — Distribution de l'image et Python disponible

```console
$ docker run --rm --entrypoint sh ultraviolet:integ -c 'cat /etc/os-release | head -3; \
    ls -l /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/libc.so.6; python3 --version; which python3'
PRETTY_NAME="Ubuntu 26.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="26.04"
-rwxr-xr-x 1 root root 2190608 Sep  3 14:09 /lib/x86_64-linux-gnu/libc.so.6
lrwxrwxrwx 1 root root      44 Sep  3 14:09 /lib64/ld-linux-x86-64.so.2 -> ../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
Python 3.14.6
/moteur/root/bin/python3        # chemin abrégé
```

Et sans le `PATH` du moteur d'alors :

```console
$ docker run --rm --entrypoint sh ultraviolet:integ -c '/usr/bin/python3 --version'
/usr/bin/python3: not found
```

**Conclusion** : Ubuntu 26.04, `ld-linux` et `libc` présents, **aucun Python système** — le seul
interpréteur est celui embarqué par le moteur d'alors (3.14.6), qu'il ne faut pas polluer. Il faut donc installer
`python3` + `python3-venv` (apt) et créer `/opt/uv-emu` (décision D1).

## E0.2 — Qiling, version épinglée et coût

Installation prévue par le plan :

```console
$ apt-get install -y --no-install-recommends python3 python3-venv
$ python3 -m venv /opt/uv-emu && /opt/uv-emu/bin/pip install 'qiling==1.4.6'
...
ERROR: Failed building wheel for pillow
ERROR: Failed to build installable wheels for some pyproject.toml based projects (pillow)
```

**`pillow` n'a pas de wheel pour Python 3.14 et ne compile pas** (pas d'en-têtes). `pillow` n'est
pas dans les dépendances directes de Qiling 1.4.6 (`METADATA` : capstone, unicorn, pefile,
python-registry, keystone-engine, pyelftools, gevent, multiprocess, pyyaml, python-fx, questionary,
termcolor…). Il vient de **`python-fx`**, seule dépendance qui le tire, et c'est elle qui échoue :

```console
$ /opt/uv-emu/bin/pip install -q python-fx 2>&1 | tail -3
  ERROR: Failed building wheel for pillow
ERROR: Failed to build installable wheels for some pyproject.toml based projects (pillow)
```

`python-fx` n'est pas nécessaire pour charger un ELF (vérifié : les trois émulations de E0.3/E0.4
tournent sans lui). Installation retenue, **sans** `pillow` ni `python-fx` :

```console
$ /opt/uv-emu/bin/pip install --no-deps 'qiling==1.4.6'
$ /opt/uv-emu/bin/pip install capstone unicorn pefile python-registry keystone-engine \
      pyelftools gevent multiprocess pyyaml questionary termcolor unicodecsv colorama
# pip signale « requires python-fx / questionary » pendant l'installation :
# ce sont des métadonnées ; l'import et les émulations ci-dessous fonctionnent sans python-fx.
$ /opt/uv-emu/bin/python -c 'import qiling, unicorn, capstone; print(qiling.__version__, unicorn.__version__, capstone.__version__)'
qiling 1.4.6 unicorn 2.1.4 capstone 5.0.7
```

Tailles :

```console
$ du -sh /opt/uv-emu
138M    /opt/uv-emu
$ du -sh /usr/lib/python3.14
30M     /usr/lib/python3.14
```

Image : `ultraviolet:integ` **8,57 Go** → `ultraviolet:e0` **8,82 Go**, soit **+250 Mo** (apt +
venv), dont 138 Mo de venv.

**Conclusion** : 1.4.6 est la dernière version publiée de Qiling ; elle s'installe sur Ubuntu 26.04
**à condition d'exclure `pillow`**, qui n'est pas nécessaire pour émuler un ELF (il sert au rendu
d'écran). Pour E1.2 : `pip install --no-deps qiling==1.4.6` + la liste explicite ci-dessus, ou un
Python 3.12 si l'on veut `pillow`.

## E0.3 — Exécution complète de `revchall` à la base du service

Base **lue**, pas supposée (`service/src/engines/address-map.ts`, exécuté avec `bun`) :

```console
$ bun run base-tmp.ts        # buildAddressMap(readFileSync("…/revchall"))
{
  "format": "elf",
  "base": "0x1000000",
  "delta": "0x0",
  "baseToService": "0x1000000",   # clé renommée côté service
  "segments": [
    { "vaddr": "0x1000000", "fileOffset": 0,    "fileSize": 1920, "memSize": 1920 },
    { "vaddr": "0x1001780", "fileOffset": 1920, "fileSize": 752,  "memSize": 752 },
    { "vaddr": "0x1002a70", "fileOffset": 2672, "fileSize": 512,  "memSize": 1424 }
  ]
}
```

`revchall` est **ET_EXEC** (non-PIE) : `delta = 0`, base = première vaddr `PT_LOAD` = **0x1000000**.

Exécution (rootfs minimal : `ld-linux` + `libc.so.6`, binaire copié dans `/tmp/rootfs/tmp/`) :

```console
$ /opt/uv-emu/bin/python /spike/e03.py
load_address = 0x0
stdout = b'password: Wrong.\n'
temps = 0.057 s
pc final = 0x7fffb7ecd198
```

Sondage des champs du loader :

```console
$ /opt/uv-emu/bin/python /spike/e03b.py
load_address     = 0 (int)
elf_entry        = 16783232          # 0x1001780, l'entrée du service
entry_point      = 140737352008512
mmap_address     = 140736278126592
arch_pc au chargement = 0x0
première instruction émise = 0x7ffff7df8340   # ld.so, puis saut vers le binaire
```

**Comment forcer la base — ce qui est prouvé.** Le code de Qiling 1.4.6 le dit
(`qiling/loader/elf.py:100-113`) :

```python
elif elftype == 'ET_EXEC':
    load_address = 0                      # ← imposé, non paramétrable
elif elftype == 'ET_DYN':
    load_address = self.profile.getint('load_address')
```

- **ET_EXEC (revchall)** : `load_address` vaut **0 en dur**, la base est celle du fichier —
  c'est **exactement** `AddressMap.base` (0x1000000). Il n'y a rien à forcer, et rien ne *peut*
  être forcé : la mesure ci-dessous le confirme.
- **ET_DYN (PIE)** : la base vient du **profil**, `[OS64] load_address` (défaut
  `0x555555554000` dans `profiles/linux.ql`), et non de `ql.loader`.

Preuves, sur une copie de `revchall` dont on bascule `e_type` en `ET_DYN` (0x02 → 0x03) :

```console
$ /opt/uv-emu/bin/python /spike/e03c.py     # tentative par ql.loader, ET_EXEC
load_address demandé=None → elf_entry=0x1001780 (attendu 0x1001780)
load_address demandé=4096 → elf_entry=0x1001780 (attendu 0x1002780)   ← ignoré

$ /opt/uv-emu/bin/python /spike/e03d.py     # même binaire en ET_DYN, par le profil
e_type avant = 0x02
e_type après  = 0x03 (ET_DYN)
profil dérivé : load_address = 0x400000
profil par défaut      ↑ elf_entry = 0x555556555780  load_address = 0x555555554000
profil base=0x400000   ↑ elf_entry = 0x1401780       load_address = 0x400000
```

**Conclusion** : la manière prouvée de fixer la base est le **profil** (`[OS64] load_address`),
pas `ql.loader.load_address` (sans effet après construction). Pour `revchall` (ET_EXEC) la question
ne se pose pas : la base de chargement est déjà celle du service, 0x1000000, et le champ
`AddressMap.base` du service est la seule source à lire pour la donner au démon. Pour les PIE, le
service devra écrire un profil à la base d'`AddressMap` (0x400000).

## E0.4 — Contrôle pas à pas, sans recharger (preuve clé)

```console
$ /opt/uv-emu/bin/python /spike/e04.py
ARRÊT  rip=0x1001846  eflags=0x93  ZF=0
       ZF inversé → ZF=1 ; emu_start(begin=0x1001846) sans rechargement
ARRÊT  rip=0x1001922  eflags=0x6  ZF=0
       ZF inversé → ZF=1 ; emu_start(begin=0x1001922) sans rechargement
passe 1 : occurrences de 0x1001922 = 3, stdout=b'password: Wrong.\n'
passe 1 : temps = 0.063 s
passe 2 : arrêt 0x1001846 → ZF inversé, reprise
passe 2 : occurrences de 0x1001922 = 12
passe 2 : stdout = b'password: Correct! flag{jump_table_in_the_ghost}\n'
passe 2 : exit_code = 0
passe 2 : temps = 0.045 s
```

**API exacte qui marche (1.4.6)** :

- point d'arrêt : `handle = ql.hook_address(callback, adresse)` — la callback reçoit **`ql`
  seulement** (`callback(ql)`), et doit renvoyer `True` ; `ql.emu_stop()` dans la callback arrête
  l'émulation, `ql.run()` rend la main ;
- reprise **sans recharger** : `ql.emu_start(begin=ql.arch.regs.arch_pc, end=0)` — l'état (tas, fds,
  libc chargée) est conservé ; c'est bien `emu_start`, pas `run()` ;
- pas unique : `ql.emu_start(begin=pc, end=0, count=1)` ;
- retirer un hook : `ql.hook_del(handle)`.

**Deux pièges mesurés, à retenir pour E1/E3** :

1. **Écrire un registre dans la callback juste avant `emu_stop()` est perdu** (unicorn réapplique son
   contexte au retour). L'inversion de ZF doit être faite **après** l'arrêt, dans la boucle de
   pilotage : `ql.arch.regs.eflags = eflags ^ 0x40`.
2. **`0x1001922` est un `jnz` de boucle** (comparaison octet par octet, 12 itérations) : un arrêt
   unique suivi d'un « continuer » ne suffit pas — les itérations suivantes repartent en échec
   (« passe 1 », 3 occurrences, `Wrong.`). Pour arriver à `Correct!`, l'inversion doit être
   **persistante** sur cette adresse (« passe 2 », 12 occurrences). Conséquence de conception : une
   action de point d'arrêt doit pouvoir être « répétable », pas seulement « une fois ».

`ql.run()` s'arrête sur le premier `emu_stop()` et rend la main : c'est le modèle de pilotage à
retenir pour le démon (une commande `step`/`continue` = un `emu_start`).

## E0.5 — Coût d'un pas et d'un continuer

```console
$ /opt/uv-emu/bin/python /spike/e05_07.py   (extrait)
1000 pas count=1 : 8.1 ms au total, 0.008 ms par pas
continuer avec hook_code global : 102310 instructions en 0.241 s = 424124 instr/s
continuer sans hook (référence) : 0.056 s
```

- **Pas à pas : 0,008 ms** (8 µs) — très en dessous de la cible de 2 ms. Un `step` HTTP sera dominé
  par le protocole, pas par l'émulation.
- **Continu** : **424 000 instructions/s** avec un hook de code global ; la même exécution sans hook
  prend 0,056 s contre 0,241 s, soit un facteur **×4,3** pour le hook de code.
- Alternative mesurée : 2 hooks d'adresse seulement (E0.4) coûtent ~0 (0,045 s pour l'exécution
  complète), mais ne permettent pas de compter les instructions.

**Conclusion** : utiliser des **hooks d'adresse** pour les points d'arrêt (coût négligeable) et
n'activer un hook de code que lorsque l'UI demande le compteur d'instructions. Avec hook de code,
une exécution complète de `revchall` (102 310 instructions) reste sous 0,25 s.

## E0.6 — Retour arrière

```console
$ /opt/uv-emu/bin/python /spike/e06.py
clés du snapshot = ['reg', 'mem', 'cpu_context']
ql.save(reg+mem+cpu_context) : 4.406 ms, mémoire = 20 octets (2 pages)
ql.restore : 2.152 ms ; rip après restore = 0x1001846
journal mem_write, du démarrage à 0x1001846 : 12895 écritures, 97434 octets, run en 0.070 s
```

Profondeur, mesurée sur 100 snapshots successifs :

```console
$ /opt/uv-emu/bin/python /spike/e06b.py
100 snapshots en 496.9 ms (4.969 ms l'unité), mémoire cumulée = 938134900 octets
extrapolation 10 000 snapshots : 5.0 s, 89467.5 Mo (mémoire delta seule)
```

**Le snapshot de Qiling n'est pas un delta : il est plein.** 100 snapshots = **938 Mo** (9,4 Mo
chacun), soit ~89 Go pour 10 000 pas. Inutilisable pour Shift+F7 au-delà de quelques centaines
d'états.

Journal de deltas : 12 895 écritures / 97 Ko pour le trajet démarrage → 0x1001846 (dont le travail du
*loader* dynamique, à `0x80000000…`), coût du hook `mem_write` : 0,070 s contre 0,056 s sans hook
(**+25 %**).

**Conclusion pour Shift+F7** : retenir le **journal de deltas** (registres modifiés + écritures
mémoire), pas `ql.save`. Profondeur réaliste : **10 000 pas** = ~1 Mo de deltas mesurés (97 Ko pour
~13 000 écritures) et 0,7 s de surcoût à l'exécution — contre 89 Go et 50 s pour des snapshots
pleins. Un `restore` de repli (4,4 ms) reste possible pour « revenir au dernier point sûr ».

## E0.7 — Fonction isolée, sans OS

```console
$ /opt/uv-emu/bin/python /spike/e07.py
fonction isolée (mov rax,rdi;ret) : rax = 536871168, rip = 0xdead0000
GOT[strlen] avant appel = 0x1001a56
strlen@plt isolé : EXCEPTION UcError Invalid memory fetch (UC_ERR_FETCH_UNMAPPED)
GOT[strlen] après appel = 0x1001a56
```

- **Le mécanisme fonctionne** : `ql.mem.map` pour le tampon et la pile, `rsp` neuf, adresse de retour
  sentinelle `0xdead0000` mappée, `emu_start(begin=fn, end=sentinel)`, argument dans `rdi`, résultat
  dans `rax` (0x20000100 = adresse du tampon, `mov rax, rdi; ret`).
- **Sur un import, ça casse** : `strlen@plt` saute par la GOT, qui vaut encore `0x1001a56` (stub de
  résolution du PLT) parce que `_start`/`__libc_start_main` n'ont jamais tourné. Résultat :
  `UC_ERR_FETCH_UNMAPPED`, GOT inchangée.
- `revchall` **n'a pas de fonction de vérification séparée** : la comparaison est dans `main`
  (`0x1001870`–`0x100192b`), donc il n'y a pas de fonction autonome à isoler dans ce binaire.
- Mode `QL_OS.BLOB` (vraiment sans OS) : `AttributeError: 'QlOsBlob' object has no attribute
  'entry_point'` — il faut fournir l'entrée explicitement.

**Conclusion** : le mode « fonction isolée » est réservé (décision D2) aux binaires dont la fonction
ne touche aucun import, ou avec des imports **émulés par hooks** (`ql.hook_address` sur le PLT +
`ql.arch.regs.rax`). À documenter dans le contrat : pour un ELF dynamique, la fonction isolée est un
mode dégradé.

## E0.8 — PE

```console
$ ls /home/debian/workspace/briefs/fixtures/
revchall
```

**Aucun PE dans `briefs/fixtures`.** Rien n'a été téléchargé. Le comportement d'un PE sans DLL, et le
mode fonction isolée sur PE, **n'ont donc pas été mesurés** : à faire quand une fixture PE sera
fournie (D2 : PE en mode fonction isolée seulement).

## E0.9 — ESIL (émulateur de l'ancien moteur) en comparaison

```console
$ <ancien moteur> -q0 -B 0x1000000 -e scr.color=0 -c 'aeim' -c 'aeip' -c 'aes 200' -c 'ar rip' revchall
ERROR: core: failed esil analysis at 0x010019f2
rip = 0x00000000010019f2

$ timeout 20 <ancien moteur> -q0 -B 0x1000000 -e scr.color=0 -c 'aeim' -c 'aeip' -c 'aesu 0x1001846' -c 'ar rip' revchall
(exit=124, aucun affichage : boucle jusqu'au timeout)
```

**Conclusion** : ESIL **n'atteint pas** `0x1001846` — il dérive jusqu'à `0x10019f2` (`failed esil
analysis`) en 200 pas, et `aesu` vers la cible boucle indéfiniment (le `call __libc_start_main` part
dans le vide). Confirme le spike du superviseur du 2026-12-04 : pour un binaire dynamique, ESIL seul
ne sait ni charger la libc, ni faire d'appels système, ni lire stdin. **D1 (Qiling) est justifié par
la mesure.**

---

## Décisions éclairées par les mesures

| décision | ce que E0 apporte |
|---|---|
| **D1 — Qiling** | ESIL échoue (E0.9) ; Qiling exécute `revchall` en 0,057 s et atteint la recette (E0.3, E0.4) |
| **D2 — PE en fonction isolée** | **non mesuré** : aucune fixture PE (E0.8) ; le mode isolé casse sur les imports (E0.7), donc à cadrer |
| **D3 — x86 / x86-64** | seul x86-64 mesuré ; l'API (`hook_address`, `emu_start(count=1)`) est identique côté 32 bits, non vérifié ici |
| **D5 — bac à sable** | rootfs jetable de 2 fichiers suffit (`ld.so` + `libc`, E0.3) ; aucune écriture hors `/tmp/rootfs` observée |
| **D6 — long-poll** | `emu_stop()` + `emu_start` rendent la main en 45–70 ms par arrêt : un long-poll HTTP à 25 s est largement tenable |

## Points à reporter dans E1 (contrat)

1. `ql.emu_start(begin=pc, end=0, count=1)` pour le pas, `count=0` pour « continuer ».
2. L'action « inverser ZF » doit être **répétable** (boucle) — mesuré en E0.4.
3. Les écritures de registres faites **dans** un hook juste avant `emu_stop` sont perdues.
4. Base de chargement : `AddressMap.base` en entrée ; profil `[OS64] load_address` pour les PIE ;
   les ET_EXEC ignorent le paramètre (Qiling force 0).
5. Retour arrière = journal de deltas ; `ql.save` plein est à écarter (9,4 Mo/état).
6. Python 3.14 : `pillow` exclu ; `qiling==1.4.6` + dépendances explicites.

## Vérification de la fixture

```console
$ sha256sum /home/debian/workspace/briefs/fixtures/revchall
163cfbad3f23385359bf69f6f657edd55a881c5eacc59d98097745d47f32cad9  /home/debian/workspace/briefs/fixtures/revchall
```

Identique à l'empreinte de référence : la fixture n'a pas été modifiée (travail sur copie dans
`/tmp/rootfs/tmp/`).
