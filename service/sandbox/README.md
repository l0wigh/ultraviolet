# uv-sandbox — bac à sable d'exécution de code (UV-002, bloc U0)

Lanceur en C (`uv-sandbox.c`, ~900 lignes, sans dépendance) + client TypeScript (`runner.ts`) + suite d'évasion
(`escape-suite.ts`). Le conteneur ne change pas : uid 10001, aucune capacité, `docker run` inchangé. Le lanceur se
restreint lui-même (processus non privilégié) avant d'exécuter le code.

```
uv-sandbox --check
uv-sandbox --phase compile|run --run-dir DIR [--ro PATH]... [--env K=V]... [--timeout-ms N]
           [--max-output N] [--as-mb N] [--max-disk-mb N] [--status-fd N] -- CMD [ARGS...]
```

## Pourquoi `service/sandbox/`

Le lanceur est compilé dans une étape du `Dockerfile` à partir de `service/sandbox/uv-sandbox.c`. Il vit à côté du
code TypeScript qui l'appelle (`runner.ts`) et de ses tests (`service/test/`), dans l'arbre déjà copié dans
l'image ; un dossier `sandbox/` à la racine aurait exigé une `COPY` de plus pour rien.

## Garde-fous (ordre d'application dans l'enfant)

1. `PR_SET_PDEATHSIG=SIGKILL`, nouveau groupe de processus, tous les descripteurs ≥ 3 fermés à l'exec.
2. **NO_NEW_PRIVS**.
3. **Landlock** (ABI ≥ 4 exigée ; 6 ici) :
   - lecture + exécution : `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/etc/ld.so.*`, `/etc/alternatives`,
     `/etc/localtime`, `/opt/uv-emu`, chemins `--ro` (binaire du projet) ; `/dev/zero|urandom|random` en lecture,
     `/dev/null` en lecture/écriture ;
   - écriture : **uniquement** le dossier du run (`--run-dir`) ;
   - réseau : `BIND_TCP` et `CONNECT_TCP` gérés, aucune règle → tout TCP refusé ;
   - ABI 6 : signaux vers l'extérieur et sockets Unix abstraits cloisonnés (`SCOPE_SIGNAL`, `SCOPE_ABSTRACT_UNIX`).
   Rien d'autre n'est lisible : ni `/proc`, ni `/sys`, ni `/data`, ni `/app`, ni `/tmp`, ni `/etc/passwd`.
4. **seccomp** (liste de refus, par défaut *autoriser* : une liste blanche casserait glibc/Python/gcc à chaque mise à
   jour ; Landlock fait déjà le gros du travail sur les fichiers). Voir ci-dessous.
5. **rlimits** : `AS` 512 Mo, `FSIZE` 16 Mo, `NOFILE` 64, `CPU` = délai + 1 s, `CORE` 0.
6. Environnement reconstruit (`PATH`, `HOME`/`TMPDIR` = dossier du run, `LANG`, `--env`) : rien du service ne fuit.

Le parent (superviseur) :
- applique le **délai** mural (`SIGKILL` du groupe, puis du chef) — borné à 60 s ;
- **tronque** stdout et stderr à 1 Mo chacun (octets en trop jetés, programme tué, code 125, ligne
  `[uv-sandbox] Output truncated`) ;
- surveille le **quota disque** du dossier du run (64 Mo par défaut, scrutation toutes les 100 ms ; code 123) : `FSIZE`
  borne un fichier, pas leur nombre ;
- est *subreaper* : les petits-enfants de gcc (`cc1`, `as`, `ld`) lui reviennent, ils sont récoltés, aucun zombie ne
  reste chez le service ;
- écrit un bilan JSON sur `--status-fd`.

Codes de sortie : celui du programme ; 128+n signal ; 124 délai ; 125 sortie > plafond ; 123 quota disque ;
143 arrêt demandé au lanceur ; 127 exec impossible ; 78 bac à sable indisponible ; 64 usage.

## Landlock absent ⇒ refus, jamais d'exécution sans confinement

Si Landlock est absent (noyau < 5.13, désactivé au démarrage, ou VM de Docker Desktop Windows/WSL2 sans le module),
ou d'ABI < 4 (noyau < 6.7, pas de règle réseau), ou si une étape de confinement échoue : le lanceur sort **78** avant
tout `exec` et écrit `Code execution is unavailable on this machine: <cause>`. `runner.ts` ne contient aucun chemin sans
lanceur : binaire absent ⇒ même message, `unavailable: true`. `UV_SANDBOX_MAX_ABI` (tests uniquement) plafonne l'ABI
pour le simuler.

## Deux phases pour gcc

| | `compile` | `run` |
|---|---|---|
| exécute | `gcc` (cc1, as, ld : `fork`/`exec`) | le programme de l'utilisateur |
| fichiers | identique : lecture toolchain, écriture dossier du run | identique |
| réseau | refusé (même filtre) | refusé |
| `fork`/`vfork`/`clone` sans `CLONE_THREAD`, `clone3`, `setsid`, `setpgid` | **permis** | **refusés** |
| quotas | mêmes rlimits | mêmes rlimits |

Justification : un `fork` n'est dangereux que s'il est exécuté par du code hostile. En `compile`, le seul code exécuté est
gcc, mais il compile du texte hostile : l'entrée peut viser un bogue de gcc, d'où Landlock + seccomp + rlimits + délai
même ici. `#include "/data/…"` est refusé par Landlock (testé). Une directive `#include "/dev/zero"` ou
`#embed` ne peut que remplir le dossier du run (quota) ou la mémoire (`AS`). Les fichiers sources compilés sont ceux que
`runner.ts` écrit dans le dossier du run, `-o` y reste.
En `run`, plus aucun processus ni groupe supplémentaire : pas de fork-bomb (testé : 2000 tentatives, 0 réussie).
Les threads restent possibles (`CLONE_THREAD`) ; ils sont bornés par `AS` (pile 8 Mo ⇒ ~60 threads) et le délai.

## Liste seccomp (défaut : autoriser) et justification

Architecture ≠ celle du lanceur (x32, i386) : **le processus est tué** (sinon, contournement du filtre par une autre
table de numéros).

| Appels | Retour | Pourquoi |
|---|---|---|
| `socket` (toute famille) ; `connect`, `sendto` | `EPERM` | **Écart au brief** (« sauf `AF_UNIX` ») : Landlock ABI ≤ 8 ne contrôle pas `connect()` vers un socket Unix à chemin (`RESOLVE_UNIX` = ABI 9), et seccomp ne lit pas le chemin. Le test d'évasion a joint un socket du système de fichiers : voir la PR. Reste `socketpair(AF_UNIX)` (paire anonyme déjà connectée) pour l'IPC interne. TCP/UDP/raw/netlink/packet tombent aussi. |
| `fork`, `vfork`, `clone` sans `CLONE_THREAD`, `setsid`, `setpgid` (phase `run`) | `EPERM` | fork-bomb, sous-processus qui échappe au groupe tué par le délai |
| `clone3` (phase `run`) | `ENOSYS` | ses drapeaux sont dans une structure en mémoire, invisible pour seccomp ; glibc retombe sur `clone` |
| `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `pidfd_send_signal` | `EPERM` si Landlock ABI < 6 (sinon cloisonnés par `SCOPE_SIGNAL`) | signaler le service (même uid) ; `kill(0, …)` (son groupe) reste permis en repli |
| `ptrace`, `process_vm_readv/writev`, `kcmp`, `process_madvise`, `pidfd_open`, `pidfd_getfd` | `EPERM` | lire/écrire la mémoire du service ou voler ses descripteurs (même uid, Yama permissif : `ptrace_scope` 0 dans le conteneur) |
| `shmget/at/ctl/dt`, `msg*`, `sem*`, `mq_open` | `EPERM` | IPC SysV/POSIX partagée avec le service (même espace de noms IPC) ; Landlock n'y touche pas |
| `mount`, `umount2`, `pivot_root`, `chroot`, `unshare`, `setns`, `open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`, `open_by_handle_at` | `EPERM` | défense en profondeur : sans capacité ils échouent déjà ; `unshare(CLONE_NEWUSER)` donnerait des capacités locales et agrandirait la surface noyau |
| `bpf`, `perf_event_open`, `userfaultfd`, `keyctl`, `add_key`, `request_key` | `EPERM` | surface d'attaque noyau ; `userfaultfd` sert à exploiter les conditions de course |
| `io_uring_setup/enter/register` | `ENOSYS` | contourne une partie des contrôles LSM, long historique de vulnérabilités |
| `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `syslog`, `lookup_dcookie`, `modify_ldt`, `iopl`, `ioperm`, `_sysctl`, `uselib` | `EPERM` | noyau/état de la machine |
| `reboot`, `swapon/off`, `acct`, `quotactl`, `settimeofday`, `clock_settime`, `clock_adjtime`, `adjtimex`, `sethostname`, `setdomainname` | `EPERM` | état global (idem : déjà refusés sans capacité) |

Ce que le filtre **ne** fait **pas** : il n'interdit ni `execve` (gcc, le programme lui-même), ni `mmap`/`mprotect`
(JIT Python, z3), ni `futex`/`clone(CLONE_THREAD)`. Limites connues : voir la PR (lecture des noms de fichiers par
`/proc` refusée par Landlock ; canaux auxiliaires CPU hors périmètre ; deux programmes d'un même run
partagent le dossier du run).

## Tests

- `service/test/sandbox-launcher.test.ts` : tests unitaires du lanceur (aucun service, aucune image requise : compile
  `uv-sandbox.c` avec `cc` si besoin ; ignorés sans compilateur).
- `service/test/sandbox-escape.it.test.ts` : rejoue la suite d'évasion (`UV_SANDBOX_IT=1`), dans `uv-integ` :

  ```
  docker exec -e UV_SANDBOX_IT=1 uv-integ sh -c "cd /app/service && bun test test/sandbox-escape.it.test.ts"
  docker exec uv-integ sh -c "cd /app/service && bun sandbox/escape-suite.ts"      # sortie brute de chaque cas
  ```
