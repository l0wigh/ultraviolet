# Fixtures de l'émulateur (E4/E5)

Ces binaires sont **committés** : les tests du démon (`emu/test_uv_emu*.py`) en ont
besoin tels quels, et une fixture qu'on ne peut pas reconstruire est une dette.
`.gitignore` ignore `*.exe`/`*.elf`/`*.bin` **partout ailleurs** ; pour ce dossier une
exception explicite est posée (`!emu/test/fixtures/*.exe`, etc.).

| fichier | rôle | sha256 |
|---|---|---|
| `revchall` | recette complète (ELF64 non-PIE, entrée `0x1001780`, `main` `0x10017c0`) | `163cfbad3f23385359bf69f6f657edd55a881c5eacc59d98097745d47f32cad9` |
| `check-elf` | fonction isolée ELF (`strlen`, `strcmp`, `puts`) | voir `sha256sum` |
| `check-pe.exe` | fonction isolée PE64 (IAT bouchonnée, convention Microsoft x64) | `d9686a236270fc2c1700973e25dc728eb142ba6d4ea39f298fe0f2b9a05d2d05` |
| `crackme-read` | lecture stdin par `read(0, buf, 15)` brut puis `scanf("%d")` (NASM) | `0f75a6b253b762b87e4210b518419e5481fceb68c7eb0a8eff6dd70f6918bfc1` |

`revchall` vient des fixtures du plan d'émulation (`briefs/fixtures/revchall`) ; il est
recopié ici pour que les tests ne dépendent pas d'un dossier hors dépôt, et son
empreinte est vérifiée dans la PR qui l'a introduit.

## `check-elf` — ELF64, SysV x64

Source : `check.c`. Compilation, dans un conteneur jetable (Debian bookworm, `apt`
seulement, rien de téléchargé) :

```console
$ docker run --rm -v "$PWD":/w -w /w debian:bookworm-slim sh -c '
    apt-get update -qq >/dev/null &&
    apt-get install -y -qq gcc libc6-dev binutils >/dev/null 2>&1 &&
    gcc -O0 -fno-stack-protector -fno-pie -no-pie -o check-elf check.c &&
    nm -n check-elf | grep -E " T check| T main"'
0000000000401146 T check
0000000000401198 T main
```

- `check` est à **`0x401146`** (adresse utilisée par les tests) ;
- non-PIE, donc chargeable à `0x400000` sans relocation ;
- `main` n'existe que pour que la liaison aboutisse : le démon saute directement à
  `check` et n'exécute jamais `main`.

## `check-pe.exe` — PE64, Microsoft x64

Source : `check-pe.c` (même corps, `check` **exportée** par `__declspec(dllexport)`).
Compilation, même méthode :

```console
$ docker run --rm -v "$PWD":/w -w /w debian:bookworm-slim sh -c '
    apt-get update -qq >/dev/null &&
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gcc-mingw-w64-x86-64 >/dev/null 2>&1 &&
    x86_64-w64-mingw32-gcc -O0 -fno-stack-protector -o check-pe.exe check-pe.c'
```

- `ImageBase` = `0x140000000`, `check` à la RVA `0x1530` → **`0x140001530`** ;
- les tests retrouvent l'entrée par `pe_blob.export_address(path, "check")` plutôt que
  de coder l'adresse en dur ;
- le PE n'est **pas** chargé par Qiling (il exigerait une ruche de registre et les DLL
  Windows) : `emu/pe_blob.py` mappe les sections dans un Unicorn nu et bouche l'IAT.

## `crackme-read` — NASM x86-64, lecture stdin brute

Binaire de 14 544 octets fourni par le superviseur (retour de Thomas sur un crackme NASM), recopié
tel quel — **pas recompilé ici**, faute de source. Identité vérifiée par empreinte :

```
0f75a6b253b762b87e4210b518419e5481fceb68c7eb0a8eff6dd70f6918bfc1  crackme-read
```

Il sert à prouver les deux modes de stdin (`tty` / `pipe`) : il lit le nom par un `read(0, buf, 15)`
direct, puis un `scanf("%d")`. Entrée `hello\n26556\n` :

| mode | `rax` à `0x4010e7` | sortie |
|---|---|---|
| `tty` | `0x67bc` | `Good Job !` |
| `pipe` | `0xd06c` | `This is not the good password !` |

## Vérifier les empreintes

```console
$ cd emu/test/fixtures && sha256sum *
```
