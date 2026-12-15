# Corpus de binaires de test

Binaires compilés pour les tests du service (dont les IT Ghidra). Les binaires
sont **versionnés** (y compris `hello.exe` et `raw-arm.bin`, que `.gitignore`
ignorerait sinon : exceptions `!service/test/fixtures/corpus/*.exe|*.bin`) : une
machine neuve n'a rien à compiler pour lancer les IT.

| Fichier | Contenu | Utilisé par |
|---|---|---|
| `ls-x64` | `/bin/ls` Debian, ELF x86-64 PIE strippé | `ghidra-*.it` |
| `hello-x86`, `hello-x86-g` | ELF i386, sans / avec symboles de debug | `ghidra-multiarch`, listing |
| `hello-arm` | ELF ARM 32 bits Thumb | `ghidra-multiarch` |
| `hello-a64` | ELF AArch64 | `ghidra-multiarch` |
| `hello.exe` | PE x86-64 (mingw-w64) strippé | `ghidra-multiarch` |
| `cpp-x64` | C++ x86-64 non strippé (vtables, RTTI) | `ghidra-*.it` |
| `raw-arm.bin` | firmware Cortex-M3 brut, base `0x08000000`, 176 octets | `ghidra-multiarch` (loader `raw`) |
| `hello-v1`, `hello-v2` | même source, une seule fonction (`compute`) change | diff de versions (G14) |

Sources : `src/` (`hello.c`, `cpp.cpp`, `raw-arm.c` + `raw-arm.ld`, `v1.c`, `v2.c`).

## Régénérer

```
service/test/fixtures/build-corpus.sh        # ou : sg docker -c service/test/fixtures/build-corpus.sh
```

Le script compile dans un conteneur Docker jetable (`debian:bookworm-20241202-slim`,
paquets figés sur `snapshot.debian.org/…/20241202T000000Z`) ; il est reproductible
octet pour octet (`SOURCE_DATE_EPOCH` fixe, `--build-id=none`, `-ffile-prefix-map`,
`--no-insert-timestamp`). Toolchains : `gcc 12.2.0-14` (x86, x86-64, ARM, AArch64),
`x86_64-w64-mingw32-gcc 12-win32`, `arm-none-eabi-gcc 12.2.1 20221205`.

Commandes pertinentes pour les deux binaires qui étaient ignorés :

```
# hello.exe
x86_64-w64-mingw32-gcc -O1 -ffile-prefix-map=/build=. -Wl,--no-insert-timestamp hello.c -o hello.exe
x86_64-w64-mingw32-strip --strip-all hello.exe

# raw-arm.bin
arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -Os -ffreestanding -fno-builtin -nostdlib \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -ffile-prefix-map=/build=. \
  -Wl,--build-id=none -Wl,-T,raw-arm.ld raw-arm.c -o raw-arm.elf
arm-none-eabi-objcopy -O binary raw-arm.elf raw-arm.bin
```

Empreintes (`sha256sum`) :

```
6a812af96da7ef9935730eb599a5c8de365e38f8c653396b12e2b940641ae890  hello.exe
d59a029ef1d8be105f021be7e2c1af780cc52c5a1deeadc2a59aff2809c2b483  raw-arm.bin
```

## Piège : `raw-arm.bin` n'est pas interchangeable

L'IT `ghidra-multiarch` attend une fonction **`Reset_Handler`** dans `raw-arm.bin`.
Elle est créée par `CreateMainFromEntry.java` (`createCortexMResetHandler`), qui
lit le mot 1 de la table de vecteurs, **et seulement si le programme n'a aucune
fonction** (`getFunctionCount() > 0` → on ne fait rien). Un binaire compilé avec une
autre toolchain ou d'autres options (autre disposition, autres cibles de vecteurs)
peut laisser Ghidra créer ses propres `FUN_0800…` avant ce script : l'IT échoue alors
avec `fonctions = FUN_08000074, …`. Ne remplacer `raw-arm.bin` qu'avec `build-corpus.sh`.
