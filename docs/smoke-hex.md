# Smoke réel — hex viewer (`ultraviolet-hex-1`)

Conteneur de test **`uv-hex-smoke`** (image de la branche), volume
`uv-hex-smoke-data`, `127.0.0.1:7789`. **`ultraviolet` (7777) et `uv-integ`
(7778) n'ont pas été touchés.** Projet `ls` (`/bin/ls`, 138 216 o),
analyse `ready`, index epoch 8 `ready` (258/258).

Outil indépendant pour les sections : **GNU readelf 2.44** (binutils, sur
l'hôte) — le conteneur d'alors n'avait ni `readelf` ni `python3`, mais embarquait
`eu-readelf` (elfutils).

## 1. `binary/info`

```console
  name=ls size=138216 format=ELF64
  sha256=f32928d242847a04a474f71e23e65e6e35414cd7fc2cf29aaba12e6b39a26442
  30 sections, 4 segments
    .text              off=19680   taille=74658   adresse=0x404ce0 droits=r-x
    .rodata            off=98304   taille=19916   adresse=0x418000 droits=r--
    .data              off=135168  taille=632     adresse=0x422000 droits=rw-
    .bss               off=135800  taille=0       adresse=0x422280 droits=rw-
    .shstrtab          off=135928  taille=303     adresse=None     droits=---
    segment 0x400000 taille_mem=13400 off=0      taille_fichier=13400 droits=r--
    segment 0x404000 taille_mem=77969 off=16384  taille_fichier=77969 droits=r--
    segment 0x418000 taille_mem=29784 off=98304  taille_fichier=29784 droits=r--
    segment 0x420fd0 taille_mem=9584  off=131024 taille_fichier=4776  droits=r--
```

## 2. Sections contre `readelf -S` (contrôle indépendant)

```console
  There are 31 section headers, starting at offset 0x21428:
  30 sections côté service, 31 côté readelf, 30 communes
    OK    .text                off=19680   taille=74658   adresse=0x404ce0 (readelf 0x4ce0)
    OK    .plt.got             off=18032   taille=48      adresse=0x404670 (readelf 0x4670)
    OK    .rodata              off=98304   taille=19916   adresse=0x418000 (readelf 0x18000)
    OK    .rela.plt            off=11000   taille=2400    adresse=0x402af8 (readelf 0x2af8)
    OK    .shstrtab            off=135928  taille=303     adresse=None     (readelf 0x0)
  écarts : 0
```

Le 31ᵉ en-tête est la section nulle (`SHT_NULL`, index 0), écartée par le
service. Les adresses diffèrent volontairement de readelf : `ls` est une PIE,
dont les en-têtes donnent des adresses non rebasées (`0x4ce0`) alors que le service
la charge à `0x400000`. Le service rebase par les segments (voir
`HEX-NOTES.md` §1) pour que les sections vivent dans le même espace que
`locate`, les fonctions et les chaînes. La comparaison porte donc sur
`offset`, `taille` à l'identique, et `adresse = adresse_readelf + décalage`
(décalage mesuré sur `.text`).

## 3. Trois plages d'octets contre `dd` + `od`

```console
  offset 0 / 64 o : identiques
    7f454c4602010100000000000000000003003e0001000000a06a0000000000004000…
  offset 105611 / 32 o : identiques
    51554f54494e475f5354594c4500434f4c554d4e530054414253495a4500696e   ("QUOTING_STYLE\0COLUMNS\0TABSIZE\0in")
  offset 104866 / 24 o : identiques
    474e5520636f72657574696c7300656e5f0046756c6c2064                   ("GNU coreutils\0en_\0Full d")
```

## 4. `binary/locate`

```console
  address=0x406aa0  → {"offset":27296,"address":"0x406aa0","section":".text",
                       "function":{"id":"/function/0x406aa0:Code_x86_64","name":"0x406aa0"},"string":null}
  address=0x404d10  → {"offset":19728,"address":"0x404d10","section":".text",
                       "function":{"id":"/function/0x404d10:Code_x86_64","name":"0x404d10"},"string":null}
  address=0x404670  → {"offset":18032,"address":"0x404670","section":".plt.got",
                       "function":{"id":"/function/0x404670:Code_x86_64","name":"free_2"},"string":null}
  address=0x410b20  → {"offset":68384,"address":"0x410b20","section":".text",
                       "function":{"id":"/function/0x410b20:Code_x86_64","name":"0x410b20"},"string":null}

  address=0x419c8b  → {"offset":105611,"address":"0x419c8b","section":".rodata","function":null,
                       "string":{"address":"0x419c8b","value":"QUOTING_STYLE"}}
  address=0x4199a2  → {"offset":104866,"address":"0x4199a2","section":".rodata","function":null,
                       "string":{"address":"0x4199a2","value":"GNU coreutils"}}
  offset=105611     → {"offset":105611,"address":"0x419c8b","section":".rodata","function":null,
                       "string":{"address":"0x419c8b","value":"QUOTING_STYLE"}}
  offset=104866     → {"offset":104866,"address":"0x4199a2","section":".rodata","function":null,
                       "string":{"address":"0x4199a2","value":"GNU coreutils"}}
  offset=16         → {"offset":16,"address":"0x400010","section":null,"function":null,"string":null}

  address=0x422000 (.data)   → {"offset":135168,"address":"0x422000","section":".data","function":null,"string":null}
  address=0x422280 (.bss)    → 404 {"error":{"code":"unmapped-address","message":"no file bytes are mapped at 0x422280."}}
  address=0x4b0000 (hors seg)→ 404 {"error":{"code":"unmapped-address","message":"no file bytes are mapped at 0x4b0000."}}
  offset=135800 (.gnu_debugaltlink) → {"offset":135800,"address":null,"section":".gnu_debugaltlink","function":null,"string":null}
  offset=4096               → {"offset":4096,"address":"0x401000","section":".dynstr","function":null,
                               "string":{"address":"0x400ff5","value":"__printf_chk"}}
```

Le cas « offset sans adresse » est bien couvert en réel : l'offset 135 800
démarre `.gnu_debugaltlink`, une section **non chargée** (aucun segment ne la
couvre) → `address: null`, alors que la même réponse donne sa section.

Les deux chaînes tombent sur l'offset attendu (105611 et 104866) et la portion
d'un octet **dans** une chaîne est bien rattachée à l'entrée de base
(`address=0x400402` → `0x400400` dans les tests).

**Entrée ELF** : `readelf -h` donne `0x6aa0`, une adresse **non rebasée** ; le
service répond donc `404 unmapped-address` pour `0x6aa0`, ce qui est correct
dans l'espace du service — l'entrée chargée est `0x406aa0`, et c'est bien la
fonction `0x406aa0` qui est renvoyée pour cette adresse.

## 5. Étendue des fonctions

```console
  258 fonctions, 5683 blocs
  taille des blocs : min 0 o, médiane 6 o, max 251 o
  /function/0x404000:Code_x86_64 → [[0x404000,0x404012], [0x404014,0x404014], [0x404016,0x40401a]]
  /function/0x404670:Code_x86_64 → [[0x404670,0x404674]]   (4 octets, .plt.got)
  /function/0x406c00:Code_x86_64 → [[0x404670,0x404674], [0x406c00,0x406c04]]
```

Contrôle : le désassemblage de `0x404000` donne **8 instructions de `0x404000`
à `0x40401a`** — exactement les bornes de ses blocs.

La fonction `0x406c00` **partage** le bloc `[0x404670,0x404674]` : c'est pourquoi
l'étendue est stockée bloc par bloc et non en bornes mini/maxi (une première
version annonçait `0x406c00` sur 9 620 octets, avec 91 chevauchements). À
taille de bloc égale, c'est la fonction dont l'entrée **est** le bloc qui
répond : `0x404670` → `free_2`, `0x406c00` → `0x406c00`.

## 6. Temps de réponse de `binary/bytes`

```console
  bytes 65536 o : HTTP 200 65536 o en 0.002420s
  bytes 65536 o : HTTP 200 65536 o en 0.001081s
  bytes 65536 o : HTTP 200 65536 o en 0.001198s
  bytes 65536 o : HTTP 200 65536 o en 0.001494s
  bytes 65536 o : HTTP 200 65536 o en 0.001177s
  8 requêtes de 4 Kio : 92 ms
```

**1,1 à 2,4 ms** pour 64 Kio, lecture directe dans le fichier par descripteur
(`readSync` sur la plage demandée, jamais le fichier entier).

## 7. Les octets ne passent pas par le moteur

```console
  epoch moteur avant/après 20 lectures de 4 Kio : 8 / 8
```

Aucune requête au daemon : la file sérialisée n'est pas sollicitée, donc une
lecture de hex ne peut pas retarder un `emit-c` ni être retardée par une
indexation.
