# Smoke réel — changement de projet (`ultraviolet-switch-fix-1`)

Conteneur de test dédié : **`uv-switch-smoke`** (image construite depuis la
branche `feat/edit-service`), volume `uv-switch-smoke-data`, publié sur
`127.0.0.1:7797` uniquement. **Les conteneurs `ultraviolet` (7777) et `uv-integ`
(7778) et leurs volumes n'ont pas été touchés.**

Trois binaires différents, importés dans le même service :

| Projet | Binaire | Taille | Analyse |
|---|---|---|---|
| A | `/bin/ls` | 138 216 o | `ready` en 84 853 ms |
| B | `/bin/true` (copié du conteneur) | 26 936 o | `ready` en 13 595 ms |
| C | `/bin/echo` (copié du conteneur) | 35 128 o | `ready` en 10 551 ms |

Sorties brutes (extraits de `curl`/`python3`, rien n'est reformulé).

## 1. Bascule A → B → C → A

```console
===== A (1957786cd6)   ls
  open  HTTP 200
  model HTTP 200
  fonctions : 258
  noms      : free_2, malloc_2, __cxa_finalize_2, __ctype_toupper_loc_2, getenv_2
  pid daemon: 199
  emit-c    : /function/0x404000:Code_x86_64 -> _ABI(SystemV_x86_64) void
              function_0x404000_Code_x86_64(void) { if (segment_3.got.offset_872)
              ((cabifunction_1586 *) segment_3.got.offset_872)(); }

===== B (bd12eda78d)   true.bin
  open  HTTP 200
  model HTTP 200
  fonctions : 37
  noms      : __cxa_finalize_2, abort_2, __errno_location_2, strncmp_2, _exit_2
  pid daemon: 244
  emit-c    : /function/0x401000:Code_x86_64 -> _ABI(SystemV_x86_64) void
              function_0x401000_Code_x86_64(void) { if (segment_3.got.offset_328)
              ((cabifunction_465 *) segment_3.got.offset_328)(); }

===== C (a800872e88)   echo.bin
  open  HTTP 200
  model HTTP 200
  fonctions : 41
  noms      : __cxa_finalize_2, getenv_2, abort_2, __errno_location_2, strncmp_2
  pid daemon: 259
  emit-c    : /function/0x402000:Code_x86_64 -> _ABI(SystemV_x86_64) void
              function_0x402000_Code_x86_64(void) { if (segment_3.got.offset_344)
              ((cabifunction_489 *) segment_3.got.offset_344)(); }

===== A (retour) (1957786cd6)
  open  HTTP 200
  model HTTP 200
  fonctions : 258
  noms      : free_2, malloc_2, __cxa_finalize_2, __ctype_toupper_loc_2, getenv_2
  pid daemon: 267
  emit-c    : /function/0x404000:Code_x86_64 -> … identique au premier passage
```

Trois projets, trois modèles distincts (258 / 37 / 41 fonctions, adresses de
départ 0x404000 / 0x401000 / 0x402000) et **quatre PID de daemon différents** :
le moteur est bien remplacé à chaque bascule, au lieu de servir toujours `ls`.

Second passage, en fin de smoke :

```console
== bascules A -> B -> C -> A (comptages finaux)
  open A HTTP 200 | fonctions 258 | edited_in_b 0 | pid 314
  open B HTTP 200 | fonctions 37  | edited_in_b 1 | pid 336
  open C HTTP 200 | fonctions 41  | edited_in_b 0 | pid 346
  open A2 HTTP 200 | fonctions 258 | edited_in_b 0 | pid 361
```

## 2. Édition sur B : elle ne déborde ni sur A ni sur son historique

```console
== 1. retour sur B et édition
  open B HTTP 200
  cible : /function/0x401000:Code_x86_64
  rename HTTP 200
  undo: ['Rename 0x401000:Code_x86_64 → edited_in_b']
  'edited_in_b' dans le modèle de B : 1

== 2. retour sur A : le nom ne doit pas y apparaître
  open A HTTP 200
  'edited_in_b' dans le modèle de A : 0
  emit-c de A contient 'edited_in_b' : 0
  pid daemon: 287

== 3. fichiers d'historique par projet
  1957786cd6 : aucun edits.json        (A, ls)
  a800872e88 : aucun edits.json        (C, echo)
  bd12eda78d : 1 entrée(s)             (B, true — la seule édition faite)
```

## 3. Ce que ce smoke ne couvre pas

- Le cas d'un changement de projet **pendant** un démarrage est couvert par les
  tests unitaires (waiter bloqué), pas par ce smoke : déclencher cette fenêtre
  en vrai demanderait de geler le démarrage du daemon.
- Aucune bascule **pendant** une analyse : les trois projets étaient `ready`
  avant les bascules.
