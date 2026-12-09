# Smoke réel du bloc édition

Conteneur de test dédié : `uv-edit-smoke` (image construite depuis la branche
`feat/edit-service`), volume `uv-edit-smoke-data`, publié sur
`127.0.0.1:7798` uniquement. **Le conteneur `ultraviolet` et le volume
`ultraviolet-data` de l'opérateur n'ont pas été touchés.**

Projet : `ls` importé par le service (`/bin/ls`, sha256 `f32928d2…`),
analyse `ready` en 86 689 ms. Le conteneur a été supprimé et son volume avec, à
la fin du bloc.

Les sorties ci-dessous sont **collées telles quelles** (tronquées uniquement là
où c'est indiqué par `…`), avec la commande qui les a produites.

## 1. Renommage, commentaire, effet sur le C

```console
$ curl -sS http://127.0.0.1:7798/api/uv/edits            # état initial
{"epoch":8,"undo":[],"redo":[],"canUndo":false,"canRedo":false}

$ curl -sS -X POST -H 'Content-Type: application/json' \
    --data '{"action":"rename","target":"/function/0x404870:Code_x86_64","value":"my_strlen"}' \
    http://127.0.0.1:7798/api/uv/edits
HTTP 200
{"epoch":9,"undo":[{"id":"a755374920f1","action":"rename","target":"/function/0x404870:Code_x86_64",
"label":"Rename strlen_2 → my_strlen","before":"strlen_2","after":"my_strlen",
"at":"2026-11-25T21:51:09.515Z"}],"redo":[],"canUndo":true,"canRedo":false}

$ curl -sS -X POST -H 'Content-Type: application/json' \
    --data '{"action":"comment","target":"/function/0x404870:Code_x86_64","value":"renamed by smoke test"}' \
    http://127.0.0.1:7798/api/uv/edits
HTTP 200
{"epoch":10,"undo":[{"id":"a755374920f1",…},{"id":"d1d4cd476ab6","action":"comment",
"target":"/function/0x404870:Code_x86_64","label":"Comment my_strlen","before":null,
"after":"renamed by smoke test","at":"2026-11-25T21:51:09.720Z"}],"redo":[],
"canUndo":true,"canRedo":false}
```

Le C de la fonction relue après l'opération porte `my_strlen` et le commentaire
(l'`emit-c` complet est extrait à l'étape suivante).

## 2. Effet du renommage sur les *autres* fonctions (références)

`strlen` s'est révélé mauvais témoin sur `ls` : les appelants passent par un
thunk homonyme, donc renommer `0x404870` ne change qu'une occurrence. Test refait
sur une fonction réellement appelée, `bit_parity` (`0x406c10`), désignée par
51 fichiers du C généré :

```console
$ curl -sS -X POST -H 'Content-Type: application/json' \
    --data '{"action":"rename","target":"/function/0x406c10:Code_x86_64","value":"bit_p_renamed"}' \
    http://127.0.0.1:7798/api/uv/edits
HTTP 200

# C de trois appelants, avant puis après (occurrences dans le PTML de emit-c)
avant  : 0x404d10 → bit_parity=4  bit_p_renamed=0
         0x406c10 → bit_parity=4  bit_p_renamed=0      (la fonction elle-même)
         0x406fe0 → bit_parity=2  bit_p_renamed=0
après  : 0x404d10 → bit_parity=4  bit_p_renamed=3      ← sites d'appel mis à jour
         0x406c10 → bit_parity=4  bit_p_renamed=1      ← définition
         0x406fe0 → bit_parity=2  bit_p_renamed=0      ← appelle un homonyme distinct
```

Extrait du rendu d'un appelant après renommage :

```
… data-allowed-actions="rename,editType">bit_p_renamed</span> …
```

Conclusion honnête : le renommage **propage bien** aux appelants directs ; le
fichier `0x406fe0` continue de citer `bit_parity` parce que `ls` contient
plusieurs fonctions de ce nom (le doublon que l'ancien moteur acceptait, cf.
`docs/archive/EDIT-NOTES.md` §4).

## 3. Undo / redo et pile redo vidée

```console
$ curl -sS -X POST http://127.0.0.1:7798/api/uv/edits/undo      # annule le commentaire
HTTP 200
{"epoch":11,"undo":[{…rename…}],"redo":[{…comment…}],"canUndo":true,"canRedo":true}
   commentaire encore présent dans le C ? 0

$ curl -sS -X POST http://127.0.0.1:7798/api/uv/edits/undo      # annule le renommage
HTTP 200
{"epoch":12,"undo":[],"redo":[{…comment…},{…rename…}],"canUndo":false,"canRedo":true}

$ curl -sS -X POST http://127.0.0.1:7798/api/uv/edits/redo      # ×2
redo1 HTTP 200
redo2 HTTP 200
{"epoch":14,"undo":[{…rename…},{…comment…}],"redo":[],"canUndo":true,"canRedo":false}

$ curl -sS -X POST -H 'Content-Type: application/json' \
    --data '{"action":"comment","target":"/function/0x404950:Code_x86_64","value":"autre note"}' \
    http://127.0.0.1:7798/api/uv/edits                      # nouvelle modification
comment sur une 2e fonction HTTP 200
   canUndo: True  canRedo: False  undo: 3  redo: 0          ← redo vidé, comme spécifié
```

## 4. Erreurs du contrat

```console
$ # nom = mot-clé C
nom invalide (mot-clé)  HTTP 400
{"error":{"code":"invalid-name","message":"\"while\" is a C keyword and cannot be used as a name."}}

$ # action hors périmètre
cible non gérée        HTTP 422
{"error":{"code":"unsupported-target","message":"Action \"editType\" is not supported in this release (rename and comment only)."}}

$ # nom déjà porté par une autre fonction
nom déjà pris          HTTP 409
{"error":{"code":"name-conflict","message":"The name \"my_strlen\" is already used by function 0x404870:Code_x86_64."}}

$ # le modèle a bougé hors du service, puis undo
modification hors service   HTTP 200      (apply-diff direct via le relais)
undo juste après            HTTP 409
{"error":{"code":"history-conflict","message":"The model no longer matches the history (expected \"memset_service\", found \"hors_service\"). Reload and try again."}}
```

## 5. Redémarrage du conteneur : historique conservé

```console
$ sg docker -c 'docker restart uv-edit-smoke'
health après 1s

$ curl -sS -X POST http://127.0.0.1:7798/api/uv/projects/fa1019b508/open
open HTTP 200

$ curl -sS http://127.0.0.1:7798/api/uv/edits
GET /api/uv/edits HTTP 200
   canUndo: True canRedo: False undo: 3 redo: 0
     - Rename strlen_2 → my_strlen | strlen_2 → my_strlen
     - Comment my_strlen | None → renamed by smoke test
     - Rename memset_2 → memset_service | memset_2 → memset_service

$ sg docker -c 'docker exec uv-edit-smoke ls -l /data/projects/fa1019b508/edits.json'
-rw-r--r-- 1 uv uv 818 Nov 25 21:52 /data/projects/fa1019b508/edits.json
```

Undo/redo sur une entrée créée **avant** le redémarrage (après avoir rétabli à
la main, hors service, la valeur attendue par l'historique) :

```console
$ curl -sS -X POST http://127.0.0.1:7798/api/uv/edits/undo
   undo HTTP 200   undo: 2 redo: 1 canRedo: True
   0x404950 : memset_2  (attendu : memset_2)

$ curl -sS -X POST http://127.0.0.1:7798/api/uv/edits/redo
   redo HTTP 200   undo: 3 redo: 0
   0x404950 : memset_service  (attendu : memset_service)
```

## 6. Commentaire d'instruction

```console
$ curl -sS -X POST -H 'Content-Type: application/json' \
    --data '{"action":"comment","target":"/instruction/0x404870:Code_x86_64/0x404870:Code_x86_64/0x404874:Code_x86_64","value":"note d instruction"}' \
    http://127.0.0.1:7798/api/uv/edits
   comment instruction HTTP 200
{"epoch":25,"undo":[…,"label":"Comment instruction at 0x404874:Code_x86_64"…]}

$ curl -sS -X POST http://127.0.0.1:7798/api/uv/edits/undo
   undo instruction   HTTP 200
{"epoch":26,…}
```

## 7. Ce que le smoke n'a pas couvert

- **Aucun test sur `hello`** : `init` complet > 30 min et 1,8 Go de RAM
  (mesuré au spike, `docs/archive/spike/NOTES.md` §6) ; en mode `--no-initial-auto-analysis`
  il s'initialise en 1 797 ms mais son modèle ne fait que **183 octets**, sans
  aucune fonction. Mesures dans `docs/archive/EDIT-NOTES.md` §5 bis.
- **Variables locales** : `ls` n'en a aucune (`LocalVariables` absent du
  modèle). Le service les rejette en `422 unsupported-target`, sans invention de
  chemin.
- Le redémarrage testé est celui du **conteneur** (`docker restart`), pas un
  redémarrage de la machine hôte.

## 8. Commentaires par ligne — vérification ciblée (retour opérateur)

Conteneur dédié `uv-instr-check` (image de la branche, volume
`uv-instr-check-data`, `127.0.0.1:7796`), projet `ls`. Sorties brutes.

### a. Cible `/instruction/...` du DÉSASSEMBLAGE (sans `data-allowed-actions`)

```console
== PTML du DÉSASSEMBLAGE de 0x404870:Code_x86_64
  disassemble HTTP 200 10240 o
  cibles /instruction trouvées : 2 (dont 2 sans data-allowed-actions)
    /instruction/0x404870:Code_x86_64/0x404870:Code_x86_64/0x404870:Code_x86_64	(aucune)
    /instruction/0x404870:Code_x86_64/0x404870:Code_x86_64/0x404874:Code_x86_64	(aucune)
  cible retenue : /instruction/0x404870:Code_x86_64/0x404870:Code_x86_64/0x404874:Code_x86_64

== commentaire via le service sur cette cible
  comment HTTP 200
{"epoch":9,"undo":[{"id":"4e6238aed83e","action":"comment","target":"/instruction/0x404870:Code_x86_64/0x404870:Code_x86_64/0x404874:Code_x86_64","label":"Comment instruction at 0x404874:Code_x86_64","before":null,"after":"commentaire depuis le desassemblage",…}],"redo":[],"canUndo":true,"canRedo":false}

== modèle : liste Comments de la fonction
  Index 0 | 0x404874:Code_x86_64 | commentaire depuis le desassemblage

== désassemblage régénéré
  occurrences dans le désassemblage : 1
    token="comment" data-action-context-location="/statement-comment/0x404870:Code_x86_64/0" data-allowed-actions="comment">commentaire depuis le desassemblage

== C régénéré
  occurrences dans le C : 1
    // commentaire depuis le desassemblage
  _ALWAYS_INLINE _ABI(SystemV_x86_64)
  size_t strlen_2(const int8_t *argument_0) {
   // commentaire depuis le desassemblage
   return strlen(argument_0);
  }
```

### b. Où le commentaire ressort (`0x404d10` : 1535 instructions, 487 blocs)

```console
== instruction-milieu-bloc            /instruction/0x404d10:…/0x404d3e:…/0x404d41:…
comment HTTP 200
   désassemblage : 1 occurrence(s)
   C             : 0 occurrence(s)
== premiere-instruction-du-bloc       /instruction/0x404d10:…/0x404d3e:…/0x404d3e:…
comment HTTP 200
   désassemblage : 1 occurrence(s)
   C             : 0 occurrence(s)
== premiere-instruction-de-la-fonction /instruction/0x404d10:…/0x404d10:…/0x404d10:…
comment HTTP 200
   désassemblage : 1 occurrence(s)
   C             : 1 occurrence(s)
== instruction-de-strlen              /instruction/0x404870:…/0x404870:…/0x404874:…
comment HTTP 200
   désassemblage : 1 occurrence(s)
   C             : 1 occurrence(s)
```

### c. Milieu de fonction : commenter, modifier, supprimer, undo, redo

```console
== cible retenue (milieu de fonction, autre bloc) : /instruction/0x404d10:Code_x86_64/0x404d3e:Code_x86_64/0x404d41:Code_x86_64
== 2a. commentaire au milieu de la fonction
HTTP 200 → {"epoch":10,…}
    Index 0 | 0x404d41:Code_x86_64 | commentaire du milieu
== 2b. modification
HTTP 200 → {"epoch":11,…}
    Index 0 | 0x404d41:Code_x86_64 | commentaire du milieu, modifie
== 2c. suppression
HTTP 200 → {"epoch":12,…}
== 2d. undo x3 puis redo x3
  undo1 200 → Index 0 | 0x404d41 | commentaire du milieu, modifie
  undo2 200 → Index 0 | 0x404d41 | commentaire du milieu
  undo3 200 → (vide)
  redo1 200 → Index 0 | 0x404d41 | commentaire du milieu
  redo2 200 → Index 0 | 0x404d41 | commentaire du milieu, modifie
  redo3 200 → (vide)
```

### d. Deux commentaires, undo/redo dans le désordre (`0x406c10`)

```console
== 3a. deux commentaires
HTTP 200 (epoch 35) / HTTP 200 (epoch 36)
      Index 0 | 0x406c10:Code_x86_64 | premier commentaire
      Index 1 | 0x406c14:Code_x86_64 | second commentaire
== 3b. undo dans l'ordre inverse
undo 200 → Index 0 | 0x406c10 | premier commentaire
undo 200 → (vide)
== 3c. redo
redo 200 → Index 0 | 0x406c10 | premier commentaire
redo 200 → Index 0 | 0x406c10 | premier commentaire
           Index 1 | 0x406c14 | second commentaire
== 3d. désordre (undo, undo, redo, undo, redo, redo)
  modèle final :
      Index 0 | 0x406c10:Code_x86_64 | premier commentaire
      Index 1 | 0x406c14:Code_x86_64 | second commentaire
== 3e. contrôle
  entrées : 2 | index : ['0', '1'] | uniques : True
  premier -> Index 0 | 0x406c10:Code_x86_64 | premier commentaire
  second  -> Index 1 | 0x406c14:Code_x86_64 | second commentaire
  bodies corrects : True
```

### e. Cible `/statement-comment` : le défaut trouvé puis corrigé

Avant correctif (cible émise par l'ancien moteur dans le désassemblage, index 0) :

```console
== 3. modification via cette cible
HTTP 200 | {"epoch":48,…}          → Index 0 | 0x406c10 | modifie via statement-comment
== 4. suppression via cette cible
HTTP 200 | {"epoch":49,…}          → la liste ne garde que l'autre commentaire
== 5. undo puis redo de la suppression
  undo HTTP 422                    ← l'index 0 n'existe plus, cible introuvable
  redo HTTP 409
```

Après correctif (même conteneur reconstruit, cible prise sur l'index courant) :

```console
== cible déduite : /statement-comment/0x406c10:Code_x86_64/1
== 1. modification via /statement-comment
HTTP 200 | {"epoch":55,…}   → Index 1 | 0x406c14 | 'modifie via statement-comment (final)'
== 2. suppression via /statement-comment
HTTP 200 | {"epoch":56,…}   → Index 1 disparu
== 3. UNDO de la suppression
  undo HTTP 200 | {"epoch":57,…}
      Index 2 | 0x406c10:Code_x86_64 | retour par la cible instruction
      Index 3 | 0x406c14:Code_x86_64 | 'modifie via statement-comment (final)'   ← nouvel index
== 4. REDO
  redo HTTP 200 | {"epoch":58,…}   → Index 3 disparu
== 5. historique : cible enregistrée (adresse, pas index)
  comment  /instruction/0x406c10:Code_x86_64/0x406c14:Code_x86_64/0x406c14:Code_x86_64  | before='second commentaire' after='modifie via statement-comment (final)'
  comment  /instruction/0x406c10:Code_x86_64/0x406c14:Code_x86_64/0x406c14:Code_x86_64  | before='modifie via statement-comment (final)' after=None
```

Le commentaire restauré reprend un **nouvel index** (3 au lieu de 1) : c'est la
preuve que l'index de liste n'est pas une identité stable, et pourquoi
l'historique retient l'adresse.
