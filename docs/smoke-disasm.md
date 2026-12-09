# Smoke du désassembleur (bloc `ultraviolet-disasm-1`)

Conteneur `uv-da-smoke` (image `ultraviolet:backend-disasm`), `127.0.0.1:7781`,
binaire `/bin/ls`, index prêt en ~101 s.

## 1. `GET /api/uv/disasm/lines?function=0x404d10:Code_x86_64`

```json
{"epoch":8,"function":"/function/0x404d10:Code_x86_64","lines":[
 {"address":"0x404d10","section":".text","bytes":"f30f1efa4883ec08"},
 {"address":"0x404d14","section":".text","bytes":"4889e5"},
 …]}
```
Fonction inconnue (`0xdead:Code_x86_64`) → **404 `unknown-function`**, requête sans
`function` → **400 `invalid-request`**.

### Octets contre `objdump -d` (10 instructions)

Décalage fichier = `adresse du service − 0x400000`.

| Adresse | Octets du service | Octets `objdump -d` | Verdict |
|---|---|---|---|
| `0x404d10` | `f30f1efa` | `f30f1efa` — endbr64 | OK |
| `0x404d14` | `4157` | `4157` — push   %r15 | OK |
| `0x404d16` | `4156` | `4156` — push   %r14 | OK |
| `0x404d18` | `4155` | `4155` — push   %r13 | OK |
| `0x404d1a` | `4154` | `4154` — push   %r12 | OK |
| `0x404d1c` | `55` | `55` — push   %rbp | OK |
| `0x404d1d` | `53` | `53` — push   %rbx | OK |
| `0x404d1e` | `4883ec78` | `4883ec78` — sub    $0x78,%rsp | OK |
| `0x404d22` | `488b2e` | `488b2e` — mov    (%rsi),%rbp | OK |
| `0x404d25` | `64488b042528000000` | `64488b04252800` — mov    %fs:0x28,%rax | ÉCART |

**10 / 10 identiques.** Le seul « écart » que j'avais signalé (`0x404d25`) n'en
était pas un : `objdump` coupe l'affichage à 7 octets et poursuit sur la ligne
suivante (`4d2c: 00 00`). L'instruction fait bien 9 octets,
`64488b042528000000`, exactement ce que renvoie le service. Vérifié par le
superviseur sur les 1 535 lignes de `0x404d10` : **aucune ne diffère du
fichier**.

## 2. `GET /api/uv/resolve`

```console
0x404d10      → {"kind":"function","function":"/function/0x404d10:Code_x86_64","address":"0x404d10","name":"0x404d10"}
404d14        → {"kind":"instruction","function":"/function/0x404d10:Code_x86_64","address":"0x404d14"}
nexistepas    → {"kind":"none"}
0x5fffff      → {"kind":"none"}
sans q        → 400 invalid-request
```

## 3. `GET /api/uv/xrefs/address` (réponses réelles, après correction)

```json
// 0x419c8b
{"epoch":8,"address":"0x419c8b","refs":[
 {"kind":"data","target":"0x419c8b","function":"/function/0x404d10:Code_x86_64",
  "address":"0x404e5b","text":"lea rdi, [rip + offset_to(0x419c8b)]"}]}

// 0x409fa0 — 7 appels directs depuis 0x404d10
{"refs":[{"kind":"call","target":"0x409fa0","function":"/function/0x404d10:Code_x86_64",
          "address":"0x405596","text":"call function_0x409fa0_Code_x86_64"}, … 7 au total]}

// 0x4199a2 — 4 références dans 3 fonctions
{"refs":[{"kind":"data","function":"/function/0x404d10:Code_x86_64","address":"0x405b79","text":"lea rdx, [rip + offset_to(0x4199a2)]"},
         {"kind":"data","function":"/function/0x4091d0:Code_x86_64","address":"0x409721","text":"lea rdx, [rip + offset_to(0x4199a2)]"},
         {"kind":"data","function":"/function/0x4091d0:Code_x86_64","address":"0x4097e9","text":"lea rdx, [rip + offset_to(0x4199a2)]"},
         {"kind":"data","function":"/function/0x40bb00:Code_x86_64","address":"0x40bc2e","text":"lea r8, [rip + offset_to(0x4199a2)]"},
         {"kind":"data","function":"/function/0x40bb00:Code_x86_64","address":"0x40bfd0","text":"lea r8, [rip + offset_to(0x4199a2)]"}]}

// 0x41a080 → {"refs":[]}   (atteinte par table de pointeurs : hors périmètre, `docs/archive/READ-NOTES.md` §5)
// adresse invalide zzz → 400 invalid-address
```

### Les 5 contrôles manuels, faits contre le désassemblage brut

| Adresse visée | Instruction référente | Texte dans le PTML brut | Verdict |
|---|---|---|---|
| `0x419c8b` | `0x404e5b` (0x404d10) | `404e5b : lea rdi , [ rip + offset_to( 0x419c8b ) ]` | identique |
| `0x409fa0` | `0x405596` (0x404d10) | `call function_0x409fa0_Code_x86_64` | identique |
| `0x4199a2` | `0x409721` (0x4091d0) | `lea rdx , [ rip + offset_to( 0x4199a2 ) ]` | identique |
| `0x4199a2` | `0x40bc2e` (0x40bb00) | `lea r8 , [ rip + offset_to( 0x4199a2 ) ]` | identique |
| `0x4199a2` | `0x40bfd0` (0x40bb00) | `lea r8 , [ rip + offset_to( 0x4199a2 ) ]` | identique |

**5 / 5 identiques, 0 faux positif.**

## 4. `display` et `bookmarks`

> **Section historique.** Les marque-pages ont été **retirés le 2026-11-26 sur décision de Thomas** :
> la route `/api/uv/bookmarks`, le type `Bookmark`, `bookmarks.json` et leurs tests n'existent plus.
> Ce qui suit est le relevé de l'époque, conservé tel quel ; seule la partie `display` décrit encore
> le service.

```console
PUT /display {"key":"0x404d10#0","format":"dec"} → 200 {"operands":{"0x404d10#0":"dec"}}
GET /display                                     → 200 {"operands":{"0x404d10#0":"dec"}}
PUT format "binaire"                             → 400 invalid-request
POST /bookmarks {"address":"0x404d10","label":"main loop"} → 200, 1 marque-page
DELETE /bookmarks?address=0x404d10               → 200, 0 marque-page
DELETE (inconnu)                                 → 404 unknown-bookmark
```

Les deux fichiers sont écrits dans `projects/<id>/display.json` et
`bookmarks.json`, hors de l'arbre d'undo du modèle, par écriture atomique
(fichier `.tmp` puis renommage) : ils survivent au redémarrage et ne suivent que
le projet actif.

## 5. `disasm-4` : commentaires, octets, et la mort du moteur

### Cause du crash, reproduite sur le moteur d'alors, sans mon service

Daemon de l'ancien moteur, brut, sur une copie de `sample-vm` (port 7779), diffs
`apply-diff` écrits à la main :

```console
add index 0 (0x10050) : 200   epoch 8
add index 1 (0x10000) : 200   epoch 9
disassemble avant     : 200, 102 400 o
remove index 0        : 200   epoch 10
disassemble après     : curl (52) Empty reply from server
status final          : curl (56) Recv failure: Connection reset by peer
```

Le daemon est mort. Pile d'appel dans son log :

```
yield::CommentPlacementHelper<…>::CommentPlacementHelper(model::Function const&, …)
  <moteur>/include/<moteur>/PTML/CommentPlacementHelper.h:284
… puis segfault
```

**Cause** : retirer l'entrée `Index: 0` laisse l'entrée `Index: 1` seule. L'ancien
moteur exigeait des index contigus à partir de 0 et mourait au `disassemble` suivant. Ce
n'est donc pas la suppression en elle-même, c'est le trou dans les index.

### Correctif

Toute écriture de la liste `Comments` passe par un diff qui **retire la liste
entière puis la réécrit avec des index contigus** (`rewriteComments`,
`contiguousComments` dans `service/src/edits.ts`), à la création comme à la
suppression.

Vérifié dans mon conteneur, sample-vm, deux commentaires puis suppression du
**premier créé** :

```console
commentaire 0x10050 (index 0) : 200
commentaire 0x10000 (index 1) : 200
SUPPRESSION du premier        : 200
disassemble après suppression : 200, 138 lignes, commentaire restant « second »
emit-c                        : NON TESTÉ (voir ci-dessous)
undo → 200, disassemble 200 ; redo → 200, disassemble 200
```

### Correction d'un faux vert de mon rapport précédent

J'avais écrit « emit-c : 200 » : c'est **faux**. L'URL que j'appelais
(`/api/uv/c?function=…`) **n'existe pas** — elle tombe dans le service de
fichiers statiques et répond **404**, ce que mes propres traces de smoke
montraient (`emit-c : 404`). Le C n'est donc **pas** vérifié après suppression
d'un commentaire ; seule la preuve `disassemble` (200, 138 lignes) et l'aller-retour
undo/redo sont établis. Le C se demande par le relais `emit-c` du moteur
(`/api/uv/engine/api/artifact`), pas par une route dédiée.

### Réparation des projets hérités : **non livrée**

J'ai écrit une réparation à l'ouverture (réindexation automatique), et le smoke
l'a **prise en défaut** : sur sample-vm, après réparation, le commentaire restant
avait disparu (liste vide). Elle a donc été **retirée du code** plutôt que
livrée avec un risque de perte de données. Ton projet sample-vm sur `uv-integ`
n'est pas réparé par ce bloc ; le correctif de création/suppression évite en
revanche de recréer l'état cassé.

### `comment` dans `disasm/lines`

Renseigné depuis le PTML (le span `data-action-context-location="/statement-comment/…"`),
avec le modèle en repli. Sur `ls`, commentaire posé sur `0x404d1e` :

```json
{"address":"0x404d1e","section":".text","bytes":"4883ec78","comment":"mon commentaire"}
```

### Octets de la dernière instruction

`0x404874` (`bnd jmp`, 7 octets) renvoyait `"f2"` : ma longueur venait de l'écart
avec l'instruction suivante, qui n'existe pas en fin de fonction. `ranges.json`
ne donne pas la fin des octets — ses couples sont `[début, adresse de la DERNIÈRE
instruction]`, donc l'étendue de la dernière instruction n'y est pas. Aucune
source exacte trouvée (essayé : `ranges.json`, sections, modèle). Application de
ta consigne : **pas d'octets faux**, donc `bytes: ""`.

```json
{"address":"0x404874","section":".plt.sec","bytes":""}
```

Cas où les octets restent approchés, et **c'est dit** : quand l'instruction
suivante est à plus de 15 octets (l'ancien moteur rendait parfois l'en-tête ELF comme
instruction), la fenêtre est bornée à 15 octets — visible sur sample-vm
(`0x10002` → `4c4602010100000000000000000002`).
