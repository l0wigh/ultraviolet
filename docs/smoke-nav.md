# Smoke du bloc Navigation (service)

Conteneur `uv-nav-smoke` (image `ultraviolet:backend-nav`), `127.0.0.1:7781`,
binaire `/bin/ls`, index prêt en ~102 s.

## 1. `GET /api/uv/index/segments` — permissions contre `readelf -lW`

`readelf -lW /bin/ls` :

```
  LOAD  0x000000 0x000000 0x000000 0x003458 0x003458 R   0x1000
  LOAD  0x004000 0x004000 0x004000 0x013091 0x013091 R E 0x1000
  LOAD  0x018000 0x018000 0x018000 0x007458 0x007458 R   0x1000
  LOAD  0x01ffd0 0x020fd0 0x020fd0 0x0012a8 0x002570 RW  0x1000
```

Service (adresses dans son espace rebasé, base `0x400000`) :

| début | fin | fichier | virtuel | perms | fonctions | readelf |
|---|---|---|---|---|---|---|
| `0x400000` | `0x403458` | 13 400 | 13 400 | **r--** | 0 | `R` ✓ |
| `0x404000` | `0x417091` | 77 969 | 77 969 | **r-x** | 258 | `R E` ✓ |
| `0x418000` | `0x41f458` | 29 784 | 29 784 | **r--** | 0 | `R` ✓ |
| `0x420fd0` | `0x423540` | 4 776 | 9 584 | **rw-** | 0 | `RW` ✓ |

**4 segments sur 4 avec les bonnes permissions** : le `r--` uniforme du hex viewer
a disparu, et `/api/uv/binary/info` répond depuis la même source.

Réserve honnête : la **colonne `nom`** de ce relevé (`​.interp`, `.init`, `.rodata`,
`.init_array`) prenait la première section rencontrée, ce qui n'est pas
représentatif. Corrigé **après** ce passage pour prendre la section qui couvre le
plus d'octets du segment ; cette correction n'a **pas** été rejouée dans un
conteneur, elle n'est couverte que par un test unitaire.

## 2. `GET /api/uv/xrefs/from?function=0x404d10:Code_x86_64`

```console
callees : 66 | data : 173
dcgettext_2  function ×13  sites 0x4054be, 0x405502, …
free_2       function ×11  0x405344, 0x40534e, …
getenv_2     function ×10  0x404ee1, 0x404f2d, …
error_2      function ×9   0x4054cf, 0x405513, …
0x409fa0     function ×7   0x405596, 0x4055d6, …
fonction inconnue (0xdead) → 404 unknown-function
```

Les `data` portent le texte de la chaîne quand elle est connue, sinon `kind: "data"`.

## 3. `GET /api/uv/callgraph?function=0x404d10&direction=…&depth=3`

```console
direction=callees → 257 nœuds, profondeur max 3, 1 cycle marqué, 1 nœud truncated
direction=callers → 1 nœud (0x404d10 n'a aucun appelant direct dans ls)
depth=9           → 400 invalid-request
```

Le cycle et le `truncated` sont aussi couverts par des tests unitaires sur un
graphe fabriqué (`main → loop → main`).

## 4. `GET /api/uv/index/names` et `/exports`

```console
names   : 1683 entrées (258 fonctions, 1425 chaînes), 0 renommée
exports : 0 entrée (ls n'exporte rien) — conforme au contrat
```

`renamed` vient de l'historique d'édition (`edits.json`) : sur cette copie de
`ls`, aucune fonction n'a été renommée, donc 0 est le bon chiffre. Le cas renommé
est couvert par un test unitaire.

## 5. Cohérence `xrefs/from` ↔ `xrefs` (appelants) sur l'index réel de `ls`

```console
fonctions : 258
couples (A→B) vérifiés : 568 | cibles distinctes : 178 | écarts : 436
```

**436 écarts sur 568 couples : la cohérence demandée n'est PAS atteinte**, et je
n'ai pas corrigé. Cause identifiée : les deux routes ne lisent pas la même
source. `xrefs/from` lit `address-xrefs.json` (cibles du **désassemblage**),
tandis que `/api/uv/xrefs` lit `xrefs.json`, construit à partir du **PTML C**
(`extractCalls`). Tout appel visible dans le désassemblage mais absent du C — PLT,
fonctions dont le C n'est pas émis — manque donc côté appelants. Le cas où les
deux sources se recoupent fonctionne : `?target=/function/0x409fa0:Code_x86_64`
renvoie bien l'appelant `0x404d10` avec `count: 7`, en accord avec
`xrefs/from?function=0x404d10` (7 sites pour cette cible).

Correction qui reste à faire : construire `xrefs.json` depuis la même source que
`address-xrefs.json`, puis rejouer cette mesure.

## 6. PE Windows

`find / -name "*.exe" -size -5M` dans l'image d'alors : **aucun `.exe`**. Le
parcours PE (`parsePeExports`) est donc **non testé** sur un vrai binaire, et je
n'ai rien installé. `sample-pe.exe` n'a pas été utilisé, comme demandé.

---

# Renvoi 1 : cohérence atteinte

## Une seule source pour les appels

`xrefs.json` (appelants) est construit depuis `address-xrefs.json` (désassemblage),
comme les callees ; le C n'ajoute que ses `lines`, et son compte est conservé
quand il est plus fin (`max`, jamais de somme). Les cibles utilisent la même forme
canonique des deux côtés : `/function/<id>` ou `/dynamic-function/<nom>`.
`INDEX_FORMAT_VERSION` 6 → 7.

## Mesure sur l'index réel de `ls`

```console
couples (A→B) vérifiés : 568 | cibles distinctes : 178 | écarts : 0
```

Réponses réelles (extraits) :

```console
0x404d10 → dcgettext_2  sites 0x4054be, 0x405502…  appelants : 0x4091d0, 0x404d10
0x404d10 → free_2       sites 0x405344, 0x40534e…  appelants : 0x404d10, 0x4124c0
0x404d10 → getenv_2     sites 0x404ee1, 0x404f2d…  appelants : 0x404d10, 0x409970
0x404d10 → error_2      sites 0x4054cf, 0x405513…  appelants : 0x404d10, 0x409eb0
0x404d10 → 0x409fa0     sites 0x405596, 0x4055d6…  appelants : 0x404d10
```

## 5 appelants vérifiés à la main contre le désassemblage brut

| Site | Instruction dans le PTML | Attendu | Verdict |
|---|---|---|---|
| `0x4054be` | `call dcgettext_2` | `dcgettext_2` | ✓ |
| `0x405344` | `call free_2` | `free_2` | ✓ |
| `0x404ee1` | `call getenv_2` | `getenv_2` | ✓ |
| `0x4054cf` | `call error_2` | `error_2` | ✓ |
| `0x405596` | `call function_0x409fa0_Code_x86_64` | `0x409fa0` | ✓ |

**5 / 5, 0 écart.**

## Segments après correction du nom (section dominante)

| nom | début | fin | fichier | virtuel | perms |
|---|---|---|---|---|---|
| `.rela.dyn` | `0x400000` | `0x403458` | 13 400 | 13 400 | **r--** |
| `.text` | `0x404000` | `0x417091` | 77 969 | 77 969 | **r-x** |
| `.rodata` | `0x418000` | `0x41f458` | 29 784 | 29 784 | **r--** |
| `.data.rel.ro` | `0x420fd0` | `0x423540` | 4 776 | 9 584 | **rw-** |

Permissions inchangées et toujours identiques à `readelf -lW` (4/4) ; les noms ne
sont plus ceux de la première section rencontrée.

## PE hors analyse : `parsePeSections` / `parsePeExports` sur `sample-pe.exe`

Script `bun` local (aucun conteneur, **aucune analyse**, fichier ni commité
ni importé) :

```console
format: PE32+ | taille: 5256192 octets
sections: 9
  .text      off=0x400    taille=1760768 addr=0x140001000 flags=r-x
  .rdata     off=0x1ae200 taille=227840  addr=0x1401af000 flags=r--
  .data      off=0x1e5c00 taille=8704    addr=0x1401e7000 flags=rw-
  .pdata     off=0x1e7e00 taille=62976   addr=0x1401ec000 flags=r--
  .fptable   off=0x1f7400 taille=512     addr=0x1401fc000 flags=rw-
  .rsrc      off=0x1f7600 taille=512     addr=0x1401fd000 flags=r--
  .reloc     off=0x1f7800 taille=4096    addr=0x1401fe000 flags=r--
  une section exécutable non standard     off=0x1f8800 taille=412160  addr=0x1401ff000 flags=r-x
  une autre section exécutable     off=0x25d200 taille=2777600 addr=0x140264000 flags=r-x
exports: 0
```

`objdump -h` sur le même fichier donne **les mêmes 9 sections, dans le même
ordre** (`.text .rdata .data .pdata .fptable .rsrc .reloc une section exécutable non standard une autre section exécutable`) ; les
tailles affichées par `objdump` sont les tailles **virtual** (`0x1adc8c` pour
`.text`), mes `taille` sont les `SizeOfRawData` (`0x1adc00`). `sample-pe.exe`
n'exporte rien (0 entrée), donc la table d'export n'est exercée que par le test
sur en-tête fabriqué.

**L'analyse d'un PE par le service reste non testée** : aucun `.exe` dans l'image et rien
d'installé.

## Défaut trouvé dans la sortie de ce renvoi : clés `/function//function/…`

Les cibles affichées par le smoke étaient `/function//function/0x404850:Code_x86_64` :
`functions.json` porte déjà l'id préfixé et `canonicalTarget` le préfixait une
seconde fois. La mesure de cohérence n'en est pas affectée — les deux côtés
utilisaient la même clé, d'où **0 écart** — mais la forme ne respecte pas le
contrat. Corrigé (retrait du préfixe avant reconstruction) et couvert par un test.
**La mesure et les réponses ci-dessus ont donc été produites avec les clés
double-préfixées** : le compte de 0 écart reste valable, la forme exacte des
`target` doit être recontrôlée dans un conteneur, ce que je n'ai pas refait.

---

# Renvoi 2 : rejoué sur la tête commitée (`36358e6`)

## Réponses réelles — cibles simples, aucun double préfixe

`GET /api/uv/xrefs/from?function=/function/0x404d10:Code_x86_64` (3 premiers callees) :

```console
target: /function/0x404850:Code_x86_64 | name: dcgettext_2 | kind: function | count: 13 | site: 0x4054be
target: /function/0x404670:Code_x86_64 | name: free_2      | kind: function | count: 11 | site: 0x405344
target: /function/0x4046b0:Code_x86_64 | name: getenv_2    | kind: function | count: 10 | site: 0x404ee1
```

`GET /api/uv/xrefs?target=/function/0x4046b0:Code_x86_64` :

```json
{"epoch":8,"target":"/function/0x4046b0:Code_x86_64","callers":[
  {"function":"/function/0x404d10:Code_x86_64","name":"0x404d10","count":10,"lines":[]},
  {"function":"/function/0x409970:Code_x86_64","name":"0x409970","count":4,"lines":[]},
  {"function":"/function/0x4108e0:Code_x86_64","name":"0x4108e0","count":…}]}
```

`GET /api/uv/index/names` (1 fonction + 2 chaînes) :

```console
function | 0x404000                  | target: /function/0x404000:Code_x86_64
string   | /lib64/ld-linux-x86-64.so | target: 0x400318
string   | __cxa_finalize            | target: 0x400f89
```

Aucune cible mal formée : **0** `/function//function/…` sur 568 couples.

Observation à noter : les appelants issus du désassemblage portent `"lines": []` —
les numéros de ligne ne sont renseignés que là où le C voit l'appel (le C est un
complément, pas la source).

## Mesure de cohérence (tête commitée)

```console
fonctions 258 | couples 568 | cibles 178 | écarts 0 | cibles mal formées 0
```

---

# Renvoi 3 : les deux sens, 0 écart

## Cause des 37 écarts B→A, mesurée sur le désassemblage de `0x411c60`

Deux causes distinctes, vérifiées dans la page `disassemble` de
`/function/0x411c60:Code_x86_64` de `ls` :

1. **Appel terminal.** Certains appels du C sortent du désassemblage sous forme de
   `jmp` vers le bloc d'une **autre** fonction. Mon classement les rangeait en
   `jump` et les excluait des deux côtés, alors que le C les compte comme appels.
2. **Appel absent de la page.** Pour `0x407ea0`, `0x40e5a0` et `0x40c660`, le
   désassemblage de `0x411c60` ne contient **aucune** occurrence de la cible,
   alors que le C y voit un appel (avec ses lignes). Le C est ici la seule source.

Extraits de la page (les appels sont bien dans des instructions de `0x411c60`,
pas dans une fonction imbriquée) :

```console
0x411ced : call   (cible 0x40de60)   — fonctions d'instruction de la fenêtre : ['0x411c60']
0x412268 : call   (cible 0x40fc60)   — fonctions d'instruction de la fenêtre : ['0x411c60']
0x411a18 : call   (cible 0x40c0c0)   — fonctions d'instruction de la fenêtre : ['0x411c60']
0x407ea0 / 0x40e5a0 / 0x40c660       — aucune occurrence dans la page
```

## Correctif

- `parseDisassembly` : un saut vers le bloc d'une autre fonction vise désormais
  l'**entrée** de cette fonction (c'était une adresse de bloc, donc une clé
  introuvable).
- Les sauts vers une entrée de fonction comptent comme des appels des **deux**
  côtés ; `CalleeEntry.via` (`"call" | "jump"`, facultatif) le précise, sans
  casser les clients existants.
- `xrefsFrom` complète avec l'**inverse de `xrefs.json`** : tout appel que le C
  attribue à la fonction devient un callee, même invisible au désassemblage.
- `INDEX_FORMAT_VERSION` 7 → 8.

## Mesure rejouée dans les deux sens (index v8)

```console
A→B : 1166 couples, 0 écarts
B→A : 1166 couples, 0 écarts
```

Les 8 exemples signalés sont tous présents, `0x411c60` compte 50 callees :

```console
/function/0x40de60:Code_x86_64 présent (count 2)
/function/0x4076a0:Code_x86_64 présent (count 2)
/function/0x40fc60:Code_x86_64 présent (count 1)
/function/0x40c0c0:Code_x86_64 présent (count 1)
```

Les couples passent de 568 à 1166 : c'est l'apport des sauts terminaux et des
appels vus seulement du C, désormais présents des deux côtés.

---

# Renvoi 4 : relais PLT fusionnés avec leur import

## Le défaut

`xrefsFrom` complétait les callees avec l'inverse de `xrefs.json` (le C). Or le C
et le désassemblage ne voient pas la même chose : dans `ls`, un appel comme
`free(...)` apparaît **deux fois** côté Callees de `0x404d10` — une fois comme
**fonction relais de la PLT** (`free_2`, `/function/0x404670`, sites réels) et
une fois comme **import** (`/dynamic-function/free`, aucun site). Mesure sur
l'index v8 : **1166** entrées de callees, dont **598 sans aucun site**.

## Règle de fusion, et sa preuve

Un **relais PLT** est une fonction dont le corps ne peut que sauter vers l'entrée
GOT d'un import. Prouvé sur le désassemblage de `0x404670` (`free_2`, section
`.plt.got`) :

```console
404670 : endbr64
404674 : repne jmp qword ptr [rip + offset_to(0x421f90)]
```

Ce `jmp` ne porte **aucune** `data-location-references` (attribut vide dans le
PTML) : l'ancien moteur ne reliait pas le saut à `/dynamic-function/free`. La preuve vient
donc de la relocation ELF de la cellule visée :

```console
$ readelf -rW /bin/ls | grep 21f90
0000000000021f90  0000007600000006 R_X86_64_GLOB_DAT  0000000000000000 free@GLIBC_2.2.5 + 0
```

`0x21f90` + base `0x400000` = **`0x421f90`**, la cellule GOT que le relais saute,
et son symbole est **`free`**. Le service lit cette table lui-même
(`parseElfImportSlots` : SHT_RELA → SHT_DYNSYM, `R_X86_64_GLOB_DAT` et
`JUMP_SLOT`), associe `0x404670 → /dynamic-function/free` et écrit
`relays.json` :

```json
{"0x404670":{"address":"0x404670","importTarget":"/dynamic-function/free",
             "text":"repne jmp qword ptr [rip + offset_to(0x421f90)]","site":"0x404674"}}
```

Aucune correspondance par nom (`free_2` → `free`) n'est utilisée. Le préfixe
`repne` (octet `notrack`) est décapé avant lecture du mnémonique, sans quoi
aucun relais n'était reconnu — c'est le cas réel de `ls`.

Les deux sens passent par la même canonicalisation (`canonicalTarget` avec la
table des relais), donc un relais et son import donnent **une seule** cible.

Les appels du C qui restent — ceux qu'aucun site du désassemblage n'explique —
sont conservés avec `via: "c"` et sans site, ou résolus en `indirect: true`
quand le site est un `call qword ptr [rip + GOT]` vers la cellule du même import.

## Seconde cause trouvée : cible repliée dans un trou de la page

L'indexeur repliait toute cible tombant **entre deux marques** d'instruction sur
la première des deux, pour rattraper une cible au milieu d'une instruction.
Une page de désassemblage contient parfois des blocs éloignés (voire ceux d'une
autre fonction) : l'appel `call malloc_2` de `0x407840` (site `0x407b51`) était
enregistré sous la clé **`0x404674`**, l'instruction du relais `free` présente
dans la même page, et l'import `malloc` perdait son site. Le repli est désormais
borné à 15 octets (longueur maximale d'une instruction x86-64) : seules deux
marques réellement voisines peuvent absorber une cible.

## Mesure sur l'index réel de `ls` (v10)

```console
                          avant (v8)   après (v10)
callees (entrées)              1166          735
cibles distinctes                296          189
entrées sans site                598            9
doublons (A,B)                     0            0
écarts A→B                         0            0
écarts B→A                         0            0
```

## Callees de `0x404d10` avant / après

Avant — l'import et son relais, deux entrées, l'import sans site :

```console
dcgettext    import   ×13  sites []                     ← doublon
dcgettext_2  function ×13  0x4054be, 0x405502, …
free         import   ×11  sites []                     ← doublon
free_2       function ×11  0x405344, 0x40534e, …
getenv       import   ×10  sites []
getenv_2     function ×10  0x404ee1, 0x404f2d, …
error        import   ×9   sites []
error_2      function ×9   0x4054cf, 0x405513, …
0x409fa0     function ×7   0x405596, 0x4055d6, …
0x40a1d0     function ×7   sites []                     ← C seul
```

Après — une seule entrée par appel réel, avec les sites du désassemblage :

```console
dcgettext     import   ×13  0x4054be, 0x405502, 0x4058b0, 0x405a6b, …
free          import   ×11  0x405344, 0x40534e, 0x405356, 0x405401, 0x40540a,
                            0x405414, 0x40541c, 0x405d98, 0x4061a1, 0x406378, 0x40638a
getenv        import   ×10  0x404ee1, 0x404f2d, 0x404f7b, 0x40522a, …
error         import    ×9  0x4054cf, 0x405513, 0x4058cb, 0x405cdf, …
0x409fa0      function  ×7  0x405596, 0x4055d6, 0x405656, 0x405696, …
0x40a1d0      function  ×7  sites []  via "c"            ← voir plus bas
```

99 entrées → 70, `free_2` et `free` n'en font plus qu'une.

## Les 9 entrées sans site, et leur raison

Quatre dans `0x404d10` : **l'adresse de la cible est prise, jamais appelée
directement** (elle est passée en argument), donc appel indirect par pointeur.
Extraits de la page de `0x404d10` :

```console
40557e : lea r8 , [ rip + offset_to( 0x40a1d0 ) ]   ← 7 occurrences pour 0x40a1d0
4055be : lea rdx , [ rip + offset_to( 0x406b90 ) ]
405637 : lea rcx , [ rip + offset_to( 0x406ba0 ) ]
40567e : lea r8 , [ rip + offset_to( 0x406c00 ) ]
```

`0x40a1d0` n'apparaît **que** sous cette forme dans la page (aucun `call`) : le C
compte 7 appels, le désassemblage ne montre que la prise d'adresse.

Les cinq autres : **cible absente de la page** de l'appelant.

| appelant | cible | count | constat |
|---|---|---|---|
| `0x406aa0` (`_start`) | `0x404d10` (`main`) | 1 | `lea rdi, [rip - offset_to(0x40886e)]` puis `call qword ptr [rip + offset_to(0x421f98)]` : l'adresse est passée à `__libc_start_main`, aucun `call` vers `main` |
| `0x407ea0` | `0x404000` | 1 | aucune occurrence dans la page |
| `0x4124c0` | `0x404000` | 2 | aucune occurrence dans la page |
| `0x410a70` | `gmtime_r` | 1 | aucune occurrence dans la page |
| `0x417070` | `__cxa_atexit` | 1 | aucune occurrence dans la page |

Cas résolu au passage : `_start` → `__libc_start_main` est un **appel indirect**
par la GOT — `call qword ptr [rip + offset_to(0x421f98)]` à `0x406abf`, où
`0x421f98` est la cellule de `__libc_start_main`. L'entrée porte désormais ce
site et `indirect: true`.

## Tests

`service/test/nav-relays.test.ts` (17 tests) : relais `endbr64 + jmp [rip+GOT]`
reconnu avec son import, préfixe `repne`, refus d'une fonction qui appelle avant
de sauter, refus d'un saut vers une adresse qui n'est pas une cellule GOT,
référence `/dynamic-function` directe, fusion relais/import avec sites réels et
`count = max`, appel C seul marqué `via: "c"`, appel indirect résolu, cohérence
des deux sens et absence de doublon, ELF fabriqué pour `parseElfImportSlots`
(GL_DAT et absence de table), repli d'une cible au milieu d'une instruction
contre non-repli dans un trou de page.

```console
$ cd service && bun test
183 pass, 0 fail, 653 expect() calls — 16 fichiers
$ bun run --bun tsc --noEmit
(aucune sortie)
```

`INDEX_FORMAT_VERSION` 8 → 10 : les index antérieurs n'ont ni `relays.json` ni
`import-slots.json` et sont reconstruits.

## Non-régression vérifiée sur le conteneur

`/index/names` 1683 entrées, `/index/segments` 4, `/index/imports` 104,
`/callgraph?direction=callees&depth=2` 40 enfants, `/xrefs/address?address=0x404680`
28 références, `/binary/info`, `/search` : inchangés. `xrefs?target=/dynamic-function/free`
renvoie bien `0x404d10` avec `count: 11` et ses `lines` du C (302, 308, 522…),
donc les numéros de ligne des appelants sont conservés.

Conteneur `uv-nav6-gen` (`127.0.0.1:7783`, volume `uv-nav6-gen-data`, image
`ultraviolet:general-nav`), supprimés après ce relevé — image comprise.

---

# Renvoi 5 : les relais PLT sont marqués dans Functions et Names

## Le besoin

Thomas voit encore des fonctions `_2` (`puts_2`, `strlen_2`, `__cxa_finalize_2`…) dans les
listes **Functions** et **Names** : ce sont les relais PLT. Pour lui, ce sont des doublons
des imports. Le contrat ne les retire pas de l'index — c'est l'interface qui décide de leur
affichage — mais le service doit dire lesquels en sont.

## Le champ

`GET /api/uv/index/functions` et `GET /api/uv/index/names` portent sur chaque relais un champ
**facultatif** `relayOf: "/dynamic-function/<import>"`. Même règle prouvée que la fusion du
renvoi 4 (relais = fonction dont le corps ne fait que sauter vers une cellule GOT d'import),
lue depuis `relays.json` : aucune correspondance par nom, aucune fonction retirée des listes.
`docs/CONTRACT-nav.md` le documente comme facultatif et rétrocompatible.

`index/functions` est servie depuis le modèle, sans attendre l'index : quand `relays.json`
n'existe pas encore (index en construction), `relayOf` est simplement absent. Vérifié pendant
la construction de l'index de `ls` (150/258 fonctions) : 258 fonctions, **0** relais marqué,
puis 101 une fois l'index prêt — jamais d'erreur, jamais de champ inventé.

## Réponses réelles sur `ls` (epoch 9)

```console
$ curl -s .../api/uv/index/functions
fonctions: 258 | relais marqués: 101
  0x404670 free_2 → /dynamic-function/free
  0x404680 malloc_2 → /dynamic-function/malloc
  0x404690 __cxa_finalize_2 → /dynamic-function/__cxa_finalize
  0x4046a0 __ctype_toupper_loc_2 → /dynamic-function/__ctype_toupper_loc
  0x4046b0 getenv_2 → /dynamic-function/getenv
  0x4046c0 sigprocmask_2 → /dynamic-function/sigprocmask

$ curl -s .../api/uv/index/names
names: 1683 | relais marqués: 101
  function 0x404670 free_2 → /dynamic-function/free renamed: false
  function 0x404680 malloc_2 → /dynamic-function/malloc renamed: false
  …
  entrée normale : {"name":"0x404000","address":"0x404000","kind":"function",
                    "target":"/function/0x404000:Code_x86_64","renamed":false}
```

101 relais sur 113 imports : les 12 autres n'ont pas de stub dans `.plt.got`/`.plt`
(appel direct par la GOT, comme `__libc_start_main`).

## Renommage d'un relais : le nom reste, la marque aussi

`POST /api/uv/edits` `{action:"rename", target:"/function/0x404670:Code_x86_64", value:"sv_free_stub"}`,
puis index reconstruit (epoch 9) :

```console
/index/functions
  {"id":"/function/0x404670:Code_x86_64","address":"0x404670","name":"sv_free_stub",
   "relayOf":"/dynamic-function/free"}

/index/names
  {"name":"sv_free_stub","address":"0x404670","kind":"function",
   "target":"/function/0x404670:Code_x86_64","renamed":true,
   "relayOf":"/dynamic-function/free"}
```

Le nom donné par Thomas est conservé, `renamed` vaut `true`, et `relayOf` **survit** au
renommage : la détection ne dépend pas du nom. À noter, le temps de la reconstruction, les
routes servent l'index précédent : `/index/names` a brièvement répondu `free_2` (epoch 8)
avant de passer à `sv_free_stub` (epoch 9).

## Le C n'affiche pas les `_2`

Contrôle sur le C réel (`emit-c`) de `0x404d10` de `ls` — les appels y portent le nom de
**l'import**, pas celui du relais :

```console
free_2( : 0        free( : 11        strlen_2( : 0
  … error(0, 0, var_47); free(segment_3.bss.offset_552);
  … (void *) *((generic64_t *) var_49 + 4UL); free(var_49); } while (v…
  … int8_t *var_7 = getenv((const int8_t *) "QUOTING_STYLE");
  … error(0, 0, dcgettext((const int8_t *) NULL, (const int8_t *) "ignoring invalid value…
```

Donc Thomas ne verra **pas** `_2` dans le C ; les `_2` ne viennent que de la liste des
fonctions du modèle, et c'est là que `relayOf` permet à l'interface de les masquer ou de les
regrouper.

## Non-régression

Mesure des xrefs rejouée sur le même index (epoch 9, après renommage) : **735** couples,
**0** doublon, **0** écart A→B, **0** écart B→A, 9 entrées sans site — identique au renvoi 4.

```console
$ cd service && bun test
185 pass, 0 fail, 660 expect() calls — 16 fichiers
$ bun run --bun tsc --noEmit
(aucune sortie)
```

Conteneur `uv-nav7-gen` (`127.0.0.1:7784`, volume `uv-nav7-gen-data`, image
`ultraviolet:general-nav`), supprimés après ce relevé — image comprise.
