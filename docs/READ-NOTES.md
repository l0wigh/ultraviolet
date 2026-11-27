# Notes de lecture avancée — sources retenues et preuves

Établi par essais réels le 2026-11-26 sur `/bin/ls` (138 216 o, PIE
strippé), daemon rev.ng v15 (image épinglée `sha256:aaafb2bc…63ac`), dans un
conteneur de test jetable. Chaque ligne du tableau ci-dessous a sa preuve.

## 1. Sources retenues

| Index | Source retenue | Pourquoi (preuve) |
|---|---|---|
| **Fonctions** | **Modèle** YAML, section `Functions` (`Entry`, `Name`) | 258 entrées `- Entry: "0x…:Code_x86_64"` lues dans `/api/model` ; c'est déjà ce que fait l'interface, le service le refait pour ne plus lui envoyer 670 Ko de YAML |
| **Imports** | **Modèle**, `ImportedDynamicFunctions` + `ImportedLibraries` | `ImportedLibraries: [libc.so.6, libselinux.so.1]` et `ImportedDynamicFunctions: [{Name: __assert_fail, Prototype, Attributes, Relocations}, …]` présents dans le modèle |
| **Chaînes** | **Calcul du service** : lecture du binaire + `Segments` du modèle | rev.ng **ne les expose pas** : `emit-strings` n'existe pas dans le pipeline (`400 Artifact emit-strings not found in the pipeline`), et `detect-c-strings` est une **analyse** (`{name, node, bindings, is_available}` dans `/api/pipeline`) qui n'alimente aucun artefact interrogeable |
| **Appelants** | **PTML `emit-c`** par lots : `data-action-context-location` / `data-location-definition` vers `/function/…` et `/dynamic-function/…` | vérifié : `render-svg-call-graph` répond **500** sur une fonction ; `render-svg-call-graph-slice` répond 200 mais en **SVG** de 367 Ko pour une seule fonction (illisible pour un index). Le PTML, lui, marque l'appel : `<span data-token="c.function" data-action-context-location="/function/0x404d10:Code_x86_64">…` et `<span data-location-references="/dynamic-function/fwrite">` |
| **Recherche** | **Texte brut du PTML `emit-c`** (même lot que les appelants), balises retirées | `ptmlToText()` sur la page d'une fonction ; c'est la seule forme texte du C disponible sans relancer un artefact par recherche |

### Le cas des bibliothèques

`ImportedLibraries` donne la liste des bibliothèques importées, mais le modèle
**ne relie pas** une fonction dynamique à sa bibliothèque. Le champ `library`
de `ImportEntry` reste donc absent : je ne l'invente pas (pas de correspondance
mesurée entre `__assert_fail` et `libc.so.6` ailleurs que par convention).

### Adresse et offset des chaînes

`Segments` du modèle porte exactement ce qu'il faut, vérifié sur `ls` :

```yaml
Segments:
  - Binary: "/Binaries/0"
    StartAddress: "0x400000:Generic64"
    VirtualSize: 13400
    FileSize: 13400          # 1er segment : pas de StartOffset (donc 0)
  - Binary: "/Binaries/0"
    StartAddress: "0x404000:Generic64"
    StartOffset: 16384       # ← offset dans le fichier
    FileSize: 77969
    IsExecutable: true
  - Binary: "/Binaries/0"
    StartAddress: "0x418000:Generic64"
    StartOffset: 98304
    VirtualSize: 29784
```

Pour un octet à l'offset fichier `f` dans un segment
(`StartOffset ≤ f < StartOffset + FileSize`), l'adresse virtuelle est
`StartAddress + (f − StartOffset)`. Aucun analyseur ELF maison n'est nécessaire.

## 2. Découpage retenu, et pourquoi

- **Un lot = 25 fonctions** (`BATCH_SIZE`), demandées en un seul
  `POST /api/artifact` avec `objects: [...]` et `format: tar`. Un lot par
  requête signifie que la file du moteur peut servir une requête d'artefact de
  l'interface **entre deux lots** : c'est ce qui garantit que l'indexation ne
  bloque pas l'affichage du code.
- **Priorité** : la file du moteur a deux niveaux (`interactive`, `background`).
  Un travail d'index ne prend la main que si aucune requête interactive
  n'attend, et rend la main à chaque lot.
- **La recherche et les appelants viennent du même passage** : le texte brut et
  les références sont extraits de la même page PTML, donc un seul parcours pour
  les deux index.

## 3. Utilisations des chaînes (avenant `read-3`)

### Ce que rev.ng donne, et ce qu'il ne donne pas

| Piste | Résultat mesuré |
|---|---|
| **(a) référence PTML sur le littéral** | **aucune** : sur les 258 fonctions de `ls`, les **191** jetons `<span data-token="c.string_literal">` ne portent **aucun** attribut (`data-*` : 0). Le littéral est enveloppé dans le span `/instruction/…` qui le contient, rien de plus. |
| **(a bis) désassemblage** | l'adresse apparaît, mais sous forme calculée : `lea rsi, [rip + offset_to(0x419c6d)]` (`asm.immediate-value`). Elle est exploitable, mais il faudrait un **second artefact complet** (`disassemble`, 15 Mo) et recoller chaque `offset_to(…)` à l'instruction correspondante du C. Coût et fragilité pour un gain limité : la ligne du C, elle, ne s'en déduit pas. |
| **(b) littéral C ↔ `StringEntry.value`** | **retenu**. Le littéral est dans le texte, déséchappé, puis comparé aux chaînes extraites du binaire. |

Preuve du span (fonction `0x404d10`) :

```html
<span data-action-context-location="/instruction/0x4046b0:Code_x86_64/0x4046b0:Code_x86_64/0x4046b4:Code_x86_64"
      data-allowed-actions="codeSwitch,comment"><span data-token="c.string_literal">"QUOTING_STYLE"</span></span>
```

### Méthode exacte

1. Le PTML est découpé **par ligne** (`\n`) : une ligne de PTML = une ligne de C,
   même numérotation que `SearchHit.line` (1 = première).
2. Sur le texte de chaque ligne, un balayage relève les littéraux
   `"…"` (déséchappement de `\n`, `\t`, `\\`, `\"`, `\xNN`, `\NNN`) ainsi que le
   décalage de `&"…"[n]`.
3. Chaque valeur est confrontée aux chaînes **ASCII** extraites du binaire ; une
   correspondance exacte attribue l'utilisation à **toutes** les entrées qui
   portent ce texte.
4. Le résultat (`string-uses.json`) est écrit pendant la construction de
   l'index : la route ne fait aucune requête au moteur.

### Ce que cette méthode ne peut pas distinguer (dit tel quel)

- **Chaînes identiques à deux adresses** : l'utilisation est comptée pour
  **chacune** des entrées. Impossible de trancher sans l'adresse de l'opérande ;
  c'est le prix du choix (b).
- **Littéral coupé par un caractère de contrôle** (`"ligne 1\nligne 2"`) :
  l'extracteur de chaînes s'arrête au premier octet non imprimable, donc on ne
  compare que le **début** du littéral (avant le premier caractère de contrôle).
  Une longue aide (`--help`) est ainsi rattachée à l'entrée qui commence par ce
  même texte, ce qui est bien l'entrée sur laquelle on clique.
- **Littéraux larges** (`L"…"`) : non traités (aucune chaîne UTF-16LE sur `ls`
  pour l'éprouver, et le préfixe `L` n'est pas dans le balayage).
- **Littéraux de moins de 4 caractères** : jamais appariés (seuil de
  l'extracteur de chaînes). `"-"`, `"--"`, `""` restent donc sans utilisation.
- **Chaînes atteintes par une table de données** (tableaux de `char *` remplies
  par le compilateur) : elles n'apparaissent pas comme littéral dans le C, donc
  sans utilisation. C'est probablement l'essentiel des chaînes non référencées
  de `ls`.

## 4. Utilisations des chaînes par adresse (`strings-2`)

La méthode par littéral (§3) plafonnait à 65/1 425 sur `ls`. Trois sources sont désormais
combinées, **l'adresse d'abord**.

### (a) Désassemblage — retenu, prouvé

rev.ng écrit la cible **absolue** d'un accès relatif à RIP dans un span d'aide :

```html
<span data-token="asm.memory-operand">[</span><span data-token="asm.register">rip</span>
<span data-token="asm.helper">offset_to(</span><span data-token="asm.immediate-value">0x419c8b</span>…
```

`0x419c8b` est exactement l'adresse de `QUOTING_STYLE` et `0x4199a6` celle du milieu de
`GNU coreutils` (`0x4199a2 + 4`) : **aucun calcul de déplacement RIP n'est nécessaire**, et
une adresse qui tombe *dans* une chaîne compte pour cette chaîne (ce qui règle le cas
`&"…"[4]` et départage les doublons, puisqu'on connaît l'adresse).

383 occurrences de `offset_to(` dans la seule fonction `0x404d10` de `ls`.

### (b) C — non retenu

Le PTML du C porte bien 359 références `/segment/0x…:Generic64` dans `0x404d10`, mais elles
désignent le **début du segment**, pas l'adresse de la chaîne : trop grossier pour une
utilisation par adresse. Écarté, documenté ici.

### (c) Tables de pointeurs — retenu (indirect)

Dans une PIE, les pointeurs d'une table ne sont pas dans les octets bruts : ils sont remplis à
l'édition de liens. `ls` porte **201 relocations `R_X86_64_RELATIVE`** (`readelf -r`), dont les
addends tombent dans `.rodata` **après rebasage** (+0x400000). Le service lit `.rela.*` par ses
propres en-têtes de sections, apparie l'addend à une chaîne (plage, pas seulement le début), et
rattache l'entrée de table à la fonction dont le désassemblage référence son adresse →
utilisation **indirecte** (`via: ["table"]`).

### Mesures

| Binaire | Chaînes avec ≥1 utilisation | Par source | Couples | Index |
|---|---|---|---|---|
| `ls` avant | **65 / 1 425 (4,6 %)** | littéral 74 | 74 | 103 445 ms |
| `ls` après | **157 / 1 425 (11,0 %)** | adresse 167, table 14, littéral 74 | 181 | 101 918 ms |
| `sample-vm` | 0 / 166 | — | 0 | 4 308 ms |

`ls` : **×2,4** en nombre de chaînes couvertes, et **0 chaîne ne dépend plus du seul littéral**.
`sample-vm` reste à 0 : ce binaire de 14 Ko n'a ni chaîne référencée par opérande ni table de
pointeurs dans son C — le chiffre est mesuré, pas supposé.

## 5. Sources de références prouvées sur le vrai rev.ng (`disasm-1`)

Essais sur `ls` (page `disassemble` de `0x404d10`, 1,2 Mo) :

| Source | Marque dans le PTML | Cible | Prouvé |
|---|---|---|---|
| `call` | `data-location-references="/function/0x404900:Code_x86_64"` sur l'étiquette appelée | entrée de la fonction (310 occurrences) | oui |
| `jump` | `data-location-references="/basic-block/<fn>/<adresse>"` (`jmp bb_0x404ff0`) | adresse du bloc | oui |
| `data` | `offset_to(</span> <span …>0x419c8b)` | adresse absolue déjà calculée par rev.ng | oui |

Familles de cibles présentes : `function` 310, `instruction` 3070,
`basic-block` 1332. **Aucun saut direct porteur d'un `offset_to`** (0 occurrence) :
les sauts passent par une référence de bloc, pas par une valeur immédiate.

Exclu faute de preuve : les entrées de table `R_X86_64_RELATIVE` ne sont pas
encore reportées dans `address-xrefs.json` — elles le sont dans les utilisations
de chaînes (`string-uses.json`). Conséquence mesurée : `0x41a080`, atteinte par
table, répond `refs: []`.


## 6. Sources du bloc Navigation

| Donnée | Source | Prouvé |
|---|---|---|
| callees / data | `address-xrefs.json` (cibles du désassemblage) | oui, 66 callees et 173 data sur `0x404d10` de `ls` |
| appelants (`/xrefs`) | `xrefs.json`, construit sur le **PTML C** | oui, mais **source différente** de ci-dessus → 436 écarts sur 568 couples |
| noms | `functions.json`, imports du modèle, `strings.json` ; `renamed` depuis `edits.json` | oui (0 renommage sur `ls`) |
| permissions | sections ELF/PE qui recouvrent chaque segment | oui, 4/4 identiques à `readelf -lW` |
| exports | table d'export PE (`parsePeExports`) | **non testé** : aucun `.exe` dans l'image |

Omis faute de source prouvée : les sauts (`kind: "jump"`) ne sont ni des appels
ni des données, ils ne figurent donc ni dans `callees` ni dans `data` ; les
exports ELF (`.dynsym`) ne sont pas traités.
