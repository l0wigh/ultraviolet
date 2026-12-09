# Étude : un second moteur Rizin en parallèle du moteur existant

Étude `ultraviolet-rizin-0` — 2026-11-26. Aucun code produit, aucun commit, aucun
worktree touché. Mesures faites dans un conteneur `uv-rz-mes`
(image officielle `rizin/rizin:latest`, binaire `ls` de `/bin/ls`), supprimé
à la fin.

---

## 1. Rizin utilise-t-il Ghidra ? — réponse nette

**Rizin n'a pas de décompilateur natif.** Le décompilateur vient du **plugin
`rz-ghidra`**, qui embarque le décompilateur de Ghidra **en C++, sans Java**.

| Question | Réponse | Source |
|---|---|---|
| Rizin a-t-il un décompileur intégré ? | **Non.** Aucun plugin de décompilation hors `ghidra`. `pdc` (pseudo-C) **n'existe pas** dans 0.9.1 : `ERROR: core: Error while executing command: pdc?` | essai dans le conteneur ; `rizin -qc 'Lc'` ne liste que `ghidra` |
| rz-ghidra ? | « integration of the Ghidra decompiler and Sleigh Disassembler for Rizin. It is solely based on the decompiler part of Ghidra, which is written entirely in C++, so **Ghidra itself is not required at all** and the plugin can be built self-contained. » | [github.com/rizinorg/rz-ghidra, README](https://github.com/rizinorg/rz-ghidra) |
| Commandes | `pdg` (décompile), `pdgd` (XML de debug), `pdgx` (XML), **`pdgj`** (JSON), `pdgo` (côte à côte avec les offsets) | même README, section *Usage* |
| Licence | **LGPLv3**, « more strict than Ghidra's license » | même README, section *License* ; le plugin chargé s'annonce `ghidra: Ghidra integration (… LGPL3)` |
| Compatibilité Rizin | un tag `rz-<version>` est créé sur rz-ghidra à chaque release de Rizin : `rz-0.1.2` = compatible avec Rizin 0.1.2 | même README |
| Paquets / Cutter | paquets distro fournissent le plugin (`rz-ghidra` 0.9.0 dans Arch `extra`, `rz-ghidra` dans Kali) ; **l'image officielle `rizin/rizin:latest` l'embarque déjà** (vérifié : `Lc` → `ghidra`, `pdg?` répond) | archlinux.org/packages/extra/x86_64/rz-ghidra, kali.org/tools/rz-ghidra, essai conteneur |

Preuve dans le conteneur que la sortie vient bien du décompilateur Ghidra : les
commentaires émis par le plugin lui-même (`// WARNING: [rz-ghidra] Detected
overlap for variable var_43h`) et la signature au format Ghidra
(`undefined4 main(int argc, char **argv)`) — voir §2.

---

## 2. Mesures réelles sur `ls`

| Mesure | Valeur |
|---|---|
| version | Rizin **0.9.1** (linux-x86-64), plugin `ghidra` (LGPL3) |
| analyse `aaa` | **2,0 s** (max RSS des processus enfants **289 Mo**) |
| fonctions trouvées | **190** (110 nommées + 80 `fcn.*`) — le moteur d'alors en trouvait **258** |
| espace d'adresses | Rizin garde les adresses **fichier** : `main` = **0x4d10** ; le service expose **0x404d10** (+0x400000) |
| taille de l'image | **793 Mo** (`rizin/rizin:latest`, plugin compris) — l'image Ultraviolet d'alors pesait 6,13 Go, ancien moteur compris |
| empreinte du plugin | **32 Mo** dans `/usr/lib/rizin` (`analysis_ghidra.so`, `asm_ghidra.so`, `core_ghidra.so`, `rz_ghidra_sleigh`) : les 793 Mo sont la base, pas Ghidra |

### Faux départs, pour la reproductibilité

- `docker run rizin/rizin:latest -qc "…"` échoue : l'entrypoint **est** rizin, donc `-qc` est pris
  pour un exécutable. Il faut `--entrypoint rizin` (ou `--entrypoint sleep` + `docker exec`).
- Le premier script de mesure a échoué sur trois points, corrigés ensuite : `/usr/bin/time` absent de
  l'image (temps et RSS mesurés via `resource.getrusage` en Python), et surtout les commandes étaient
  lancées sur **0x404d10** → `pdfj` vide, `pdgj` = `No function at this offset`, `CC` posé sur une
  adresse inexistante (`0x00404d10 invalid`). Tout a été refait à **0x4d10**, l'adresse réelle de
  `main` dans l'espace Rizin.

### Forme des sorties JSON

| Commande | Disponible | Forme |
|---|---|---|
| `aflj` | oui | liste de fonctions ; clés : `offset, name, size, bits, cc, callrefs, codexrefs, datarefs, dataxrefs, ebbs, edges, indegree, loops, maxbound, is-pure, cost…` |
| `pdfj` | oui | `{name, size, addr, ops[]}` ; **475 Ko** pour `main` (1 537 ops), chaque op : `offset, esil, disasm, bytes, size, type, family, jmp/fail, refptr, xrefs_to[]` |
| `axtj` | oui | `[{from, to, type}]` ; `axtj @ 0x4d10` → 1 entrée `{from: 27320, to: 19728, type: "DATA"}` |
| `axfj` | oui (vide ici) | `[]` pour `main` : les appels passent par la PLT, Rizin ne les rattache pas |
| `izj` | oui | 71 Ko, `[{vaddr, paddr, size, length, section, type, string}]` |
| `pdgj` | oui | `{code, annotations[]}` ; **558 Ko**, **6 972 annotations** `{start, end, type: "offset", offset}` — la correspondance C ↔ adresse est déjà fournie |

### C de `main` (0x4d10) côte à côte

Ghidra/rz-ghidra :

```c
undefined4 main(int argc, char **argv)
{
    char **ppcVar1;
    float *pfVar2;
    undefined8 *puVar3;
    undefined4 uVar4;
    uint8_t uVar5;
    …
    sym.imp.bindtextdomain(data.000199a6, "/usr/share/locale");
    sym.imp.textdomain(data.000199a6);
```

Le moteur d'alors (`emit-c`, même fonction) :

```c
uint64_t function_0x404d10_Code_x86_64(...) {
    …
```

Différences structurantes : Ghidra nomme les variables par type inféré (`uVar4`,
`iVar7`) et **résout les noms d'imports** (`sym.imp.textdomain`), là où le moteur
d'alors nommait les fonctions par adresse et type (`function_0x…`) ; les deux émettent un
`main` reconnaissable. Qualité : le C Ghidra porte des avertissements
(`Variable defined which should be unmapped: var_a0h`, `[rz-ghidra] Detected
overlap for variable var_43h`) — c'est un C utilisable mais bruité.

### Édition

| Opération | Commande | Résultat mesuré |
|---|---|---|
| renommer une fonction | `afn sv_main` | **oui**, pris en compte dans le désassemblage (`┌ sv_main(int argc, char **argv)`) **et** dans le C (`undefined4 sv_main(int argc, char **argv)` ligne 56) |
| commentaire sur une adresse quelconque | `CC 'commentaire de test' @ 0x4d1e` | **oui** : `0x00004d1e  sub rsp, 0x78  ; commentaire de test` |
| typer une variable | `afvt <var> int64_t` | **non concluant** : `afv` ne liste aucune variable pour `main` dans Rizin (contrairement au modèle du moteur d'alors, qui exposait des `LocalVariables`), donc rien à typer |
| persistance | `Ps /work/p2.rzdb` puis `Po` | **oui** : projet de **1 320 901 octets**, rechargé dans un nouveau processus, le renommage `persisted_main` est conservé |

---

## 3. Architecture proposée pour faire tourner les deux moteurs

**Une seule image, une seule commande** (exigence de Thomas) : ajouter Rizin +
rz-ghidra au Dockerfile existant. Coût : **+~800 Mo** sur une image à 6,13 Go
(soit +13 %). Alternative écartée : seconde image (deux commandes, deux volumes).

```
ultraviolet/                 (image unique)
  moteur d'alors (déjà)      → daemon HTTP par projet, port interne 8000
  rizin + rz-ghidra (ajout)  → processus `rizin -q0` par projet, piloté en pipe
```

- **Pilotage** : `rzpipe` = un `rizin -q0` persistant par projet, commandes
  envoyées sur stdin, réponses JSON sur stdout. Même modèle que `#ensureDaemon`
  côté moteur d'alors : un processus par projet, redémarrage unique, et **la même file à
  deux priorités** (artefacts d'interface devant les lots d'indexation).
- **Choix du moteur** : **par projet**, décidé à l'ouverture (champ `engine:
  "rizin"` | le moteur d'alors), avec bascule possible sur le même binaire en relançant
  l'analyse de l'autre moteur (le projet garde ses deux index séparés,
  `<id>/index-rizin/<epoch>/`). Un seul moteur actif à la fois par projet, mais
  **les deux processus peuvent coexister** sur des projets différents.
- **Correspondance des identifiants** : c'est le point dur. Nos locations sont
  `/function/0x404d10:Code_x86_64`, Rizin travaille à `0x4d10`. Il faut :
  1. mesurer le décalage de chargement (déjà fait côté service : `rebaseDelta`
     sur les sections adressées) ;
  2. exposer un adaptateur `location ↔ rizin address` : `/function/<addr>…` →
     `addr - delta` ; les offsets Rizin (`pfj`, `pdfj`, `pdgj.annotations`)
     repassent en `+delta` ;
  3. ne jamais mélanger les deux espaces dans une même réponse.
- **Traduction vers l'interface** : le moteur d'alors fournissait du **PTML** (spans
  `data-token`), Rizin fournit du **JSON structuré** (`pdfj`). Deux options :
  - **(A) format neutre** : le service expose les mêmes routes
    (`disasm/lines`, `xrefs/from`, `callgraph`, `index/*`) avec un rendu
    `{ address, bytes, text, tokens[] }` produit à partir de `pdfj` — l'interface
    gagne un rendu « token » parallèle au PTML ;
  - **(B) faux PTML** : générer des spans `data-token="asm.mnemonic"` etc.
    depuis `pdfj`, pour ne rien changer à l'interface.
  Je recommande **(A)** : (B) fait semblant d'être l'ancien moteur et casse dès qu'une
  action PTML (`data-action-context-location`) est attendue.

Ce qui doit changer :
- **service** : un `Engine` abstrait (deux implémentations), l'adaptateur
  d'adresses, un second indexeur, la file partagée, et le champ `engine` dans le
  projet ;
- **interface** : sélecteur de moteur par projet, rendu token pour le
  désassemblage, et **décompilateur distinct** : `pdgj` fournit déjà les
  annotations (`start/end/offset` sur ~7 000 entrées pour `main`), donc la
  correspondance C ↔ asm est faisable sans PTML.

---

## 4. Découpage et estimation (heures d'agent)

| # | Bloc | Contenu | h |
|---|---|---|---|
| 1 | Socle moteur Rizin | Dockerfile, `rizin -q0` persistant, `rzpipe`, arrêt/relance, health | 16 |
| 2 | File et priorités | même file que le moteur existant, bascule de moteur, annulation | 12 |
| 3 | Identifiants et adresses | `rebaseDelta`, adaptateur location ↔ offset, tests de non-régression | 16 |
| 4 | Lecture | `functions`, `strings`, `xrefs` (axtj/axfj), `disasm/lines`, `binary/*` | 32 |
| 5 | Décompilateur | `pdgj` → C + annotations, mapping ligne ↔ adresse, cache | 20 |
| 6 | Éditions | `afn`, `CC`, types, aperçu/diff, undo/redo propre à Rizin | 32 |
| 7 | Index de lecture Rizin | équivalent complet (strings/xrefs/segments) pour les vues latérales | 24 |
| 8 | Interface | sélecteur, rendu token, fenêtres déjà livrées réutilisées | 24 |
| 9 | Tests et smokes | `ls` + sample-vm, parité des deux moteurs, mesures | 20 |
| | **Total** | | **196 h** |

Hors estimation : support PE côté Rizin, structures, vue graphe.

---

## 5. Risques

1. **Parité incomplète** : 190 fonctions contre 258 avec le moteur d'alors sur `ls` — 68
   fonctions que Rizin ne voit pas. Toute vue « Functions » changerait selon le
   moteur ; il faut l'assumer dans l'interface, pas le masquer.
2. **Espaces d'adresses** : erreur silencieuse garantie si l'adaptateur fuit
   (0x4d10 contre 0x404d10). C'est le risque le plus coûteux.
3. **Qualité du C** : avertissements nombreux (`unmapped variable`, `overlap`) ;
   l'utilisateur verra un C plus bruité que celui du moteur d'alors.
4. **Édition** : `afvt` n'a rien pu typer faute de variables côté Rizin ; le
   rename et le commentaire sont prouvés, le typage **ne l'est pas**.
5. **Licence** : rz-ghidra est **LGPLv3** (plus strict que Ghidra) ; redistribution
   de l'image = obligations LGPL (fournir les sources du plugin, permettre le
   remplacement). À valider avant diffusion.
6. **Ressources** : 289 Mo de RSS pour une analyse de `ls`, ~2 s ; deux moteurs
   sur deux projets = deux processus lourds. L'image passe à ~7 Go.
7. **Deux formats de rendu** à maintenir dans l'interface.

---

## 6. Non vérifié

- **PE sous Rizin** : non testé (aucun `.exe` analysé ; `sample-pe.exe` n'a pas été
  ouvert, comme demandé).
- **Gros binaire** (`sample-vm`) : non mesuré — temps `aaa` et mémoire
  sur une cible de 6 Mo restent inconnus.
- **Coexistence réelle des deux moteurs** sur le même hôte et le même projet :
  raisonnée, pas mesurée.
- **`afvt`** : non concluant (aucune variable exposée), donc le typage local
  côté Rizin n'est pas prouvé.
- **rzpipe depuis Bun** : non testé ; l'API existe en Python/C, l'accès depuis
  Bun passerait par un pipe (mesuré seulement en `rizin -qc`, mode one-shot).
- **`pdfj`/`pdgj` sur des fonctions très grosses** (558 Ko de JSON pour `main`) :
  coût de sérialisation côté service non mesuré.
- `docs/DESIGN.md` du dépôt principal est un **document de thème visuel**
  (palette Wope), pas une description d'architecture : les identifiants et le
  PTML ont donc été lus dans `CONTRACT-read.md`, `CONTRACT-disasm.md` et
  `CONTRACT-edit.md`.

---

## 7. Option minimale : rz-ghidra comme hôte du seul C de Ghidra

Désassemblage, xrefs, chaînes, édition et index restent sur **le moteur d'alors** ;
Rizin ne sert qu'à produire un **second C**, celui du décompilateur Ghidra, affiché
dans un onglet « C (Ghidra) » à côté du C du moteur d'alors.

### 7.1 rz-ghidra sans Rizin ? — **non**

rz-ghidra **est un plugin Rizin** : il s'installe en `analysis_ghidra.so`,
`core_ghidra.so`, `asm_ghidra.so` + `rz_ghidra_sleigh` dans `/usr/lib/rizin`, et
s'enregistre via l'API de plugins de Rizin (`Lc` → `ghidra: Ghidra integration`).
Sans Rizin, il n'y a pas de binaire à lancer.

Ce qui **est** possible sans Rizin : compiler directement le décompilateur C++ de
Ghidra, qui est autonome (SLEIGH + `libdecomp_dbg`, `SLEIGHHOME`) — c'est ce que
font des projets tiers :
- [novafacing/ghidra-decompiler](https://github.com/novafacing/ghidra-decompiler) : `make libdecomp_dbg` puis `./libdecomp_dbg <binaire> <sortie.c>` ;
- [toor-de-force/ghidra-decompiler-standalone](https://github.com/toor-de-force/ghidra-decompiler-standalone) : `make decomp_dbg`, `SLEIGHHOME=…` ;
- [guide CLI du décompilateur Ghidra](http://fp32.org/ghidra_decompiler_cli_guide.html).

C'est une **troisième voie**, plus légère en dépendances mais sans intégration
prête : il faudrait fournir soi-même les `.sla` (SLEIGH) par architecture, la
liste des fonctions et les noms. Aucun de ces projets n'a été essayé ici.

### 7.2 Minimum à embarquer, et coût par fonction (mesuré)

| Élément | Mesure |
|---|---|
| binaire `rizin` | **0,05 Mo** |
| `/usr/lib/rizin` (dont les 4 objets du plugin Ghidra) | **30,2 Mo** |
| image de référence complète | 793 Mo (base Debian + outillage), non nécessaire en soi |
| `aa` (analyse rapide) | **0,14 s**, **37 Mo** de RSS, **112 fonctions** |
| `aaa` (analyse complète) | **2,26 s**, **289 Mo**, **190 fonctions** |
| `pdgj` | **36 à 40 ms par fonction** (50 fonctions en 1,82–1,98 s dans un seul processus, deux passes) |
| annotations `pdgj` | 6 362 pour `main` (correspondance C ↔ adresses) |

**`aa` suffit-il ?** Pour l'option minimale, **oui, avec une réserve** : `pdgj`
décompile une fonction **déjà connue de Rizin** (symbole ou fonction définie). Sur
`ls`, `main` l'est par son symbole, donc `aa` + `pdgj @ 0x4d10` marche. Pour une
fonction que le moteur d'alors trouvait mais que Rizin ignore (190 contre 258 fonctions avec
`aaa`, 112 avec `aa`), il faut la **déclarer** (`af` à l'adresse, voire `afb` pour
les blocs) avant de décompiler — non mesuré, mais c'est le seul point qui peut
faire grimper le coût. `aaa` n'est pas nécessaire : 36–40 ms par fonction est déjà
négligeable devant un `emit-c` du moteur d'alors.

### 7.3 Correspondance des adresses et pont des renommages

- **Décalage** : le service rebase les PIE à `0x400000`, Rizin garde l'adresse fichier.
  `0x404d10` (espace du service) ↔ **`0x4d10`** (Rizin) → `delta = 0x400000`, exactement ce
  que le service calcule déjà (`rebaseDelta` sur les sections adressées, bloc Hex).
  La conversion est donc `rizin = service - delta` dans les deux sens.
- **Pont des renommages : prouvé.** `s 0x4d10; afn sv_main; pdgj @ 0x4d10` donne
  `undefined4 sv_main(int argc, char **argv)` : le C de Ghidra **affiche le nom
  donné**. Les noms de Thomas dans l'ancien moteur pouvaient donc être rejoués dans Rizin
  avant `pdgj`, et le C secondaire les portera.

### 7.4 Ce que ça demande dans le service et l'interface

- **service** : un `rizin -q0` par projet (processus persistant, même file que
  le moteur d'alors, priorité basse), une route `GET /api/uv/c/ghidra?function=`,
  l'adaptateur d'adresses (`-delta`), la reprise des noms de l'ancien moteur (`afn` en lot
  avant `pdgj`), un cache par `(projet, epoch)` — le C de Ghidra ne dépend que du
  binaire et des noms.
- **interface** : un onglet « C (Ghidra) » en lecture à côté du C du moteur d'alors, sans
  édition, sans PTML : le texte du C et ses annotations (`start/end/offset`)
  suffisent pour surligner la ligne correspondant à l'instruction sélectionnée.
- **rien à changer** au désassemblage, aux xrefs, aux chaînes, à l'édition, à
  l'index : c'est tout l'intérêt.

### 7.5 Estimation, comparée à l'option complète

| Bloc | Option minimale | Complet (deux moteurs) |
|---|---|---|
| Socle Rizin (image, processus persistant, file) | 12 h | 16 h + 12 h |
| Adaptateur d'adresses | 6 h | 16 h |
| Route C Ghidra + cache | 10 h | 20 h (intégré au décompileur) |
| Reprise des noms de l'ancien moteur (`afn` en lot) | 6 h | — (chaque moteur a ses noms) |
| Interface : onglet lecture | 8 h | 24 h |
| Tests, smokage `ls` + sample-vm | 8 h | 20 h |
| Lecture/index Rizin, édition, désassemblage Rizin | **0 h** | ~90 h |
| **Total** | **50 h** | **196 h** |

**Rapport temps/efficacité** : l'option minimale livre l'essentiel de ce que
Thomas irait chercher dans Ghidra (un second C, souvent plus lisible sur les
structures) pour **un quart du coût**, sans toucher à ce qui marche déjà. Elle
n'apporte **pas** : l'édition dans Ghidra, le désassemblage Sleigh, la vue
Ghidra des xrefs. Si Thomas veut un jour *travailler* dans Rizin et pas seulement
lire son C, c'est l'option complète (196 h) — mais rien n'empêche de livrer les
50 h d'abord, la route C Ghidra restant valable telle quelle dans l'option
complète.

### 7.6 Non vérifié (complément)

- `af`/`afb` sur une fonction que Rizin ne connaît pas : **non mesuré** — c'est le
  point qui pourrait alourdir le coût par fonction.
- Le décompilateur Ghidra **sans Rizin** (libdecomp_dbg) : non essayé, seulement
  documenté par des projets tiers.
- Comportement sur `sample-vm` : non mesuré.
