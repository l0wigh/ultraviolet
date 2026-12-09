# Notes du hex viewer — sources retenues et preuves

Établi le 2026-11-26 par essais réels sur `/bin/ls` (138 216 o, PIE
strippé) avec le moteur d'alors, depuis retiré (voir `docs/archive/`).

## 1. Sections : parseur écrit à la main

ELF (32 et 64 bits) et PE (PE32, PE32+) sont lus directement dans les en-têtes
du fichier (`service/src/binary.ts`). Une bibliothèque (`elfy`, `pe-library`)
aurait ajouté une dépendance pour deux formats dont on ne lit que la table des
sections et l'en-tête : une centaine de lignes suffisent, sans charger le
fichier en mémoire autrement que pour `binary/info`.

Contrôle indépendant sur `ls`, **GNU readelf 2.44** (hôte) :

```console
  There are 31 section headers, starting at offset 0x21428:
  30 sections côté service, 31 côté readelf, 30 communes
  écarts : 0
```

Le trentième-et-unième écart est la section nulle (`SHT_NULL`, index 0), que le
service ignore volontairement. Les champs comparés sont l'offset, l'adresse et
la taille ; `.bss` (`SHT_NOBITS`) a bien `fileSize: 0`.

**Mach-O n'est pas parsé** : le format est reconnu (`Mach-O`, `Mach-O 64`,
`Mach-O fat`) et `sections: []` est renvoyé. Aucun binaire Mach-O n'était
disponible pour éprouver un parseur, et en écrire un sans preuve aurait été de
l'invention.

### Adresses de sections : exprimées dans l'espace d'adresses du service

Les en-têtes d'une PIE donnent des adresses non rebasées (`.text` →
`0x4ce0`), alors que le service la charge à `0x400000`. Le service **rebase** les
adresses de sections par les segments du modèle :

```
adresse_section = segment.address + (section.fileOffset − segment.fileOffset)
```

Sans cela, `.text` serait annoncé à `0x4ce0` alors que `locate`, les fonctions
et les chaînes vivent à `0x404ce0` : le hex viewer ne pourrait pas relier une
section à une adresse. Pour un binaire non-PIE les deux espaces coïncident.

## 2. Étendue des fonctions

**Le modèle ne donne ni taille ni blocs** : une entrée de `Functions` ne
contient que `Entry`, `StackFrame`, `Prototype` et `CallSitePrototypes`
(vérifié sur les 258 fonctions de `ls`) ; `/basic-block/<adresse>` répond
`404 Not Found`.

Source retenue : les **adresses d'instruction du désassemblage**, deuxième
artefact de chaque lot d'indexation (`disassemble`, 14,86 Mo pour `ls`, 6,8 s
à chaud), persistées dans `ranges.json`.

### Pourquoi par bloc, et pas par bornes mini/maxi

Une première version prenait `[première instruction, dernière instruction]`.
Mesure sur `ls` : **91 chevauchements** entre fonctions, et une fonction
annoncée sur **9 620 octets** (`0x406c00` « commençait » à `0x404670`) —
les blocs d'une fonction peuvent être placés **hors** de son voisinage immédiat
(code partagé, sauts). L'étendue est donc calculée **bloc de base par bloc de base**,
à partir du chemin `/instruction/<fonction>/<bloc>/<adresse>` :

```
/function/0x406c00:Code_x86_64 → blocs [[0x404670,0x404674], [0x406c00,0x406c04], …]
```

Le premier segment du chemin est la fonction **propriétaire** : une page
contient aussi des `data-location-references` vers les instructions d'autres
fonctions (cibles d'appel), qui sont écartées. Sans ce filtre, la page de
`0x406c00` héritait des adresses de `0x404670`.

Quand plusieurs blocs contiennent l'adresse, c'est **le plus petit** qui gagne.

Preuve : pour `0x404000`, l'étendue calculée est `0x404000 → 0x40401a`, et le
désassemblage de contrôle donne 8 instructions de `0x404000` à `0x40401a` —
identique. `0x404670` (`.plt.got`, 4 octets) et `0x409b50` (qui contient
`0x410b20`) sont eux aussi retrouvés correctement.

**Ce que la méthode ne sait pas** : une adresse située dans les **octets** de
la dernière instruction d'un bloc n'est pas couverte (seule l'adresse de
l'instruction est connue, pas sa longueur). Une adresse dans une zone non
désassemblée (données, padding) ne renvoie aucune fonction — `null` plutôt
qu'une devinette.

## 3. Segments, et « adossé au fichier »

Les segments viennent du modèle (`Segments` : `StartAddress`, `StartOffset`,
`FileSize`, `VirtualSize`, `IsExecutable`). Le modèle **n'expose aucun drapeau
d'écriture** : les droits d'un segment sont donc `r-x` s'il est exécutable et
`r--` sinon, ce qui est dit tel quel (la colonne « écriture » n'est pas
inventée).

Une adresse n'est « adossée » que si elle tombe dans
`[StartAddress, StartAddress + min(FileSize, VirtualSize))` — `.bss` est donc
hors jeu (`404 unmapped-address`), comme le veut le contrat.

## 4. Chaînes

Depuis l'index Strings existant (adresse + longueur, `utf-16le` compté sur deux
octets). **Une chaîne dont l'adresse tombe dans une section exécutable est
ignorée** : `AWAVAUATUSH` est un prologue x86 que l'extracteur de chaînes a
relevé dans `.text`, et l'annoncer comme chaîne aurait fait proposer « Show
string uses » sur du code. Les sections exécutables viennent des en-têtes,
rebasées comme ci-dessus.
