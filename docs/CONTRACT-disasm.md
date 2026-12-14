# Ultraviolet — bloc A « Désassembleur façon IDA » : contrat service ↔ interface

Rédigé par le superviseur le 2026-11-26, sur décision de Thomas. Thomas passe beaucoup de temps dans le désassemblage et
veut une expérience proche de celle d'IDA Pro, **au clavier**. Ce document fait foi pour les deux agents ; tout écart
passe par le superviseur. `CONTRACT-read.md`, `CONTRACT-edit.md`, `CONTRACT-hex.md` et `CONTRACT-types.md` restent
valables.

## Hors périmètre
- La vue en graphe (bloc C, reporté).
- La synchronisation du désassemblage et du C, le split view et la touche Tab (bloc B, qui viendra ensuite).
- ~~La vue linéaire de tout le binaire : on reste sur une fonction à la fois.~~ **Levé en B3** : voir
  « Listing linéaire » ci-dessous (autour d'une adresse, avant/après bornés).

## Comportement attendu (onglet Disassembly)

### 1. Ligne sélectionnée et clavier (demande expresse de Thomas)
- Une **ligne d'instruction sélectionnée** est toujours visible : fond surligné et barre à gauche. Elle part de
  la première instruction à l'ouverture, ou de l'adresse cible après un saut.
- **↑ / ↓** : instruction précédente ou suivante. **Page↑ / Page↓** : une page. **Début / Fin** : première ou dernière
  instruction de la fonction. Les lignes qui ne sont pas des instructions (libellés, lignes vides) sont sautées.
- Le défilement **suit la sélection** : elle ne sort jamais de l'écran, avec une marge de 3 lignes.
- Un clic simple sélectionne la ligne. Toutes les touches ci-dessous agissent sur la **ligne sélectionnée** et, si un
  opérande ou un nom a été cliqué, sur **cet élément**.
- Les raccourcis sont **inactifs** quand le focus est dans un champ de saisie (rename, commentaire, recherche, palette).

### 2. Raccourcis
| Touche | Action |
|---|---|
| **G** | « Jump to address » : petit champ qui accepte une adresse (`0x404870`, `404870`) ou un nom de fonction ou de symbole, avec autocomplétion. Si l'adresse tombe dans une fonction, on ouvre cette fonction et l'instruction est sélectionnée. Sinon, message « Address not in any function » (le hex viewer s'ouvre sur l'adresse si elle est dans un segment). |
| **Entrée**, **double-clic** | Suivre la cible de l'élément (appel, saut, référence à une donnée). |
| **Échap** | Retour arrière, comme Alt+← (sauf si un champ ou un menu est ouvert : Échap le ferme alors). |
| **Ctrl+Entrée** | Avancer, comme Alt+→. |
| **X** | Liste « Xrefs to … » de l'élément cliqué, ou à défaut de l'adresse de l'instruction sélectionnée : type (`call`, `jump`, `data`), fonction, adresse de l'instruction, texte de l'instruction. Navigation ↑/↓ dans la liste, Entrée pour y aller, Échap pour fermer. |
| **N** | Renommer (existant). |
| **Y** | Changer le type (existant). |
| **;** | Commentaire **en bout de ligne** (voir §4). |
| **H** | Opérande immédiat sélectionné : bascule hexadécimal ↔ décimal. |
| **R** | Opérande immédiat sélectionné : affichage en caractère (`'A'`, ou `'AB'` pour plusieurs octets imprimables). Une nouvelle pression revient à l'hexadécimal. |
<!-- Marque-pages (Ctrl+M, Alt+M) retirés le 2026-11-26 sur décision de Thomas. -->

### 3. Surbrillance des occurrences
Un clic sur un registre, un nom, un opérande ou un mnémonique surligne **toutes ses occurrences** dans la fonction
affichée (comme IDA). Pour les registres, on compare le texte : `rax` ne surligne pas `eax`. Échap ou un clic dans le
vide retire la surbrillance.

### 4. Commentaire en bout de ligne (demande expresse de Thomas)
- **;** ouvre un champ **sur la ligne même**, à l'endroit où s'affiche le commentaire, prérempli s'il en existe déjà un. Entrée
  valide, Échap annule, un texte vide supprime le commentaire (sémantique de `comment` avec `value: ""` déjà existante).
- Affichage : `; texte` dans une **colonne fixe alignée**, avec un padding large. Tous les commentaires de la fonction
  commencent à la même colonne : la colonne de début est la longueur de l'instruction la plus longue de la fonction,
  plus 4 caractères, avec au minimum 48 caractères. Une instruction plus longue que la colonne pousse son propre
  commentaire juste après elle, sans décaler les autres. Couleur atténuée, police monospace.
- Le commentaire natif du moteur (rendu PTML) n'est **plus affiché en double** : c'est l'interface qui l'affiche,
  à partir de la valeur du service.
- Persistance, undo et redo : inchangés (`/api/uv/edits`, action `comment` sur `/instruction/…`).

### 5. Colonne d'adresses et octets
- Chaque instruction est préfixée par `segment:adresse`, au format IDA (`.text:0000000000404870`) : nom de section si
  connu, sinon nom du segment.
- Option **« Show opcode bytes »** (désactivée par défaut, mémorisée) : les octets de l'instruction en hexadécimal,
  dans une colonne de largeur fixe (8 octets maximum, puis `…`).

## Service — nouvelles routes (projet actif seulement ; sinon `409 no-active-project`)
| Méthode | Route | Réponse |
|---|---|---|
| GET | `/api/uv/disasm/lines?function=<id>` | `{ epoch, function, lines: DisasmLine[] }` |
| GET | `/api/uv/resolve?q=<adresse ou nom>` | `{ q, kind: "function" \| "instruction" \| "data" \| "none", function?, address?, segment?, name? }` |
| GET | `/api/uv/xrefs/address?address=<0x…>` | `{ epoch, address, refs: AddressRef[] }`, ou `202` si l'index n'est pas prêt |
| GET/PUT | `/api/uv/display` | `{ operands: Record<string, "hex" \| "dec" \| "char"> }` ; PUT `{ key, format }` (`format: null` revient au défaut) |

```ts
type DisasmLine = {
  address: string;          // "0x404870" (instruction)
  section: string;          // ".text" (ou nom de segment)
  bytes: string;            // "4889e5" (octets réels, lus dans le binaire via la logique du hex viewer)
  comment?: string;         // commentaire utilisateur courant
  ref?: InlineRef;          // V5 — voir « Références en ligne » ci-dessous
};
type AddressRef = {
  kind: "call" | "jump" | "data";
  function: string;         // location complète : "/function/0x404d10:ram" (ghidra, espace du modèle) ou "…:Code_x86_64" (rizin)
  address: string;          // adresse de l'instruction qui référence
  text: string;             // texte réel de cette instruction, balises retirées :
                            // "lea rdi, [rip + offset_to(0x419c8b)]"
  target?: string;          // facultatif : adresse visée (celle demandée), pour le diagnostic
};
```
- `display`, opérandes : clé `"<adresse instruction>#<index opérande>"`. Affichage seulement, stocké par projet dans
  `/data/projects/<id>/display.json`. Il ne passe pas par le moteur, n'entre pas dans l'undo et l'interface fait le rendu.
- **Marque-pages : fonction retirée le 2026-11-26 sur décision de Thomas** (`/api/uv/bookmarks`, `Bookmark`,
  `bookmarks.json`, raccourcis Ctrl+M et Alt+M). Ce qui suit ne concerne plus que `display`.
- `xrefs/address` : construit dans l'index de lecture (incrémenter `INDEX_FORMAT_VERSION`) à partir des cibles
  `offset_to(…)` et des cibles de saut ou d'appel du PTML de désassemblage. Les adresses qui tombent **au milieu**
  d'une instruction ou d'une donnée sont rattachées à son début. Rien n'est inventé : si une source n'est pas prouvée,
  elle est exclue et documentée.
- L'interface garde le PTML du moteur pour le rendu des instructions (couleurs, actions) et y **ajoute** colonne
  d'adresses, octets et commentaires grâce à `lines`, en faisant correspondre l'adresse à l'attribut d'instruction du
  PTML.

## Références en ligne (`ref`, V5)

Champ **facultatif** et **additif** : quand un opérande pointe sur une chaîne ou un symbole connu,
l'instruction le porte. Absent = rien de résolu ; il ne vaut **jamais** `null`.

```ts
type InlineRef = {
  kind: "string" | "data" | "function";
  address: string;   // "0x1000636", minuscules, espace d'adresses Ultraviolet
  text: string;      // chaîne échappée et tronquée, ou nom du symbole
};
```

Porté par :
- `GET /api/uv/rz/disasm?function=` → sur chaque `RzInstruction` (rizin **et** ghidra) ;
- `GET /api/uv/disasm/lines?function=` → sur chaque `DisasmLine` (rizin et ghidra).

Règles :
- **une seule** `ref` par instruction : la **première** opérande d'adresse qui se résout, dans l'ordre
  d'apparition ; les adresses non résolues sont sautées, jamais devinées ;
- ordre de résolution : chaîne, puis symbole de donnée, puis entrée de fonction ;
- `kind: "string"` : `text` est le **contenu** de la chaîne, sans guillemets (l'interface les ajoute),
  avec `\n`, `\r`, `\t`, `"` et `\\` échappés, **tronqué à 64 caractères** et terminé par `…` si
  tronqué ;
- `kind: "data"` / `"function"` : `text` = nom du symbole (mêmes échappement et troncature) ;
- une instruction **sans opérande d'adresse** (`ret`, `xor eax, eax`, `push rbp`) n'a jamais de `ref`.

Sources par moteur :
| moteur | chaînes | symboles | fonctions |
|---|---|---|---|
| rizin | `izj` du modèle, **déjà en cache** (`/index/strings`) — `izj` n'est jamais relancé par fonction | `isj`, mis en cache une fois par génération | `aflj` du modèle |
| ghidra | `strings` du modèle (`ExportModel`) | `names` + `globals` du modèle | `functions` du modèle |

**Limite mesurée** : une référence ne se résout que si l'adresse de l'opérande est dans **notre**
espace d'adresses. Sur `/bin/ls`, le désassemblage écrit
`lea rdi, [rip + offset_to(0x41d0c2)]` et l'adresse est la bonne : `main` porte 69 `ref`
(chaînes comprises). Sur `revchall`, il écrit `offset_to(0x1002996)` pour la chaîne située à
`0x1000636` — un autre espace — donc **aucune** `ref` ne se résout sur ce binaire. Le service ne
rebase pas ce champ à l'aveugle et ne relance pas de désassemblage : `ref` reste absent, ce qui est
le comportement prévu par le contrat. Une fonction nommée seulement par son adresse ne produit pas
de `ref` de type `function` (le texte répéterait `address`).

## Listing linéaire (B3)

`GET /api/uv/disasm/linear?address=0x<hex>&before=<n>&after=<n>`

| paramètre | défaut | borne |
|---|---|---|
| `address` | — | hexadécimal, obligatoire |
| `before` | `0` | ≤ **200** instructions avant l'adresse |
| `after` | `20` | ≤ **2000** instructions à partir de l'adresse |

```json
{
  "epoch": 0,
  "engine": "ghidra",
  "address": "0x10017c0",
  "lines": [
    {
      "address": "0x10017c0",
      "section": ".text",
      "bytes": "55",
      "disasm": "push rbp",
      "function": null,
      "kind": "code"
    }
  ]
}
```

- `Line` a **la même forme** que les lignes de `/api/uv/disasm/lines` (`address`, `section`,
  `bytes`, `comment?`), plus `disasm` (texte rendu par rizin), `function` (id de la fonction qui
  contient la ligne, `null` si aucune) et `kind` (`code`, `data` ou `undefined`).
- **Valable pour les deux moteurs** : rizin désassemble autour de l'adresse dans un processus
  `-q0` **sans analyse** (donc les adresses hors fonction sont visibles), et les noms/fonctions
  viennent de l'index du moteur actif — la même source que `/api/uv/index/names`. Les adresses
  citées dans `disasm` sont **superposées** avec ces noms (`call 0x1001a10` → `call printf`).
- Erreurs : `400 invalid-address` (pas un `0x…`), `404 address-not-mapped` (hors segment chargé),
  `409 no-active-project`, `503 engine-down` (le processus de listing n'a pas répondu).
- Ce processus ne reçoit **jamais** de commande utilisateur : les deux commandes envoyées sont
  construites par le service à partir d'entiers validés. Il n'y a pas de `cfg.sandbox` dans rizin
  0.9.1 (spike R0.5) — c'est pourquoi la garde de la barre de commandes (B4) est une liste blanche
  côté service.
- Coût : démarrage **sans analyse**, mesuré dans la PR ; il ne dépend pas de la taille des
  fonctions analysées par le moteur du projet.

## Listing linéaire sans rizin — moteur ghidra (G4)

**Principe.** Un projet ghidra ne lance **jamais** rizin. `GET /api/uv/disasm/linear`, la commande `x` et le patch
(`assemble` / `instructionsAt` / `applyBytes` de `LinearDisassembler`) passent par la **session persistante**
(`docs/CONTRACT-ghidra-session.md`) : cinq opérations en plus de `ping`/`apply`/`save`/`quit`, implémentées par
`service/ghidra-scripts/UvServer.java`. Un projet rizin est **inchangé** (processus `-q0` sans analyse). Le choix se
fait **par moteur du projet actif**, à chaque appel.

Enveloppe : celle de la session (`{"id","op",…}` → `UVRPC {"id","ok","body"}`). Les cinq opérations sont
**synchrones et dans l'ordre**, comme les autres. Un échec **métier** de `assemble` est `ok:true` (`assembled:false`).

### Opérations de session

Adresses en entrée : `0x104020`, `00104020` ou `104020` (1 à 16 chiffres hexa) ; en sortie : format Ghidra,
`00104020`. Octets : hexadécimal minuscule, sans séparateur.

| `op` | Requête | Réponse `body` | Erreurs `ok:false` | Bornes |
|---|---|---|---|---|
| `mapped` | `{"address"}` | `{"mapped","section"}` | `bad-request` (adresse absente ou illisible) | — |
| `listing` | `{"address","before"?,"after"?}` | `{"lines":[…]}` | `bad-request` | `before` ≤ **5000** (défaut 0), `after` ≤ **5000** (défaut 20) ; valeur négative → 0 |
| `assemble` | `{"address","text"}` | `{"assembled":true,"bytes"}` ou `{"assembled":false,"message"}` | `bad-request` (`address` ou `text` absent) | — (Ghidra n'écrit rien) |
| `read-bytes` | `{"address","length"?}` | `{"bytes"}` | `bad-request` | `length` ≤ **4096** (défaut 16) ; tronqué au premier octet non chargé/initialisé |
| `write-bytes` | `{"address","hex"}` | `{"changed"}` | `bad-request` (`hex` absent, vide, impair ou non hexa), `exception` (échec d'`apply`) | — (aucune borne côté session) |

Les bornes **de la route** ne changent pas : `before` ≤ **200**, `after` ≤ **2000**. Celles de la session sont plus larges
(le service peut demander davantage pour compenser les lignes filtrées).

Exemples (une ligne par message ; réponses sans le préfixe `UVRPC `) :

```json
{"id":"1","op":"mapped","address":"00104020"}
{"id":"1","ok":true,"body":{"mapped":true,"section":".text"}}

{"id":"2","op":"listing","address":"00104020","before":1,"after":2}
{"id":"2","ok":true,"body":{"lines":[
 {"address":"0010401e","section":".text","length":2,"bytes":"31ed","unit":"code","mnemonic":"XOR","operands":"EBP,EBP","flow":"FALL_THROUGH"},
 {"address":"00104020","section":".text","length":3,"bytes":"4989d1","unit":"code","mnemonic":"MOV","operands":"R9,RDX","flow":"FALL_THROUGH"},
 {"address":"00104023","section":".rodata","length":4,"bytes":"01000200","unit":"data","mnemonic":"ddw","operands":"20001h","flow":""}]}}

{"id":"3","op":"assemble","address":"00104020","text":"nop"}
{"id":"3","ok":true,"body":{"assembled":true,"bytes":"90"}}
{"id":"4","op":"assemble","address":"00104020","text":"frobnicate eax"}
{"id":"4","ok":true,"body":{"assembled":false,"message":"Syntax Error: No instruction matches 'frobnicate eax'"}}

{"id":"5","op":"read-bytes","address":"00104020","length":3}
{"id":"5","ok":true,"body":{"bytes":"4989d1"}}

{"id":"6","op":"write-bytes","address":"00104020","hex":"909090"}
{"id":"6","ok":true,"body":{"changed":true}}
{"id":"7","op":"write-bytes","address":"00104020","hex":"909090"}
{"id":"7","ok":true,"body":{"changed":false}}
{"id":"8","op":"write-bytes","address":"00104020","hex":"9"}
{"id":"8","ok":false,"body":{"code":"bad-request","message":"java.lang.IllegalStateException: hex invalide"}}
```

Ligne de `listing` : `{address, section, length, bytes, unit, mnemonic, operands, flow}`.
- une ligne = une **unité de code** du Listing de Ghidra : `unit` = `code` (instruction), `data` (donnée définie) ou
  `undefined` (octet sans définition, trous d'analyse compris) ;
- `before` = unités **avant** celle qui contient l'adresse ; `after` = unités à partir d'elle (elle comprise) ;
- `bytes` : **32 octets au plus** (64 caractères) ; `length` donne la vraie taille ; `""` pour un bloc non initialisé ;
- `section` : nom du bloc mémoire, `""` si aucun ;
- code : `mnemonic` / `operands` viennent de l'instruction (mêmes champs qu'`ExportModel`), `flow` = `FlowType` de
  Ghidra (`FALL_THROUGH`, `UNCONDITIONAL_CALL`, `CONDITIONAL_JUMP`, `TERMINATOR`…) ; données : `mnemonic` = type
  (`ddw`, `ds`…), `operands` = valeur par défaut, `flow` = `""`.

### Adresses

La session ne connaît que les adresses **Ghidra** (espace avec `imageBase`). Le service convertit dans les deux sens :

```
service = ghidra − imageBase + base      (base = map.base, l'espace d'adresses d'Ultraviolet)
ghidra  = service − base + imageBase     (requêtes : address)
```

Les adresses de **réponse** (`address` des lignes) sont reconverties ; les adresses d'**opérandes** citées dans
`operands` sont réécrites avec `rebaseOperandAddresses` (comme pour `/api/uv/disasm/lines`). L'interface ne voit jamais une
adresse Ghidra.

### Correspondance `LinearDisassembler` → session

| méthode | opération de session |
|---|---|
| `mapped` | `mapped` |
| `lines` | `listing` |
| `assemble` | `assemble` |
| `instructionsAt` | `read-bytes` **puis** `listing` (les instructions couvertes par les octets lus) |
| `hexdump` | `read-bytes` (le formatage `px` est refait côté service) |
| `applyBytes` | `write-bytes` |

### `write-bytes`

- **Idempotent** : si les octets demandés sont déjà ceux du programme, réponse `changed:false`, **ni transaction ni
  sauvegarde**. La resynchronisation des patchs par le service est donc gratuite.
- Sinon : **même transaction et même sauvegarde** qu'une édition `apply` (intention `patch-bytes`, 1 écriture = 1 étape
  d'annulation, programme enregistré avant la réponse) ; listing, vue ASM et décompilation voient le patch.
- **Annuler un patch** = `write-bytes` des octets d'**origine** (que le service a lus dans le fichier du projet à la création du patch, `service.ts` `planned.original`) ; il n'existe pas d'opération
  « revert ».
- `read-bytes` lit les octets **du programme** (patchs compris), pas ceux du fichier.

### Minuscules

Ghidra rend les mnémoniques et registres en **majuscules** (`MOV R9,RDX`). Le service applique `lowerAsmInstruction` au
mnémonique **et** aux opérandes, pour les lignes `unit:"code"` **seulement** ; les données (`ddw 20001h`) et les
commentaires restent **inchangés**. Même règle que `/api/uv/disasm/lines`.

### `mapped` et bloc EXTERNAL

- `mapped` est **faux** pour le bloc `EXTERNAL` (imports, sans octets) et pour une adresse hors de **tout** bloc ;
  `section` vaut alors `""`.
- Les lignes des unités du bloc `EXTERNAL` ne sont **jamais** renvoyées par `GET /api/uv/disasm/linear`.

### Erreurs de la route (inchangées)

`400 invalid-address`, `404 address-not-mapped`, `409 no-active-project`, `503 engine-down` (session absente, morte,
`timeout: <op>` ou `session exited`).

## Hygiène
- Interface en anglais, `en-US`. Commentaires de code et commits en français, Conventional Commits.
- Docker (agent service) : image `ultraviolet:backend-disasm`, et son propre conteneur, son propre volume et son propre
  port `127.0.0.1`. **Jamais** `ultraviolet:local`, `ultraviolet` (7777), `uv-integ` (7778) ni leurs volumes. Tout est
  supprimé à la fin, image comprise.
- Agent interface : pas de Docker, `web/` uniquement, aucun serveur laissé en écoute.

### Inventaire des chemins `rizin` / `rz-*` pour un projet Ghidra (G4)

| Chemin | Verdict |
|---|---|
| `engines/linear-disasm.ts` (`RizinLinear`, 6 appels) | Jamais choisi pour un projet Ghidra : `service.ts#linearDisassembler` prend `GhidraLinear`. |
| `service.ts` listing, `x`, patch (`assemble` / `instructionsAt` / `applyBytes`) | Passent par `#linearDisassembler(projectId)` → session Ghidra. |
| `service.ts` mode `rz>` et commandes `native` (`command/rizin-raw.ts`, `command/rizin-guard.ts`) | **Refusés** (422 `unsupported-for-engine`, table `CAPABILITIES`, G3) : ils ne démarrent rien. |
| `emu/session.ts` | Démon Python (`python3 + démon d'émulation`), **pas rizin** : aucun processus rizin. Ouvert seulement sur demande (Debug). |
| `inline-refs.ts` | Calcul pur sur le modèle, aucun processus. |
| `engines/address-map.ts` | Calcul pur sur le binaire (ELF/PE), aucun processus ; ne fait que **nommer** la base `-B` de rizin. |
| `engines/rizin-engine.ts` | Seulement pour un projet rizin (`#rzActive` refuse les projets Ghidra). |

Preuve : `ps aux | grep -c [r]izin` = 0 pendant `test/ghidra-listing.it.test.ts` (Ghidra réel, import `ls-x64`).
