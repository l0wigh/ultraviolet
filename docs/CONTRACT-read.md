# Ultraviolet — bloc Lecture avancée : contrat entre le service et l'interface

Rédigé par le superviseur le 2026-11-26. Il fait foi pour les deux agents, et tout changement passe
par le superviseur. Les contrats `CONTRACT-bloc1.md` et `CONTRACT-edit.md` restent valables.
Le hex viewer est un bloc **séparé**, qui viendra ensuite : ne le fais pas ici. On prépare seulement
le terrain avec les offsets de fichier des chaînes.

## Objectif (Thomas)
Retrouver vite les choses dans un binaire : chercher une fonction, chercher dans le code,
lister les imports et les chaînes de caractères, savoir « qui appelle cette fonction ».
Tout cela doit tenir sur un binaire de plusieurs milliers de fonctions.

## Principe
- Le **service** fournit des index JSON prêts à l'emploi. L'interface ne parse plus le YAML du modèle
  pour lister les fonctions : 670 Ko pour `ls`, et beaucoup plus sur un gros binaire.
- Les index dépendent de l'epoch : toute édition (renommage) les rend périmés. Le service les recalcule,
  en tâche de fond, pour la nouvelle epoch.
- Tout passe par la file sérialisée du moteur. Un index lent ne doit **jamais** bloquer l'affichage
  du code : les requêtes d'artefact de l'interface passent devant les travaux d'index
  (priorité, ou découpage en petits lots).
- Les données viennent du moteur si celui-ci les fournit (chaînes et symboles du modèle,
  call graph, fonctions dynamiques…). Sinon, le service les calcule
  lui-même (lecture du binaire, références `data-location-references` du PTML). Le choix se fait
  sur preuve et il est documenté dans `docs/archive/READ-NOTES.md`.

## Routes (projet actif uniquement ; sinon `409 no-active-project`)
Les erreurs gardent la même forme : `{"error":{"code","message"}}`, avec un message en anglais.

| Méthode | Route | Réponse |
|---|---|---|
| GET | `/api/uv/index/status` | `IndexStatus` |
| GET | `/api/uv/index/functions` | `{ epoch, functions: FunctionEntry[] }` (immédiat, depuis le modèle) |
| GET | `/api/uv/index/imports` | `{ epoch, imports: ImportEntry[] }` (immédiat) |
| GET | `/api/uv/index/strings` | `{ epoch, strings: StringEntry[] }`, ou `202 { status: IndexStatus }` si pas encore prêt |
| GET | `/api/uv/xrefs?target=<location>` | `{ epoch, target, callers: XrefEntry[] }`, ou `202` |
| GET | `/api/uv/xrefs?target=/string/<address>` | idem pour une chaîne (`address` = `StringEntry.address`, ex. `/string/0x4120a8`) : fonctions qui l'utilisent (ajout du 2026-11-26, demande de Thomas) |
| GET | `/api/uv/search?q=<texte>&limit=200` | `{ epoch, query, results: SearchHit[], truncated: boolean }`, ou `202` |

```ts
type IndexStatus = {
  epoch: number;
  state: "idle" | "building" | "ready" | "failed";
  done: number;           // fonctions traitées
  total: number;          // fonctions à traiter
  error?: string;
};

type FunctionEntry = {
  id: string;             // location PTML, ex. "/function/0x404870:ram" (ghidra) ou "…:Code_x86_64" (rizin)
  address: string;        // "0x404870"
  name: string;           // nom courant (renommages inclus)
  size?: number;          // octets, si connu
};

type ImportEntry = {
  id: string;             // location PTML, ex. "/dynamic-function/strlen"
  name: string;
  library?: string;       // si connu
};

type StringEntry = {
  address: string;        // adresse virtuelle "0x4120a8"
  fileOffset: number;     // offset dans le fichier (servira au hex viewer)
  section?: string;       // ".rodata"…
  encoding: "ascii" | "utf-16le";
  value: string;          // texte décodé, tronqué à 512 caractères
  length: number;         // longueur réelle en caractères
};

type XrefEntry = {
  function: string;       // location de la fonction appelante
  name: string;           // nom de l'appelante
  count: number;          // nombre de références dans cette fonction
  lines?: number[];       // lignes du C (1 = première) où la référence apparaît, si connues
};

type SearchHit = {
  function: string;       // location de la fonction
  name: string;
  line: number;           // 1 = première ligne du C de la fonction
  text: string;           // ligne en texte brut (≤ 300 caractères)
};
```

## Règles
- `strings` : longueur minimale de 4 caractères. Une chaîne sur deux encodages n'apparaît qu'une fois.
- `search` : recherche **littérale**, insensible à la casse, dans le C (texte brut, sans balises)
  de toutes les fonctions. `q` fait au minimum 2 caractères, sinon `400 query-too-short`.
  Au-delà de `limit` résultats, `truncated: true`.
- `202` signifie que l'index de cette epoch se construit encore : l'interface interroge `status` et
  réessaie. Le service lance la construction à l'ouverture d'un projet et après chaque édition.
- Index persistés sous `/data/projects/<id>/index/<epoch>/` : réouvrir un projet ne recalcule rien.
  Les epochs anciennes sont supprimées.
- Une construction d'index est annulée proprement quand on change de projet ou quand l'epoch change.

## Interface
- **Barre latérale à onglets** : Functions / Imports / Strings. Chaque onglet a son filtre instantané
  (côté client), et ses listes sont virtualisées.
- **Palette** `Ctrl+P` (et `Cmd+P`) : recherche floue d'une fonction par nom ou par adresse
  (préfixe `0x`), Entrée pour l'ouvrir.
- **Recherche dans le code** `Ctrl+Shift+F` : panneau de résultats groupés par fonction. Un clic ouvre
  la fonction, va à la ligne et la surligne. Pendant l'indexation : « Indexing… N / M functions ».
- **Called by** : panneau ou section repliable sous le code, qui liste les appelantes de la fonction
  affichée (clic = navigation). Pareil dans l'onglet Imports : appelantes d'un import.
- **Strings** : un clic affiche ses utilisations (« Used by »), exactement comme pour les imports ;
  un clic sur une utilisation ouvre la fonction **à la ligne** concernée et la surligne. La copie de la
  chaîne passe par un bouton dédié sur la ligne. L'adresse et l'offset sont affichés : le hex viewer s'en
  servira au bloc suivant.
- Après une édition (changement d'epoch), les listes se rechargent. Les renommages apparaissent
  partout.
- La règle « une seule requête d'artefact à la fois » reste vraie. Les appels `/api/uv/index/*`,
  `xrefs` et `search` ne sont pas des requêtes d'artefact, mais l'interface n'en lance pas en rafale.
- Interface en anglais ; commentaires de code et commits en français.
## Avenant du 2026-11-26 — utilisations des chaînes (demande de Thomas)
Thomas veut sauter vers les utilisations d'une chaîne comme pour un import.
- `xrefs?target=/string/<address>` : le service détermine les fonctions qui utilisent la chaîne. La source
  est prouvée et documentée dans `docs/archive/READ-NOTES.md` (référence PTML si le moteur en émet une, sinon adresse
  référencée par une instruction, sinon littéral C retrouvé dans le code indexé). Une chaîne sans
  utilisation connue renvoie `callers: []`.
- `lines` est renseigné quand le service sait où, dans le C, apparaît la référence. Ce champ s'applique
  aussi, si possible, aux appelants d'une fonction et d'un import.
