# Ultraviolet — bloc Navigation : xrefs sortants, arbre d'appels, fenêtres Names / Exports / Segments

Rédigé par le superviseur le 2026-11-26, sur décision de Thomas (« go point 5 »). Ce document fait foi pour les deux
agents ; tout écart passe par le superviseur. Les contrats précédents (`CONTRACT-read.md`, `CONTRACT-disasm.md`,
etc.) restent valables : ce bloc les **étend** sans rien casser.

Thomas travaille au clavier, à la manière d'IDA. Il sera absent pendant ce bloc : livrer quelque chose de **complet,
testé sur les vrais moteurs**, sans demi-mesure.

## Hors périmètre
Vue en graphe, synchronisation entre l'assembleur et le C (bloc B), définition manuelle de code ou de données,
structures.

## Service — nouvelles routes (projet actif uniquement ; sinon `409 no-active-project` ; `202` tant que l'index n'est pas prêt quand l'index est requis)
| Méthode | Route | Réponse |
|---|---|---|
| GET | `/api/uv/xrefs/from?function=<id>` | `{ epoch, function, callees: CalleeEntry[], data: DataRefEntry[] }`, ce que la fonction appelle et référence |
| GET | `/api/uv/callgraph?function=<id>&direction=callers\|callees&depth=1..3` | `{ epoch, root: CallNode }`, arbre limité à la profondeur demandée (défaut 1, max 3), avec détection des cycles |
| GET | `/api/uv/index/names` | `{ epoch, names: NameEntry[] }`, tout ce qui porte un nom |
| GET | `/api/uv/index/exports` | `{ epoch, exports: ExportEntry[] }` (peut être vide, comme pour `ls`) |
| GET | `/api/uv/index/segments` | `{ epoch, segments: SegmentEntry[] }` |

```ts
type CalleeEntry = {
  target: string;                 // "/function/0x409fa0:ram" (ghidra) / "…:Code_x86_64" (rizin) ou "/dynamic-function/getenv"
  name: string;                   // nom affiché (renommages de Thomas compris)
  kind: "function" | "import";
  count: number;                  // nombre de sites d'appel
  sites: string[];                // adresses des instructions d'appel ("0x405596")
  indirect?: boolean;             // appel via pointeur, si c'est prouvé
};
type DataRefEntry = { address: string; name?: string; kind: "string" | "data"; sites: string[] };
type CallNode = { target: string; name: string; kind: "function" | "import"; children?: CallNode[]; cycle?: true; truncated?: true };
type NameEntry = { name: string; address: string; kind: "function" | "import" | "string" | "global" | "label"; target: string; renamed: boolean; relayOf?: string };
type ExportEntry = { name: string; address: string; target?: string };
type SegmentEntry = {
  name: string;                   // nom de la section si connu (".text"), sinon "seg_0"
  start: string; end: string;     // adresses virtuelles, `end` exclu
  fileOffset?: number; fileSize: number; virtualSize: number;
  perms: string;                  // "r-x", "rw-", "r--" : RÉELS, lus dans l'ELF/le PE (le défaut `r--` partout du hex viewer doit disparaître)
  functions: number;              // nombre de fonctions qui commencent dans le segment
};
```

### Règles
- **Tout vient de sources prouvées** (PTML du désassemblage, modèle, en-têtes du binaire). Rien n'est inventé. Une donnée
  non disponible est omise et documentée dans `docs/archive/READ-NOTES.md`.
- `xrefs/from` et `callgraph` reposent sur l'index de lecture : réutilise les données déjà indexées pour les xrefs
  entrants. Pas de nouveau passage complet sur le moteur si on peut l'éviter. Si le format de l'index change,
  incrémente `INDEX_FORMAT_VERSION`.
- **Cohérence** : pour toute paire (A, B), B apparaît dans `xrefs/from?function=A` si et seulement si A apparaît dans
  les appelants de B (route existante `/api/uv/xrefs?target=B`). Un test le vérifie sur l'index réel de `ls`.
- `names` inclut les noms donnés par Thomas, et `renamed` vaut `true` pour ceux-là. Le tri est fait par l'interface.
- **Relais PLT** : `GET /api/uv/index/functions` et `GET /api/uv/index/names` portent sur chaque
  relais un champ **facultatif** `relayOf: "/dynamic-function/<import>"` (rétrocompatible : les
  clients existants l'ignorent). Même règle prouvée que la fusion relais ↔ import du renvoi 4
  (`docs/smoke-nav.md`) : un relais est une fonction dont le corps ne fait que sauter vers l'entrée
  GOT d'un import. Les relais **restent** dans l'index et dans les listes — c'est l'interface qui
  décide de leur affichage — et `name` conserve le nom de la fonction, **renommage de Thomas
  compris** : `relayOf` ne remplace jamais le nom.
- Segments : permissions **réelles**. Corriger au passage `/api/uv/binary/info`, qui annonce aujourd'hui `r--` pour
  tous les segments (défaut connu du hex viewer), avec la même source.
- Formats : ELF (testé) et PE (au moins le smoke de lecture des segments et des exports sur un `.exe`, si un `.exe`
  ordinaire est disponible dans l'image ou dans les outils du conteneur ; sinon c'est documenté comme non testé).

## Interface
- **Fenêtre « Calls »** (panneau latéral, à côté des Xrefs, avec une croix × et Échap pour fermer, et le focus rendu
  à la vue) pour la fonction courante : deux onglets, **Callers** (appelants, existant) et **Callees** (appelés). Pour
  chaque entrée : nom, type (fonction ou import), nombre d'appels. Entrée ou clic pour y aller. Les sites d'appel sont
  dépliables et chacun saute à l'instruction exacte dans le désassemblage.
- **Arbre d'appels** : dans la même fenêtre, un bouton « Tree » affiche l'arbre (profondeur 1 à 3, réglable).
  ←/→ plient et déplient, ↑/↓ naviguent, Entrée va à la fonction. Les cycles sont marqués « ↻ » et non dépliés.
- **Raccourcis** : **Ctrl+X** ouvre Callees, **X** reste « Xrefs to », comme aujourd'hui.
- **Fenêtres Names, Exports et Segments** : trois nouveaux onglets dans la barre latérale, à côté de Functions,
  Imports et Strings.
  - **Names** : filtre texte et filtre par type, tri par nom ou par adresse, mise en avant des noms renommés. Entrée
    ou clic pour y aller.
  - **Exports** : la liste. Si elle est vide, afficher le message « No exports in this binary ».
  - **Segments** : nom, début, fin, taille, permissions `rwx`, nombre de fonctions. Un clic ouvre le **hex viewer**
    sur le début du segment.
- Toutes les listes sont **utilisables au clavier** (↑/↓, Entrée) et virtualisées pour les longues listes (le
  composant `VirtualList` existe déjà).
- Interface en anglais. Commentaires de code et commits en français, Conventional Commits avec un type honnête.

## Hygiène
- Docker (agent service) : image `ultraviolet:backend-nav`, et son propre conteneur, son propre volume et son propre
  port `127.0.0.1`. **Jamais** `ultraviolet:local`, `ultraviolet` (7777), `uv-integ` (7778) ni leurs volumes. Tout est
  supprimé à la fin, image comprise. Le disque était saturé : ne garder aucun artefact.
- Agent interface : pas de Docker, `web/` uniquement, aucun serveur laissé en écoute.
