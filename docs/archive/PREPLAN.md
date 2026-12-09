# Pré-planification — frontend local pour rev.ng

Date : 2026-11-24. Statut : recherche uniquement, aucun agent lancé, rien installé.
Sources : rev.ng, docs.rev.ng, github.com/revng/revng (clone lecture seule, branche develop,
`samples/revng-inspect`), Docker Hub revng/revng.

## 1. Ce qui est vérifié

### Le backend
- Pipeline de décompilation entièrement libre. Dépôt `revng/revng` : GPLv2 dans son ensemble
  (à cause de QEMU), fichiers individuels sous MIT (README, section License).
- Seule l'UI officielle (basée sur VSCode) est fermée : bêta fermée, offre commerciale annoncée,
  version « standalone » hors ligne au prix « TBD ».
- Projet très actif : commits quotidiens (dernier : 24 nov. 2026).
- Entrées : ELF, PE/COFF, Mach-O, DWARF, PDB, IDB. Architectures : x86-64, AArch64, i386, ARM, MIPS.
- Sorties utiles pour une UI : `emit-c` (C par fonction), `disassemble` (asm par fonction),
  `render-svg-cfg` (CFG en SVG), `render-svg-call-graph(-slice)`, `emit-single-type-definition`,
  `hexdump`, `emit-recompilable-archive`.

### Où ça tourne
- Linux x86-64 uniquement en natif. Windows via WSL, macOS via Docker (sur Apple Silicon :
  `--platform linux/amd64`).
- Image officielle `revng/revng` (Docker Hub) : ~1,1 Go, mise à jour il y a 1 jour.
- Installation utilisateur alternative : script `install.sh` (binaire distribuable).

### L'interface entre une UI et le backend
- `revng project daemon` : serveur HTTP (Starlette), défaut `127.0.0.1:8000`.
  C'est ce qu'utilisent l'UI officielle et le client Python `DaemonProject`.
- **Attention : la doc parle d'une API GraphQL, le code actuel expose une petite API REST.**
  Routes lues dans `python/revng/pypeline/daemon/app.py` :
  - `GET  /api/epoch`        version courante du projet
  - `GET  /api/pipeline`     description du pipeline (artefacts, analyses)
  - `GET  /api/model`        le modèle (revng.yml)
  - `POST /api/put-file`     envoi d'un fichier (multipart, champ `file`) → renvoie un hash
  - `POST /api/artifact`     `{artifact, epoch, format:"tar", objects?, configuration?}` → archive tar
  - `POST /api/analysis`     `{analysis, epoch, configuration, containers}` → nouvelle epoch
  - `GET  /status`
  - WebSocket `/api/notifications` (selon le stockage)
- Modifier le modèle (renommer, commenter, typer) = calculer un diff du modèle puis lancer
  l'analyse `apply-diff` (lu dans `python/revng/project/project.py`, méthode `commit`).
- Rendu : les sorties texte sont en **PTML** = du texte avec des `<span>`/`<div>` et des attributs
  `data-token` (coloration), navigation, et `data-action-context-location` / `data-allowed-actions`
  (actions : rename, comment, codeSwitch, editType). PTML est conçu pour être affiché tel quel
  dans un navigateur avec du CSS et du JS.
- Wrappers TypeScript du modèle dans le dépôt : `typescript/model.ts`, `typescript/tuple_tree.ts`.
- CORS : en mode non-production, origine `*` autorisée et n'importe quel jeton accepté.
  En production, origines via `PYPELINE_ORIGINS` et authentification à fournir.
- Le daemon exige qu'un `revng.yml` existe avant son lancement (`revng project init <binaire>`).

## 2. Ce qui n'est pas vérifié (à trancher par le spike)
- Format exact de chaque réponse (contenu du tar d'artefacts, forme JSON des erreurs).
- Possibilité de créer un projet depuis l'UI (put-file + analyse) ou obligation d'un `init` en amont.
- Temps et RAM réels sur un vrai binaire (quelques Mo). Rien mesuré.
- Stabilité de l'API : l'écart doc (GraphQL) / code (REST) montre qu'elle change. Aucune garantie.
- Performance sous émulation amd64 sur Mac Apple Silicon (probablement lente, non mesuré).
- Lecture juridique de la GPLv2 pour une redistribution : ce plan n'est pas un avis juridique.

## 3. Architecture proposée (tout en local chez l'utilisateur)
```
navigateur  ──HTTP──▶  frontend statique (servi en local)
                          │
                          └──HTTP 127.0.0.1──▶  conteneur revng/revng (version épinglée)
                                                 `revng project daemon`
```
- Lancement en une commande : `docker compose up`, puis ouverture de `http://localhost:<port>`.
- Daemon lié à `127.0.0.1` uniquement (le mode non-production accepte tout jeton : ne jamais l'exposer).
- Image revng épinglée par digest, pas `latest`.
- Le frontend parle au daemon par HTTP, il reste un programme séparé. La licence du frontend est libre ;
  redistribuer l'image revng impose de respecter la GPLv2 (pointer vers les sources du commit épinglé).

## 4. Découpage en blocs (séquentiel, chaque bloc validé avant le suivant)

### Bloc 0 — Spike technique (1 à 2 jours) — décision go/no-go
- Lancer `revng/revng` en conteneur, `revng project init` sur 2 binaires (un petit, un réaliste).
- Lancer le daemon, appeler chaque route avec curl, archiver les réponses brutes.
- Mesurer : durée de l'analyse initiale, RAM max, taille du cache.
- Livrable : note avec les formats réels et les mesures. Critère : toutes les routes répondent,
  `emit-c` d'une fonction obtenu par HTTP.

### Bloc 1 — Packaging local (2 à 4 jours)
- `docker compose` : daemon revng + frontend. Script d'initialisation du projet sur un binaire choisi.
- Critère : machine Linux propre → une commande → page ouverte avec la liste des fonctions.

### Bloc 2 — MVP lecture seule (4 à 7 jours)
- Liste des fonctions (depuis `/api/model`), C décompilé et désassemblage par fonction,
  rendu PTML (coloration + navigation entre fonctions), CFG en SVG.
- Critère : naviguer dans un binaire réel sans terminal.

### Bloc 3 — Interactif (2 à 3 semaines)
- Actions PTML : renommer, commenter, éditer un type → diff du modèle → `apply-diff`
  → rafraîchissement des artefacts touchés.
- Critère : un renommage est visible partout après rafraîchissement, et persiste au redémarrage.

### Bloc 4 — Finitions (optionnel)
- Notifications WebSocket, gestion de plusieurs projets, import d'un nouveau binaire depuis l'UI,
  export du C recompilable.

## 5. Estimation globale (ordre de grandeur)
| Cible | Effort |
|---|---|
| Spike + packaging + MVP lecture seule (blocs 0 à 2) | ~2 à 3 semaines |
| + interactif (bloc 3) | ~5 à 6 semaines au total |
Hypothèse : un développeur, frontend web classique, API stable pendant la durée du projet.

## 6. Risques principaux
1. API du daemon non stabilisée (doc et code déjà divergents). Parade : épingler la version,
   isoler les appels HTTP dans une seule couche du frontend.
2. Concurrence avec l'UI commerciale de rev.ng : pas de blocage légal identifié (backend libre),
   mais ils n'ont aucun intérêt à garder l'API stable pour des tiers.
3. Linux x86-64 seulement : expérience médiocre sur Mac ARM (émulation), WSL obligatoire sous Windows.
4. Ressources : analyse lourde sur de gros binaires, à mesurer au bloc 0.

## 7. Décisions à prendre par Thomas
- Lancer le bloc 0 (spike), et sur quelle machine (le VPS a Docker, mais pas d'écran ;
  le spike n'en a pas besoin).
- Stack du frontend (non tranchée ; tout framework web convient, PTML étant du HTML).
- Licence du frontend.
